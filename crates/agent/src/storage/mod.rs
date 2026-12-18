//! Storage on the node: claims the pools the controller assigns, creates, grows and deletes their
//! volumes through the pool's driver, and encrypts them (LUKS2) with keys from the controller.
//!
//! - A volume is formatted only if it was never opened (`formatted`, which the node reports once it
//!   opened it) and either its header area is blank or this node began formatting it
//!   (`format_started`, which the node reports for a blank one and reads back before it formats);
//!   never over anything else. A volume with the record is opened first: only one that does not
//!   open and whose header has no key slot ([`luks2`]: a format that was cut) is wiped and
//!   formatted again. A format runs to its end, also when its pass is dropped or the daemon stops
//!   ([`formats`]), and a deletion, a detach, a creation or a growth of that volume waits for it.
//! - Nothing writes to a volume (an instance's disk, a fill) before the controller has `formatted`:
//!   one that may hold data is never formatted again.
//! - Its decrypted mapping is open only while an instance on this node uses it. Keys are asked for
//!   when needed and dropped (zeroed) right after.
//! - Volumes that the controller does not list are never deleted: they are reported to the operator.
//! - When the controller cannot read storage objects, nothing is changed.

pub mod crypt;
pub mod driver;
pub mod files;
pub mod formats;
pub mod luks2;
pub mod lvm;
mod md;
pub mod zfs;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tonic::transport::Channel;
use torngat_api::compute::Instance;
use torngat_api::image::{Image, image_volume, staging_volume};
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{
    LUKS_HEADER_BYTES, MAX_SCRUB_AHEAD_SECS, StorageDriver, StoragePool, Throttle, Volume,
    VolumeOwner, VolumePhase, VolumeType,
};
use torngat_api::{Name, Scope};
use torngat_proto::storage::v1 as drv;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{PoolReport, ReportResponse, VolumeKeyRequest, VolumeReport};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use crypt::{Crypt, Cryptsetup, FakeCrypt, device, mapping};
pub use driver::{AnyDriver, Builtin, Driver, Drivers, NoDriver};
pub use files::FileDriver;
pub use formats::Formats;
pub use lvm::LvmDriver;
pub use zfs::ZfsDriver;

use crate::budget::HeldBack;
use crate::runtime::Disk;
use crate::{AgentError, sanitize};

/// Wait after a refused key, doubled up to [`MAX_KEY_WAIT`].
const KEY_WAIT: Duration = Duration::from_secs(5);
const MAX_KEY_WAIT: Duration = Duration::from_secs(300);

/// Org and project in messages to the controller: empty for the platform's volumes.
pub(crate) fn org_project(scope: &Scope) -> Option<(String, String)> {
    match scope {
        Scope::Platform => Some((String::new(), String::new())),
        Scope::Project { org, project } => Some((org.to_string(), project.to_string())),
        Scope::Organization { .. } => None,
    }
}

/// An instance's disks: those open on this node, and what it waits for if not all are.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Disks {
    pub ready: Vec<Disk>,
    pub waiting: Option<String>,
}

/// What the controller assigned: decoded, or nothing at all.
#[derive(Debug, Default, Clone)]
pub struct Assigned {
    pub pools: Vec<StoragePool>,
    pub volumes: Vec<Volume>,
    /// The volumes' types: their disk limits.
    pub volume_types: Vec<VolumeType>,
    /// Instances on this node, with the volumes each lists (in its project).
    pub instances: BTreeMap<Uuid, (Scope, BTreeSet<Name>)>,
    /// Images that this node imports.
    pub images: Vec<Image>,
    pub image_settings: ImageSettings,
}

impl Assigned {
    /// The limits of `v`'s disk, from its type; `None` if the type is not known (then the disk
    /// waits: never without its limits).
    pub fn throttle(&self, v: &Volume) -> Option<Throttle> {
        self.volume_types
            .iter()
            .find(|t| t.metadata.name == v.spec.volume_type)
            .map(|t| t.spec.limits.for_size(v.spec.size_gib))
    }

    /// The instances' volumes, by instance uid.
    pub fn instances(
        list: &[torngat_api::compute::Instance],
    ) -> BTreeMap<Uuid, (Scope, BTreeSet<Name>)> {
        list.iter()
            .map(|i| {
                let names = i
                    .spec
                    .volumes(&i.metadata.name)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                (i.metadata.uid, (i.metadata.scope.clone(), names))
            })
            .collect()
    }
}

/// What the controller sent of storage, as JSON (`crate::synced::Lists`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// `torngat_api::storage::StoragePool`: the node's pools, deleted ones until released.
    pub pools_json: Vec<Vec<u8>>,
    /// `torngat_api::storage::Volume`: placed, ready and deleting volumes on those pools.
    pub volumes_json: Vec<Vec<u8>>,
    /// `torngat_api::storage::VolumeType`: the types of those volumes (their disk limits).
    pub volume_types_json: Vec<Vec<u8>>,
    /// `torngat_api::image::Image`: the images the node imports.
    pub images_json: Vec<Vec<u8>>,
    /// `torngat_api::settings::ImageSettings`.
    pub image_settings_json: Vec<u8>,
}

impl Assigned {
    /// The image being imported here that `v` holds or stages.
    pub fn image_of(&self, v: &Volume) -> Option<&Image> {
        let VolumeOwner::Image { image } = v.status.owner? else {
            return None;
        };
        self.images.iter().find(|i| {
            i.metadata.uid == image
                && i.metadata.scope == v.metadata.scope
                && (image_volume(&i.metadata.name).as_ref() == Ok(&v.metadata.name)
                    || staging_volume(&i.metadata.name).as_ref() == Ok(&v.metadata.name))
        })
    }

    /// `None` if an entry does not decode (a newer controller): then storage is left alone.
    pub fn decode(set: &Sent, instances: BTreeMap<Uuid, (Scope, BTreeSet<Name>)>) -> Option<Self> {
        let (pools, volumes) = (&set.pools_json, &set.volumes_json);
        let decode = |what: &str, e: serde_json::Error| {
            tracing::error!(error = %e, "undecodable {what}: storage is left as it is");
        };
        let pools = pools
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<StoragePool>, _>>()
            .map_err(|e| decode("pool", e))
            .ok()?;
        let volumes = volumes
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<Volume>, _>>()
            .map_err(|e| decode("volume", e))
            .ok()?;
        // One by one: the volumes of a type that does not decode (a newer controller) wait, the
        // others go on.
        let volume_types = set
            .volume_types_json
            .iter()
            .filter_map(|b| {
                serde_json::from_slice::<VolumeType>(b)
                    .map_err(|e| tracing::warn!(error = %e, "undecodable volume type"))
                    .ok()
            })
            .collect();
        let images = set
            .images_json
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<Image>, _>>()
            .map_err(|e| decode("image", e))
            .ok()?;
        // Unknown or missing (another version): the defaults, the strictest.
        let image_settings = serde_json::from_slice(&set.image_settings_json).unwrap_or_else(|e| {
            if !set.image_settings_json.is_empty() {
                tracing::warn!(error = %e, "undecodable image settings: the defaults apply");
            }
            ImageSettings::default()
        });
        Some(Self {
            pools,
            volumes,
            volume_types,
            instances,
            images,
            image_settings,
        })
    }
}

/// The node's storage and what it last told the controller.
#[derive(Debug)]
pub struct Storage<D, C> {
    drivers: D,
    crypt: C,
    cluster: Uuid,
    /// Volumes whose key was refused: when to ask again, the next wait, and why it was refused.
    refused: HashMap<Uuid, (Instant, Duration, String)>,
    pools_reported: HashMap<Uuid, PoolReport>,
    volumes_reported: HashMap<Uuid, VolumeReport>,
    /// Volumes open for an instance on this node, with their size, as of the last pass.
    open: BTreeMap<Uuid, u64>,
    /// Scrubs of each pool, as this agent saw them.
    scrubs: HashMap<Uuid, Scrubs>,
    /// Volumes this process formatted, or began to, and has not opened yet: one that does not open
    /// (or whose format failed) is not formatted again at each pass, until the process restarts.
    formatted_here: BTreeSet<Uuid>,
}

/// What an agent knows of a pool's scrubs, until it restarts (the controller keeps the last end).
#[derive(Debug, Default)]
struct Scrubs {
    /// When it last asked for one (seconds since the epoch), and whether it started. None is asked
    /// for again an interval after one started (even if it was cancelled), or an hour after one
    /// did not.
    asked: Option<(i64, bool)>,
    /// A scrub ran at the last pass.
    running: bool,
    /// When the last one that this agent saw run ended, and the errors it found: for drivers that
    /// keep no time (md).
    ended: Option<(i64, u64)>,
}

impl Scrubs {
    /// `h`, with the end of the last scrub filled in if its driver keeps no time: a scrub that ran
    /// at the last pass and runs no more ended now. One cancelled counts as ended.
    fn note(&mut self, mut h: drv::PoolHealth, now: i64) -> drv::PoolHealth {
        if h.last_scrub_end != 0 {
            return h;
        }
        let running = h
            .scan
            .as_ref()
            .is_some_and(|s| s.kind() == drv::scan::Kind::Scrub);
        if self.running && h.scan.is_none() {
            self.ended = Some((now, h.last_scrub_errors));
        }
        self.running = running;
        (h.last_scrub_end, h.last_scrub_errors) = self.ended.unwrap_or_default();
        h
    }
}

impl<D: Drivers, C: Crypt> Storage<D, C> {
    /// `cluster` marks the pools as this cluster's: see [`cluster_uid`](crate::cluster_uid).
    pub fn new(drivers: D, crypt: C, cluster: Uuid) -> Self {
        Self {
            drivers,
            crypt,
            cluster,
            refused: HashMap::new(),
            pools_reported: HashMap::new(),
            volumes_reported: HashMap::new(),
            open: BTreeMap::new(),
            scrubs: HashMap::new(),
            formatted_here: BTreeSet::new(),
        }
    }

    /// Reports are repeated in a new session: the controller may have missed them.
    pub fn new_session(&mut self) {
        self.pools_reported.clear();
        self.volumes_reported.clear();
        self.open.clear();
    }

    /// `inst`'s disks that are open on this node, in order (its boot disk first), and what it
    /// still waits for. `a` is `None` while storage is not available.
    pub fn disks(&self, a: Option<&Assigned>, inst: &Instance) -> Disks {
        let mut out = Disks::default();
        let name = &inst.metadata.name;
        let names = match inst.spec.volumes(name) {
            Ok(n) => n,
            Err(e) => {
                out.waiting = Some(e.to_string());
                return out;
            }
        };
        if names.is_empty() {
            return out;
        }
        let Some(a) = a else {
            out.waiting = Some("waiting for storage".into());
            return out;
        };
        let boot = inst.spec.boot_volume(name).ok().flatten();
        for n in &names {
            let open = a
                .volumes
                .iter()
                .find(|v| {
                    v.metadata.scope == inst.metadata.scope
                        && v.metadata.name == *n
                        && v.status.attached_to == Some(inst.metadata.uid)
                        // Not before the controller knows it was opened: one that may hold data
                        // is never formatted again.
                        && v.status.formatted
                        // Not before it holds its image.
                        && (v.status.fill.is_none() || v.status.filled)
                })
                .and_then(|v| Some((v, *self.open.get(&v.metadata.uid)?)));
            let limits = open.and_then(|(v, _)| a.throttle(v));
            match (open, limits) {
                (Some((v, size)), Some(throttle)) => out.ready.push(Disk {
                    volume: v.metadata.uid,
                    path: device(v.metadata.uid),
                    boot: boot.as_ref() == Some(n),
                    size,
                    throttle,
                }),
                (Some(_), None) => {
                    out.waiting
                        .get_or_insert_with(|| format!("waiting for the limits of volume {n}"));
                }
                (None, _) => {
                    out.waiting
                        .get_or_insert_with(|| format!("waiting for volume {n}"));
                }
            }
        }
        out
    }

    /// The open volume `name` of `image`: where to read and write it, and its size.
    pub fn image_volume(&self, a: &Assigned, image: &Image, name: &Name) -> Option<(PathBuf, u64)> {
        let v = a.volumes.iter().find(|v| {
            v.metadata.scope == image.metadata.scope
                && v.metadata.name == *name
                && v.status.owner
                    == Some(VolumeOwner::Image {
                        image: image.metadata.uid,
                    })
                // As the controller sees it: then a report that needs it is not refused.
                && v.status.phase == VolumePhase::Ready
                && v.status.formatted
        })?;
        let size = *self.open.get(&v.metadata.uid)?;
        Some((self.crypt.device_of(v.metadata.uid), size))
    }

    /// Volumes open here that are still to be filled from their image's volume, also open here:
    /// (volume uid, image volume's device, volume's device, bytes to copy).
    pub fn fills(&self, a: &Assigned) -> Vec<(Uuid, PathBuf, PathBuf, u64)> {
        a.volumes
            .iter()
            // Not before the controller knows it was opened, as for an instance's disks.
            .filter(|v| {
                !v.status.filled && v.status.formatted && self.open.contains_key(&v.metadata.uid)
            })
            .filter_map(|v| {
                let f = v.status.fill?;
                let src = a.volumes.iter().find(|s| {
                    s.metadata.uid == f.volume
                        && s.status.owner == Some(VolumeOwner::Image { image: f.image })
                })?;
                self.open.get(&src.metadata.uid)?;
                Some((
                    v.metadata.uid,
                    self.crypt.device_of(src.metadata.uid),
                    self.crypt.device_of(v.metadata.uid),
                    f.size_bytes,
                ))
            })
            .collect()
    }

    fn pool(&self, p: &StoragePool) -> drv::Pool {
        drv::Pool {
            uid: p.metadata.uid.to_string(),
            cluster_uid: self.cluster.to_string(),
            source: p.spec.source.clone(),
        }
    }

    /// Brings the node's storage in line with `a`, and tells whether the open volumes or their
    /// sizes changed. Errors end the session; failures of one pool or volume are reported and the
    /// others go on. Reports are sent only as `holdback` allows ([`crate::budget`]); what the
    /// controller refuses for its write budget is sent again, at its latest state, by a later pass.
    pub async fn reconcile(
        &mut self,
        client: &mut ControlClient<Channel>,
        a: &Assigned,
        filled: &BTreeSet<Uuid>,
        fill_error: impl Fn(Uuid) -> Option<String>,
        holdback: &mut HeldBack,
    ) -> Result<bool, AgentError> {
        let mut mine = BTreeMap::new();
        self.scrubs
            .retain(|u, _| a.pools.iter().any(|p| p.metadata.uid == *u));
        for p in &a.pools {
            let r = self.pool_step(p, a).await;
            if !r.released {
                mine.insert(p.metadata.uid, (self.pool(p), p.spec.driver));
            }
            let gives_back = r.released;
            report(
                &mut self.pools_reported,
                p.metadata.uid,
                r,
                gives_back,
                holdback,
                |r| client.report_pool(r),
            )
            .await?;
        }

        let opened = match self.crypt.opened().await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "cannot list the open volumes");
                return Ok(false);
            }
        };
        let pool_of = |v: &Volume| v.status.pool.as_ref().and_then(|r| mine.get(&r.uid));
        let usable = |v: &Volume| {
            pool_of(v).is_some()
                && v.metadata.delete_time.is_none()
                && v.status.phase != VolumePhase::Deleting
        };
        let used = |v: &Volume| {
            usable(v)
                && v.status.attached_to.is_some_and(|i| {
                    a.instances.get(&i).is_some_and(|(scope, names)| {
                        *scope == v.metadata.scope && names.contains(&v.metadata.name)
                    })
                })
        };
        // Images that a used volume is still to be filled from.
        let sources: BTreeSet<Uuid> = a
            .volumes
            .iter()
            .filter(|v| used(v) && !v.status.filled)
            .filter_map(|v| v.status.fill.map(|f| f.volume))
            .collect();
        // In use by an instance on this node that lists it, by an image that this node imports, or
        // to fill such a volume: the only mappings that stay open.
        let keep: BTreeSet<String> = a
            .volumes
            .iter()
            .filter(|v| {
                used(v)
                    || (usable(v) && (a.image_of(v).is_some() || sources.contains(&v.metadata.uid)))
            })
            .map(|v| mapping(v.metadata.uid))
            .collect();
        // Closed first: no longer used, or left open by an agent that stopped. One that does not
        // close (busy) keeps its device attached, so that its deletion fails and is retried.
        let mut open = BTreeMap::new();
        let mut busy = BTreeSet::new();
        for (name, size) in opened {
            if keep.contains(&name) {
                open.insert(name, size);
                continue;
            }
            match self.crypt.close(&name).await {
                Ok(()) => tracing::info!(mapping = %name, "volume closed"),
                Err(e) => {
                    tracing::warn!(mapping = %name, error = %e, "cannot close a volume");
                    busy.insert(name);
                }
            }
        }

        let mut in_use = BTreeMap::new();
        for v in &a.volumes {
            let Some((pool, kind)) = pool_of(v) else {
                continue;
            };
            let name = mapping(v.metadata.uid);
            let use_ = keep.contains(&name).then(|| open.get(&name).copied());
            let Some(mut r) = self.volume_step(client, v, pool, *kind, use_).await else {
                continue;
            };
            if use_.is_some() && r.open {
                in_use.insert(v.metadata.uid, r.size_bytes);
            }
            r.filled =
                v.status.fill.is_some() && (v.status.filled || filled.contains(&v.metadata.uid));
            if v.status.fill.is_some()
                && !r.filled
                && r.message.is_empty()
                && let Some(e) = fill_error(v.metadata.uid)
            {
                r.message = sanitize(&format!("cannot fill it from its image: {e}"));
            }
            // Still open: the controller does not give it to another instance yet.
            r.open |= busy.contains(&name);
            report_volume(&mut self.volumes_reported, v, r, holdback, |r| {
                client.report_volume(r)
            })
            .await?;
        }
        let changed = self.open != in_use;
        self.open = in_use;
        Ok(changed)
    }

    /// Starts a scrub of `p` if one is due.
    async fn maybe_scrub(&mut self, p: &StoragePool, h: &drv::PoolHealth) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let uid = p.metadata.uid;
        let interval = i64::from(p.spec.scrub_interval_days) * DAY;
        // Against the interval as it is now; a time ahead of the clock counts as long ago.
        let recent = |(asked, started): (i64, bool)| {
            (0..if started { interval } else { RETRY_SCRUB }).contains(&now.saturating_sub(asked))
        };
        let asked = self.scrubs.get(&uid).and_then(|s| s.asked);
        if asked.is_some_and(recent) || !scrub_due(p, h, now) {
            return;
        }
        let pool = Some(self.pool(p));
        let name = &p.metadata.name;
        let r = self
            .drivers
            .get(p.spec.driver)
            .scrub_pool(drv::ScrubPoolRequest { pool })
            .await;
        match &r {
            Ok(_) => tracing::info!(pool = %name, "scrub started"),
            Err(s) => {
                tracing::warn!(pool = %name, error = %s.message(), "cannot start a scrub: retried in an hour");
            }
        }
        self.scrubs.entry(uid).or_default().asked = Some((now, r.is_ok()));
    }

    async fn pool_step(&mut self, p: &StoragePool, a: &Assigned) -> PoolReport {
        let mut report = PoolReport {
            name: p.metadata.name.to_string(),
            uid: p.metadata.uid.to_string(),
            ..Default::default()
        };
        let uid = p.metadata.uid;
        let pool = Some(self.pool(p));
        let kind = p.spec.driver;
        if p.metadata.delete_time.is_some() {
            if a.volumes.iter().any(|v| on_pool(v, uid)) {
                report.message = "waits for its volumes to be deleted".into();
                return report;
            }
            match self
                .drivers
                .get(kind)
                .release_pool(drv::ReleasePoolRequest { pool })
                .await
            {
                Ok(_) => report.released = true,
                Err(s) => report.message = sanitize(s.message()),
            }
            return report;
        }
        let r = async {
            self.drivers
                .get(kind)
                .claim_pool(drv::ClaimPoolRequest { pool: pool.clone() })
                .await?;
            let info = self
                .drivers
                .get(kind)
                .get_pool(drv::GetPoolRequest { pool: pool.clone() })
                .await?;
            let found = self
                .drivers
                .get(kind)
                .list_volumes(drv::ListVolumesRequest { pool })
                .await?
                .volumes;
            Ok::<_, tonic::Status>((info, found))
        }
        .await;
        match r {
            Ok((info, found)) => {
                let caps = info.capabilities.unwrap_or_default();
                report.ready = true;
                report.capacity_bytes = info.capacity_bytes;
                report.allocation_unit_bytes = info.allocation_unit_bytes;
                report.snapshots = caps.snapshots;
                report.checksums = caps.checksums;
                let mut health = info.health.unwrap_or_default();
                if caps.scrubs {
                    let now = time::OffsetDateTime::now_utc().unix_timestamp();
                    health = self.scrubs.entry(uid).or_default().note(health, now);
                    self.maybe_scrub(p, &health).await;
                }
                report.health = Some(pool_health(health));
                // Never deleted: the operator looks at them.
                let known = |f: &drv::VolumeInfo| {
                    Uuid::parse_str(&f.uid).is_ok_and(|u| {
                        a.volumes
                            .iter()
                            .any(|v| v.metadata.uid == u && on_pool(v, uid))
                    })
                };
                let unknown: Vec<_> = found.iter().filter(|f| !known(f)).collect();
                for f in &unknown {
                    tracing::warn!(pool = %p.metadata.name, volume = %f.uid, "unknown volume in a pool: left as it is");
                }
                if !unknown.is_empty() {
                    report.message = format!(
                        "{} volume(s) on the storage that the platform does not know, left as they are",
                        unknown.len()
                    );
                }
            }
            Err(s) => report.message = sanitize(s.message()),
        }
        report
    }

    /// What to report on `v`, or `None` if there is nothing to do yet. `use_` is set while an
    /// instance on this node uses it, with the size of its open mapping if there is one.
    async fn volume_step(
        &mut self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
        pool: &drv::Pool,
        kind: StorageDriver,
        use_: Option<Option<u64>>,
    ) -> Option<VolumeReport> {
        let (org, project) = org_project(&v.metadata.scope)?;
        let mut report = VolumeReport {
            org,
            project,
            name: v.metadata.name.to_string(),
            uid: v.metadata.uid.to_string(),
            ..Default::default()
        };
        let r = match v.status.phase {
            VolumePhase::Deleting => self.delete(v, pool, kind, &mut report).await,
            VolumePhase::Placed | VolumePhase::Ready if v.status.granted_bytes > 0 => {
                self.make(client, v, pool, kind, use_, &mut report).await
            }
            _ => return None,
        };
        if let Err(e) = r {
            tracing::warn!(volume = %v.metadata.uid, error = %e, "volume step failed");
            report.message = sanitize(&e);
        }
        Some(report)
    }

    /// Its mapping was closed before.
    async fn delete(
        &self,
        v: &Volume,
        pool: &drv::Pool,
        kind: StorageDriver,
        report: &mut VolumeReport,
    ) -> Result<(), String> {
        no_format_running(v.metadata.uid)?;
        let (pool, uid) = (Some(pool.clone()), v.metadata.uid.to_string());
        self.drivers
            .get(kind)
            .detach_volume(drv::DetachVolumeRequest {
                pool: pool.clone(),
                uid: uid.clone(),
            })
            .await
            .map_err(msg)?;
        self.drivers
            .get(kind)
            .delete_volume(drv::DeleteVolumeRequest { pool, uid })
            .await
            .map_err(msg)?;
        report.deleted = true;
        Ok(())
    }

    /// Creates and grows the device; opens it while in use, formatting it the first time.
    async fn make(
        &mut self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
        pool: &drv::Pool,
        kind: StorageDriver,
        use_: Option<Option<u64>>,
        report: &mut VolumeReport,
    ) -> Result<(), String> {
        let (pool, uid) = (Some(pool.clone()), v.metadata.uid);
        // Nothing of it is done while a format of it runs (left by a pass that was dropped): its
        // device is not created, grown, detached or formatted again under the format (#235); the
        // only check of it here, as passes run one at a time and a format starts only below.
        // Until it ends, the report says so and keeps what the controller has: the device exists
        // (a format runs on it), and its size is not shown smaller than it is.
        if let Err(why) = no_format_running(uid) {
            report.created = true;
            report.size_bytes = v.status.size_bytes;
            report.formatted = v.status.formatted;
            return Err(why);
        }
        let want = v.status.granted_bytes.saturating_add(LUKS_HEADER_BYTES);
        let mut size = self
            .drivers
            .get(kind)
            .create_volume(drv::CreateVolumeRequest {
                pool: pool.clone(),
                uid: uid.to_string(),
                size_bytes: want,
            })
            .await
            .map_err(msg)?
            .size_bytes;
        if size < want {
            size = self
                .drivers
                .get(kind)
                .grow_volume(drv::GrowVolumeRequest {
                    pool: pool.clone(),
                    uid: uid.to_string(),
                    size_bytes: want,
                })
                .await
                .map_err(msg)?
                .size_bytes;
        }
        let usable = size.saturating_sub(LUKS_HEADER_BYTES);
        report.created = true;
        report.size_bytes = usable;
        report.formatted = v.status.formatted;

        let Some(open) = use_ else {
            // Its mapping was closed before.
            self.drivers
                .get(kind)
                .detach_volume(drv::DetachVolumeRequest {
                    pool,
                    uid: uid.to_string(),
                })
                .await
                .map_err(msg)?;
            return Ok(());
        };
        let name = mapping(uid);
        if let Some(open) = open {
            // Open, so formatted; the instance sees the mapping's size until it follows.
            report.formatted = true;
            report.open = true;
            report.size_bytes = open.min(usable);
            if open < usable {
                let key = self.key(client, v).await?;
                self.crypt.resize(&name, &key).await?;
                report.size_bytes = usable;
            }
            return Ok(());
        }
        let attached = self
            .drivers
            .get(kind)
            .attach_volume(drv::AttachVolumeRequest {
                pool,
                uid: uid.to_string(),
            })
            .await
            .map_err(msg)?;
        // Kinds that a newer driver may answer with are refused.
        let dev = match attached.device {
            Some(drv::attach_volume_response::Device::Block(b)) if b.path.starts_with('/') => {
                PathBuf::from(b.path)
            }
            _ => return Err("the driver answered with an unknown kind of device".into()),
        };
        if v.status.format_started && !v.status.formatted {
            // Its record says this node began formatting it, and it was not reported opened.
            // Opened first, with its key: a format that completed opens, and is never wiped (a
            // stop before the report, a store restored from before `formatted`). One that does not
            // open is wiped and formatted again only if its header, read without writing, has no
            // key slot (a format that was cut: it never held data); anything else is an error on
            // the volume.
            let running = Formats::process()
                .start(uid)
                .map_err(|w| w.message().to_owned())?;
            let key = self.key(client, v).await?;
            if let Err(e) = self.crypt.open(&dev, &name, &key).await {
                // Formatted here already: another format would not make it open.
                if self.formatted_here.contains(&uid) {
                    return Err(e);
                }
                let wipe = match self.crypt.key_slots(&dev).await? {
                    // The same blank rule as a first format: its first 16 MiB are zero, nothing to
                    // wipe (also the first format itself, which comes this way).
                    luks2::Slots::Blank => false,
                    luks2::Slots::NoKeySlot => true,
                    luks2::Slots::KeySlot => {
                        return Err(format!(
                            "{e}: its encryption header has a key slot, or cannot be judged: it \
                             is not formatted again"
                        ));
                    }
                };
                // Before the format: one that keeps failing is not done again at each pass.
                self.formatted_here.insert(uid);
                self.format(running, dev.clone(), key.clone(), wipe).await?;
                tracing::info!(volume = %uid, "volume formatted");
                self.crypt.open(&dev, &name, &key).await?;
            }
            self.formatted_here.remove(&uid);
        } else {
            match self.crypt.header(&dev).await? {
                crypt::Header::Blank if v.status.formatted => {
                    return Err(
                        "the encryption header is gone: the volume is not formatted again".into(),
                    );
                }
                crypt::Header::Blank => {
                    // The key first (the controller makes its record): a store that has the
                    // format record has the key too. Formatted once the controller has stored the
                    // record (read back at a later pass).
                    self.key(client, v).await?;
                    report.format_started = true;
                    report.message = "waiting for the controller to store the format record".into();
                    return Ok(());
                }
                crypt::Header::Luks => {
                    let key = self.key(client, v).await?;
                    self.crypt.open(&dev, &name, &key).await?;
                }
                crypt::Header::Other => {
                    return Err(
                        "unknown data where the encryption header goes: the volume is not formatted"
                            .into(),
                    );
                }
            }
        }
        // Only once it opened.
        report.formatted = true;
        report.open = true;
        tracing::info!(volume = %uid, "volume opened");
        Ok(())
    }

    /// Formats `dev`, the device of the volume that `running` holds, after wiping its header area
    /// if `wipe` (it is not blank), in a task of its own: a pass that is dropped (a session that
    /// ends) does not cut it, and a daemon stop waits for it.
    async fn format(
        &self,
        running: formats::FormatRunning<'static>,
        dev: PathBuf,
        key: Zeroizing<Vec<u8>>,
        wipe: bool,
    ) -> Result<(), String> {
        let crypt = self.crypt.clone();
        tokio::spawn(async move {
            let _running = running;
            if wipe {
                crypt.wipe(&dev).await?;
            }
            crypt.format(&dev, &key).await
        })
        .await
        .map_err(|e| format!("the format stopped: {e}"))?
    }

    /// The volume's key, unless it was refused a short while ago.
    async fn key(
        &mut self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let uid = v.metadata.uid;
        // The reason stays in the message while the node waits: it is what the operator needs.
        if let Some((until, _, why)) = self.refused.get(&uid)
            && Instant::now() < *until
        {
            return Err(format!("{why} (waiting before asking again)"));
        }
        let Some((org, project)) = org_project(&v.metadata.scope) else {
            return Err("neither a project's nor the platform's volume".into());
        };
        let r = client
            .get_volume_key(VolumeKeyRequest {
                org,
                project,
                name: v.metadata.name.to_string(),
                uid: uid.to_string(),
            })
            .await;
        match r {
            Ok(r) => {
                self.refused.remove(&uid);
                let key = Zeroizing::new(r.into_inner().key);
                if key.len() != 32 {
                    return Err("the controller answered with a key of the wrong size".into());
                }
                Ok(key)
            }
            Err(s) => {
                let wait = self
                    .refused
                    .get(&uid)
                    .map_or(KEY_WAIT, |(_, w, _)| (*w * 2).min(MAX_KEY_WAIT));
                let why = format!("key refused: {}", s.message());
                self.refused
                    .insert(uid, (Instant::now() + wait, wait, why.clone()));
                Err(why)
            }
        }
    }
}

/// A format left running by a pass that was dropped ends before its device is detached, deleted or
/// grown: it is not taken away or changed under it.
fn no_format_running(uid: Uuid) -> Result<(), String> {
    if Formats::process().running(uid) {
        return Err("waits for the format of the volume to end".into());
    }
    Ok(())
}

const DAY: i64 = 86_400;
/// After a scrub that did not start.
const RETRY_SCRUB: i64 = 3600;

/// Whether a scrub of `p` is due at `now` (seconds since the epoch): it is on, the pool works,
/// nothing scans it, and the last scrub (as the driver or the controller knows it) ended an
/// interval ago or was never seen.
fn scrub_due(p: &StoragePool, h: &drv::PoolHealth, now: i64) -> bool {
    use drv::pool_health::State;
    let days = i64::from(p.spec.scrub_interval_days);
    // Ended "in the future": a clock was ahead then, and the time says nothing.
    let believed = |t: i64| {
        if t > now.saturating_add(MAX_SCRUB_AHEAD_SECS) {
            0
        } else {
            t
        }
    };
    let kept = p
        .status
        .health
        .last_scrub_time
        .map_or(0, |t| t.unix_timestamp());
    let last = believed(h.last_scrub_end).max(believed(kept));
    days > 0
        && matches!(h.state(), State::Healthy | State::Degraded)
        && h.scan.is_none()
        && (last == 0 || now.saturating_sub(last) >= days * DAY)
}

/// What the driver said, bounded for the controller.
fn pool_health(mut h: drv::PoolHealth) -> drv::PoolHealth {
    if let Some(s) = &mut h.scan {
        s.percent = s.percent.min(100);
    }
    h.last_scrub_end = h.last_scrub_end.max(0);
    h.message = sanitize(&h.message);
    h
}

fn msg(s: tonic::Status) -> String {
    s.message().to_owned()
}

fn on_pool(v: &Volume, pool: Uuid) -> bool {
    v.status.pool.as_ref().is_some_and(|r| r.uid == pool)
}

/// Whether `r` gives back the volume `v` as the controller holds it: its blocks gone, or closed
/// while the controller has it open.
fn volume_gives_back(v: &Volume, r: &VolumeReport) -> bool {
    r.deleted || (v.status.open && !r.open)
}

/// Sends the report `r` of volume `v` ([`report`]). While it says that a format started and the
/// controller does not hold that of `v` yet, it is sent even when it is the last one sent (a
/// controller that dropped it): a format waits for its record, so the report goes again at each
/// pass until it is stored.
async fn report_volume<F>(
    sent: &mut HashMap<Uuid, VolumeReport>,
    v: &Volume,
    r: VolumeReport,
    holdback: &mut HeldBack,
    send: impl FnOnce(VolumeReport) -> F,
) -> Result<(), AgentError>
where
    F: std::future::Future<Output = Result<tonic::Response<ReportResponse>, tonic::Status>>,
{
    if r.format_started && !v.status.format_started {
        sent.remove(&v.metadata.uid);
    }
    let gives_back = volume_gives_back(v, &r);
    report(sent, v.metadata.uid, r, gives_back, holdback, send).await
}

/// Sends `r` unless it was the last one sent for `uid`, or `holdback` holds it back (it does not
/// hold back one that `gives_back`). A report that the controller refused concerns that object
/// only: the others go on. One refused for the write budget is not marked as sent.
async fn report<R: PartialEq + Clone, F>(
    sent: &mut HashMap<Uuid, R>,
    uid: Uuid,
    r: R,
    gives_back: bool,
    holdback: &mut HeldBack,
    send: impl FnOnce(R) -> F,
) -> Result<(), AgentError>
where
    F: std::future::Future<Output = Result<tonic::Response<ReportResponse>, tonic::Status>>,
{
    use tonic::Code;
    let now = tokio::time::Instant::now;
    if sent.get(&uid) == Some(&r) || !holdback.allows(gives_back, now()) {
        return Ok(());
    }
    match send(r.clone()).await {
        Ok(_) => {
            holdback.taken();
            sent.insert(uid, r);
            Ok(())
        }
        Err(s) if holdback.refused(&s, now(), crate::backoff::spread_seed()) => Ok(()),
        Err(s)
            if matches!(
                s.code(),
                Code::InvalidArgument
                    | Code::PermissionDenied
                    | Code::NotFound
                    | Code::FailedPrecondition
            ) =>
        {
            tracing::warn!(%uid, status = %s, "report rejected");
            Ok(())
        }
        Err(s) => Err(s.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use drv::pool_health::State;

    fn pool(days: u32, kept: Option<i64>) -> StoragePool {
        let status = match kept {
            Some(t) => serde_json::json!({"health": {"last_scrub_time":
                time::OffsetDateTime::from_unix_timestamp(t).unwrap()
                    .format(&time::format_description::well_known::Rfc3339).unwrap()}}),
            None => serde_json::json!({}),
        };
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "p1", "scope": Scope::Platform},
            "spec": {"node": "n1", "driver": "zfs", "source": "tank", "scrub_interval_days": days},
            "status": status,
        }))
        .unwrap()
    }

    fn health(state: State, last: i64, scan: bool) -> drv::PoolHealth {
        drv::PoolHealth {
            state: state.into(),
            last_scrub_end: last,
            scan: scan.then(|| drv::Scan {
                kind: drv::scan::Kind::Resilver.into(),
                percent: 3,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn scrubs_are_due_after_their_interval() {
        let now = 100 * DAY;
        // Never scrubbed, or an interval ago.
        assert!(scrub_due(
            &pool(30, None),
            &health(State::Healthy, 0, false),
            now
        ));
        assert!(scrub_due(
            &pool(30, None),
            &health(State::Degraded, now - 30 * DAY, false),
            now
        ));
        assert!(!scrub_due(
            &pool(30, None),
            &health(State::Healthy, now - 29 * DAY, false),
            now
        ));
        // The controller's time counts when the driver lost it (a resilver ran since).
        assert!(!scrub_due(
            &pool(30, Some(now - DAY)),
            &health(State::Healthy, 0, false),
            now
        ));
        // Off, scanning, faulted or not known.
        assert!(!scrub_due(
            &pool(0, None),
            &health(State::Healthy, 0, false),
            now
        ));
        assert!(!scrub_due(
            &pool(30, None),
            &health(State::Healthy, 0, true),
            now
        ));
        assert!(!scrub_due(
            &pool(30, None),
            &health(State::Faulted, 0, false),
            now
        ));
        assert!(!scrub_due(
            &pool(30, None),
            &health(State::Unspecified, 0, false),
            now
        ));
        // A last scrub far "in the future" (a clock was ahead) is not believed.
        let ahead = |t| scrub_due(&pool(30, None), &health(State::Healthy, t, false), now);
        assert!(ahead(now + DAY));
        assert!(!ahead(now + 60));
        // One far ahead does not hide the other.
        assert!(!scrub_due(
            &pool(30, Some(now - DAY)),
            &health(State::Healthy, now + 400 * DAY, false),
            now
        ));
    }

    #[test]
    fn scrub_ends_are_noted_when_the_driver_keeps_no_time() {
        let mut s = Scrubs::default();
        let check = |percent| drv::PoolHealth {
            scan: Some(drv::Scan {
                kind: drv::scan::Kind::Scrub.into(),
                percent,
            }),
            last_scrub_errors: 4,
            ..health(State::Healthy, 0, false)
        };
        assert_eq!(s.note(check(10), 100).last_scrub_end, 0);
        assert_eq!(s.note(check(90), 200).last_scrub_end, 0);
        // Done: ended now, and stays so.
        let mut done = health(State::Healthy, 0, false);
        done.last_scrub_errors = 4;
        let h = s.note(done.clone(), 300);
        assert_eq!((h.last_scrub_end, h.last_scrub_errors), (300, 4));
        let h = s.note(health(State::Healthy, 0, false), 400);
        assert_eq!((h.last_scrub_end, h.last_scrub_errors), (300, 4));
        // A rebuild is not a scrub.
        let h = s.note(health(State::Degraded, 0, true), 500);
        let h2 = s.note(health(State::Healthy, 0, false), 600);
        assert_eq!((h.last_scrub_end, h2.last_scrub_end), (300, 300));
        // A driver's own time is left as it is.
        assert_eq!(
            s.note(health(State::Healthy, 50, false), 700)
                .last_scrub_end,
            50
        );
    }

    fn object<T: serde::de::DeserializeOwned>(
        name: &str,
        spec: serde_json::Value,
        status: serde_json::Value,
    ) -> T {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7(), "generation": 1},
            "spec": spec,
            "status": status,
        }))
        .unwrap()
    }

    /// Storage on no driver, with `open` open as of its last pass.
    fn storage(open: &[&Volume]) -> Storage<NoDriver, FakeCrypt> {
        let mut s = Storage::new(NoDriver, FakeCrypt::default(), Uuid::now_v7());
        s.open = open.iter().map(|v| (v.metadata.uid, GIB)).collect();
        s
    }

    const GIB: u64 = 1 << 30;

    /// Nothing writes to a volume before the controller has `formatted`: one that opened but whose
    /// report is not stored yet may still be formatted again (its record says this node began
    /// formatting it and did not report it opened).
    #[test]
    fn an_instance_gets_a_disk_only_once_the_controller_has_formatted() {
        let inst: Instance = object(
            "i1",
            serde_json::json!({"vcpus": 1, "memory_mib": 256, "disks": [{"volume": "v1"}]}),
            serde_json::json!({}),
        );
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "attached_to": inst.metadata.uid,
                "format_started": true}),
        );
        let fast: VolumeType = object(
            "fast",
            serde_json::json!({"pools": ["p1"]}),
            serde_json::json!(null),
        );
        let assigned = |v: &Volume| Assigned {
            volumes: vec![v.clone()],
            volume_types: vec![fast.clone()],
            ..Default::default()
        };
        let s = storage(&[&v]);
        let disks = s.disks(Some(&assigned(&v)), &inst);
        assert!(disks.ready.is_empty());
        assert_eq!(disks.waiting.as_deref(), Some("waiting for volume v1"));
        v.status.formatted = true;
        let disks = s.disks(Some(&assigned(&v)), &inst);
        assert_eq!(disks.ready.len(), 1);
        assert_eq!(disks.waiting, None);
    }

    #[test]
    fn a_fill_writes_only_once_the_controller_has_formatted() {
        let image = Uuid::now_v7();
        let mut src: Volume = object(
            "image-vol",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "formatted": true, "owner": {"image": image}}),
        );
        src.status.owner = Some(VolumeOwner::Image { image });
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "format_started": true,
                "fill": {"image": image, "volume": src.metadata.uid, "size_bytes": 1024}}),
        );
        let assigned = |v: &Volume| Assigned {
            volumes: vec![src.clone(), v.clone()],
            ..Default::default()
        };
        let s = storage(&[&src, &v]);
        assert!(s.fills(&assigned(&v)).is_empty());
        v.status.formatted = true;
        let fills = s.fills(&assigned(&v));
        assert_eq!(fills.len(), 1);
        assert_eq!(fills[0].0, v.metadata.uid);
    }

    #[test]
    fn health_goes_to_the_controller_bounded() {
        let mut h = health(State::Degraded, -5, true);
        h.scan.as_mut().unwrap().percent = 250;
        h.message = "a\nb".into();
        let r = pool_health(h);
        assert_eq!(r.state(), State::Degraded);
        assert_eq!((r.scan.unwrap().percent, r.last_scrub_end), (100, 0));
        assert_eq!(r.message, "a b");
    }

    /// What [`report`] does with a send that answers `answer`: its result, whether `send` was
    /// called, and whether the report is now marked as sent.
    async fn sent_with(
        holdback: &mut HeldBack,
        gives_back: bool,
        answer: Result<(), tonic::Status>,
    ) -> (bool, bool, bool) {
        let mut sent = HashMap::new();
        let uid = Uuid::now_v7();
        let called = std::cell::Cell::new(false);
        let r = report(&mut sent, uid, 1u8, gives_back, holdback, |_| {
            called.set(true);
            std::future::ready(answer.map(|()| tonic::Response::new(ReportResponse {})))
        })
        .await;
        (r.is_ok(), called.get(), sent.contains_key(&uid))
    }

    fn exhausted(ms: &str) -> tonic::Status {
        let mut s = tonic::Status::resource_exhausted("too many writes");
        let v = ms.parse().unwrap();
        s.metadata_mut()
            .insert(torngat_proto::leader::RETRY_AFTER, v);
        s
    }

    /// A report that a format started is sent again at each pass until the controller has stored
    /// it, also when the report is the same as the last one sent (a controller that dropped the
    /// first one); once stored, it is not sent again.
    #[tokio::test]
    async fn format_started_is_sent_again_until_it_is_stored() {
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready"}),
        );
        let r = VolumeReport {
            format_started: true,
            ..Default::default()
        };
        let mut sent = HashMap::new();
        let mut holdback = HeldBack::default();
        // One pass, as `reconcile` sends a volume's report: whether `send` was called.
        let mut pass = async |v: &Volume| {
            let called = std::cell::Cell::new(false);
            report_volume(&mut sent, v, r.clone(), &mut holdback, |_| {
                called.set(true);
                std::future::ready(Ok(tonic::Response::new(ReportResponse {})))
            })
            .await
            .unwrap();
            called.get()
        };
        assert!(pass(&v).await, "the first report");
        // The controller dropped it: its volume still has no record.
        assert!(pass(&v).await, "sent again");
        assert!(pass(&v).await, "and again, until stored");
        v.status.format_started = true;
        assert!(!pass(&v).await, "stored: not sent again");
    }

    /// A pool or volume report refused for the write budget (or cut by the controller's timeout)
    /// does not end the session and is not marked as sent; until the hint is over, no charged
    /// report is sent, and one that gives back is.
    #[tokio::test(start_paused = true)]
    async fn a_refused_storage_report_keeps_the_session_and_holds_back_the_charged_ones() {
        let mut h = HeldBack::default();
        assert_eq!(
            sent_with(&mut h, false, Err(exhausted("5000"))).await,
            (true, true, false)
        );
        assert_eq!(sent_with(&mut h, false, Ok(())).await, (true, false, false));
        assert_eq!(sent_with(&mut h, true, Ok(())).await, (true, true, true));
        tokio::time::advance(std::time::Duration::from_millis(6250)).await;
        assert_eq!(sent_with(&mut h, false, Ok(())).await, (true, true, true));
        let mut h = HeldBack::default();
        assert_eq!(
            sent_with(&mut h, false, Err(tonic::Status::cancelled("cut"))).await,
            (true, true, false)
        );
        assert!(h.until().is_some());
        // Any other error still ends the session, as before.
        let mut h = HeldBack::default();
        let r = sent_with(&mut h, false, Err(tonic::Status::unavailable("x"))).await;
        assert_eq!(r, (false, true, false));
        assert!(h.until().is_none());
    }

    /// A volume report gives back once its blocks are gone, or once it is closed while the
    /// controller has it open; a pool's once it is `released` (in [`Storage::reconcile`]).
    #[test]
    fn a_volume_gives_back_when_deleted_or_closed() {
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "open": true}),
        );
        let r = |deleted, open| VolumeReport {
            deleted,
            open,
            ..Default::default()
        };
        assert!(volume_gives_back(&v, &r(false, false)));
        assert!(!volume_gives_back(&v, &r(false, true)));
        assert!(volume_gives_back(&v, &r(true, false)));
        v.status.open = false;
        assert!(!volume_gives_back(&v, &r(false, false)));
        assert!(!volume_gives_back(&v, &r(false, true)));
        assert!(volume_gives_back(&v, &r(true, false)));
    }
}

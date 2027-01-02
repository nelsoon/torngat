//! The node's storage from one pass to the next: the walk of its pools and volumes, the step of a
//! pool, its scrubs, and what instances and images are given of the open volumes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tonic::transport::Channel;
use torngat_api::Name;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::storage::{
    Grant, MAX_SCRUB_AHEAD_SECS, StorageDriver, StoragePool, Volume, VolumeMode, VolumeOwner,
    VolumePhase, VolumeUse,
};
use torngat_proto::storage::v1 as drv;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{PoolReport, VolumeReport};
use uuid::Uuid;

use super::assigned::{Assigned, Disks};
use super::crypt::{Crypt, Mapping, device, mapping};
use super::driver::{Attachment, Driver, Drivers};
use super::report::{report, report_volume};
use crate::budget::HeldBack;
use crate::runtime::Disk;
use crate::{AgentError, sanitize};

/// The node's storage and what it last told the controller.
#[derive(Debug)]
pub struct Storage<D, C> {
    tools: Tools<D, C>,
    cluster: Uuid,
    /// The last report sent of each pool (`None`: to send again).
    pools_reported: HashMap<Uuid, Option<PoolReport>>,
    /// What the agent keeps of each volume, lent whole to the volume's step.
    volumes: HashMap<Uuid, VolumeState>,
    /// Volumes open on this node, as of their last step: their size, and what they are open for.
    open: BTreeMap<Uuid, (u64, VolumeUse)>,
    /// Scrubs of each pool, as this agent saw them.
    scrubs: HashMap<Uuid, Scrubs>,
}

/// What a volume's step acts through: the pools' drivers and the encryption.
#[derive(Debug)]
pub(super) struct Tools<D, C> {
    pub(super) drivers: D,
    pub(super) crypt: C,
}

/// What the agent keeps of one volume from one of its steps to the next, in one value (#503): a
/// step is lent it whole, and nothing else holds any of it.
#[derive(Debug, Default)]
pub(super) struct VolumeState {
    /// Its key was refused.
    pub(super) refused: Option<Refused>,
    /// The last report sent of it (`None`: to send again).
    reported: Option<VolumeReport>,
    /// This process formatted it, or began to, and has not opened it yet: one that does not open
    /// (or whose format failed) is not formatted again at each pass, until the process restarts.
    pub(super) formatted_here: bool,
}

/// A key that was refused.
#[derive(Debug)]
pub(super) struct Refused {
    /// The epoch it was asked for at: that of another grant is asked for at once.
    pub(super) epoch: u64,
    /// When to ask again, and how long this wait is.
    pub(super) until: Instant,
    pub(super) wait: Duration,
    pub(super) why: String,
}

/// What a step may do with a volume's mapping.
#[derive(Debug, Clone, Copy)]
pub(super) enum Use<'a> {
    /// It may be open under this grant: with the size of the mapping opened for it, if there is one.
    Granted(&'a Grant, Option<u64>),
    /// Nothing uses it here, and it is closed.
    Unused,
    /// Open for another use than the one granted now, or for an unknown one, and it does not close:
    /// nothing is done with the volume until it does.
    Busy,
}

impl VolumeState {
    /// Nothing to keep: neither a refusal nor a format of this process, nor a report.
    fn is_empty(&self) -> bool {
        self.refused.is_none() && self.reported.is_none() && !self.formatted_here
    }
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
            tools: Tools { drivers, crypt },
            cluster,
            pools_reported: HashMap::new(),
            volumes: HashMap::new(),
            open: BTreeMap::new(),
            scrubs: HashMap::new(),
        }
    }

    /// Reports are repeated in a new session: the controller may have missed them.
    pub fn new_session(&mut self) {
        self.pools_reported.clear();
        for s in self.volumes.values_mut() {
            s.reported = None;
        }
        self.volumes.retain(|_, s| !s.is_empty());
        self.open.clear();
    }

    /// `v`, as `a` has it, if it is open here under the grant that stands: its size, and what for.
    fn open_as_granted(&self, a: &Assigned, v: &Volume) -> Option<(u64, VolumeUse)> {
        let grant = a.grant_of(v).filter(|g| !g.ending)?;
        let open = self.open.get(&v.metadata.uid)?;
        (open.1 == grant.used_for).then_some(*open)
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
                .and_then(|v| {
                    let (size, used_for) = self.open_as_granted(a, v)?;
                    (used_for == VolumeUse::Instance(inst.metadata.uid)).then_some((v, size))
                });
            let limits = open.and_then(|(v, _)| a.throttle(v));
            match (open, limits) {
                (Some((v, size)), Some(throttle)) => out.ready.push(Disk {
                    volume: v.metadata.uid,
                    attachment: Attachment::writable(device(v.metadata.uid)),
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
        let (size, used_for) = self.open_as_granted(a, v)?;
        if used_for != VolumeUse::Import(image.metadata.uid) {
            return None;
        }
        Some((self.tools.crypt.device_of(v.metadata.uid), size))
    }

    /// Volumes open here that are still to be filled from their image's volume, also open here:
    /// (volume uid, image volume's device, volume's device, bytes to copy).
    pub fn fills(&self, a: &Assigned) -> Vec<(Uuid, PathBuf, PathBuf, u64)> {
        a.volumes
            .iter()
            // Not before the controller knows it was opened, as for an instance's disks.
            .filter(|v| {
                !v.status.filled
                    && v.status.formatted
                    && self
                        .open_as_granted(a, v)
                        .is_some_and(|(_, u)| u.mode() == VolumeMode::Writer)
            })
            .filter_map(|v| {
                let f = v.status.fill?;
                let src = a.volumes.iter().find(|s| {
                    s.metadata.uid == f.volume
                        && s.status.owner == Some(VolumeOwner::Image { image: f.image })
                })?;
                let (_, used_for) = self.open_as_granted(a, src)?;
                if used_for != VolumeUse::Read(f.image) {
                    return None;
                }
                Some((
                    v.metadata.uid,
                    self.tools.crypt.device_of(src.metadata.uid),
                    self.tools.crypt.device_of(v.metadata.uid),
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

    /// Brings the node's storage in line with what the controller assigns, and tells whether the
    /// open volumes or their sizes changed. Errors end the session; failures of one pool or volume
    /// are reported and the others go on. Reports are sent only as `holdback` allows
    /// ([`crate::budget`]); what the controller refuses for its write budget is sent again, at its
    /// latest state, by a later pass.
    ///
    /// Each step (a pool, a volume, then the mappings of volumes no longer listed) decides on the
    /// newest view, taken from `newest` when it begins and used to its end (#503): an order
    /// withdrawn meanwhile is not carried out from the next step on. The pass walks pools, then
    /// volumes, by uid; one no longer listed is skipped, one listed behind the walk is for the next
    /// pass. `newest` answering `None` (no view, the stream ended, the session's view changed in
    /// what storage cannot follow inside a pass) ends the pass before its next step.
    pub async fn reconcile(
        &mut self,
        client: &mut ControlClient<Channel>,
        newest: impl Fn() -> Option<Arc<Assigned>>,
        filled: &BTreeSet<Uuid>,
        fill_error: impl Fn(Uuid) -> Option<String>,
        holdback: &mut HeldBack,
    ) -> Result<bool, AgentError> {
        let Some(a) = newest() else {
            return Ok(false);
        };
        self.scrubs
            .retain(|u, _| a.pools.iter().any(|p| p.metadata.uid == *u));
        // Pools not released in this pass, and their driver.
        let mut mine = BTreeMap::new();
        let mut after = None;
        loop {
            // Ended before its last pool: the pools not stepped are not this pass's, and the
            // volumes on them would be taken for unknown (their mappings closed). The next pass
            // walks again.
            let Some(a) = newest() else {
                return Ok(false);
            };
            let Some(p) = next_after(&a.pools, after, |p| p.metadata.uid) else {
                break;
            };
            let uid = p.metadata.uid;
            after = Some(uid);
            let r = self.pool_step(p, &a).await;
            if !r.released {
                mine.insert(uid, (self.pool(p), p.spec.driver));
            }
            let gives_back = r.released;
            report(
                self.pools_reported.entry(uid).or_default(),
                uid,
                r,
                gives_back,
                holdback,
                |r| client.report_pool(r),
            )
            .await?;
        }

        let opened = match self.tools.crypt.opened().await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "cannot list the open volumes");
                return Ok(false);
            }
        };
        let before = self.open.clone();
        // Volumes open for an instance after their step, and the mappings of the volumes stepped.
        let (mut in_use, mut stepped) = (BTreeMap::new(), BTreeSet::new());
        let mut after = None;
        let walked = loop {
            let Some(a) = newest() else { break false };
            let Some(v) = next_after(&a.volumes, after, |v| v.metadata.uid) else {
                break true;
            };
            let uid = v.metadata.uid;
            after = Some(uid);
            let Some(on) = pool_of(&mine, v) else {
                continue;
            };
            let name = mapping(uid);
            stepped.insert(name.clone());
            let granted = granted(&a, &mine, v);
            // Closed first: no longer used, or open for another use than the grant's or for an unknown
            // one, also one left by an agent that stopped.
            let open = opened.get(&name);
            let stays = open.filter(|m| granted.is_some_and(|g| is_under(m, g)));
            let busy = open.is_some() && stays.is_none() && !self.tools.close(&name).await;
            let use_ = match granted {
                _ if busy => Use::Busy,
                Some(g) => Use::Granted(g, stays.map(|m| m.size)),
                None => Use::Unused,
            };
            let state = self.volumes.entry(uid).or_default();
            let Some(mut r) = self.tools.volume_step(client, v, on, use_, state).await else {
                continue;
            };
            if let Some(g) = granted.filter(|_| r.open) {
                in_use.insert(uid, (r.size_bytes, g.used_for));
            }
            r.filled = v.status.fill.is_some() && (v.status.filled || filled.contains(&uid));
            if v.status.fill.is_some()
                && !r.filled
                && r.message.is_empty()
                && let Some(e) = fill_error(uid)
            {
                r.message = sanitize(&format!("cannot fill it from its image: {e}"));
            }
            // What the controller may take from this: the grant that was read, and only what is open
            // under it. One that is still open is not given to another use yet.
            let read = a.grant_of(v);
            if let Some(g) = read {
                (r.epoch, r.used_for) = (g.epoch, Some(said(g.used_for)));
            }
            r.open |= busy && read.zip(open).is_some_and(|(g, m)| is_under(m, g));
            r.released &= read.is_some_and(|g| g.ending);
            report_volume(&mut state.reported, v, r, holdback, |r| {
                client.report_volume(r)
            })
            .await?;
        };
        // The mappings of volumes not stepped (no longer listed, or left by an agent that
        // stopped): closed unless the newest view keeps them. Those of the volumes stepped were
        // decided at their step.
        if walked && let Some(a) = newest() {
            for (name, open) in opened.iter().filter(|(n, _)| !stepped.contains(*n)) {
                let kept = |v: &Volume| {
                    mapping(v.metadata.uid) == *name
                        && granted(&a, &mine, v).is_some_and(|g| is_under(open, g))
                };
                if !a.volumes.iter().any(kept) {
                    self.tools.close(name).await;
                }
            }
        }
        // A pass that ended early keeps what it knows of the volumes it did not step.
        if walked {
            self.open.clear();
        } else {
            self.open.retain(|u, _| !stepped.contains(&mapping(*u)));
        }
        self.open.extend(in_use);
        Ok(self.open != before)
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
            .tools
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
                .tools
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
            self.tools
                .drivers
                .get(kind)
                .claim_pool(drv::ClaimPoolRequest { pool: pool.clone() })
                .await?;
            let info = self
                .tools
                .drivers
                .get(kind)
                .get_pool(drv::GetPoolRequest { pool: pool.clone() })
                .await?;
            let found = self
                .tools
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

/// The pools a pass did not release, with their driver.
type Mine = BTreeMap<Uuid, (drv::Pool, StorageDriver)>;

/// The pool of `v`, if the pass did not release it.
fn pool_of<'a>(mine: &'a Mine, v: &Volume) -> Option<&'a (drv::Pool, StorageDriver)> {
    v.status.pool.as_ref().and_then(|r| mine.get(&r.uid))
}

/// Whether the mapping `m` is the one that `g` allows: opened for its use, and in its mode. The use
/// decides, not the epoch: a store restored from a backup gives the same number again. One opened for
/// an unknown use is of no grant.
fn is_under(m: &Mapping, g: &Grant) -> bool {
    m.read_only == (g.mode == VolumeMode::Reader) && m.used_for == Some(g.used_for)
}

/// What a volume is granted for, as a report says it.
fn said(used_for: VolumeUse) -> torngat_proto::v1::VolumeUse {
    use torngat_proto::v1::volume_use::For;
    let of = match used_for {
        VolumeUse::Instance(u) => For::Instance(u.to_string()),
        VolumeUse::Import(u) => For::Import(u.to_string()),
        VolumeUse::Read(u) => For::Read(u.to_string()),
    };
    torngat_proto::v1::VolumeUse { r#for: Some(of) }
}

/// The grant under which `v` is open here on `a`, if it is to be: this node's, not ending, and its
/// use is here: an instance on this node that lists the volume, an image that this node imports, or a
/// volume of such an instance that is to be filled from it.
fn granted<'a>(a: &Assigned, mine: &Mine, v: &'a Volume) -> Option<&'a Grant> {
    let usable = |v: &Volume| {
        pool_of(mine, v).is_some()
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
    // A used volume is still to be filled from it.
    let a_source = || {
        a.volumes.iter().any(|w| {
            used(w) && !w.status.filled && w.status.fill.is_some_and(|f| f.volume == v.metadata.uid)
        })
    };
    let grant = a.grant_of(v).filter(|g| !g.ending)?;
    let here = match grant.used_for {
        VolumeUse::Instance(i) => used(v) && v.status.attached_to == Some(i),
        VolumeUse::Import(i) => {
            usable(v) && a.image_of(v).is_some_and(|image| image.metadata.uid == i)
        }
        VolumeUse::Read(i) => {
            usable(v) && v.status.owner == Some(VolumeOwner::Image { image: i }) && a_source()
        }
    };
    here.then_some(grant)
}

/// Of `items`, the one with the smallest uid above `after` (the smallest, without `after`).
fn next_after<T>(items: &[T], after: Option<Uuid>, uid: impl Fn(&T) -> Uuid) -> Option<&T> {
    items
        .iter()
        .filter(|i| after.is_none_or(|a| uid(i) > a))
        .min_by_key(|i| uid(i))
}

fn on_pool(v: &Volume, pool: Uuid) -> bool {
    v.status.pool.as_ref().is_some_and(|r| r.uid == pool)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::storage::crypt::FakeCrypt;
    use crate::storage::driver::NoDriver;
    use crate::storage::testing::{self, GIB, NODE, exhausted, grant, here, object};
    use drv::pool_health::State;
    use torngat_api::Scope;
    use torngat_api::storage::{LUKS_HEADER_BYTES, VolumeType};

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

    /// Not the scope of any [`object`].
    fn another_project() -> Scope {
        Scope::Project {
            org: Name::new("acme").unwrap(),
            project: Name::new("other").unwrap(),
        }
    }

    /// A volume that is formatted and ready, with `status` besides.
    fn ready_volume(name: &str, mut status: serde_json::Value) -> Volume {
        status["phase"] = "ready".into();
        status["formatted"] = true.into();
        let spec = serde_json::json!({"volume_type": "fast", "size_gib": 1});
        object(name, spec, status)
    }

    /// Storage on no driver, with `open` open as of its last pass, each for what it is granted for.
    fn storage(open: &[&Volume]) -> Storage<NoDriver, FakeCrypt> {
        let mut s = Storage::new(NoDriver, FakeCrypt::default(), Uuid::now_v7());
        let used_for = |v: &Volume| v.status.grants[0].used_for;
        s.open = open
            .iter()
            .map(|v| (v.metadata.uid, (GIB, used_for(v))))
            .collect();
        s
    }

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
        grant(&mut v, VolumeUse::Instance(inst.metadata.uid));
        let fast: VolumeType = object(
            "fast",
            serde_json::json!({"pools": ["p1"]}),
            serde_json::json!(null),
        );
        let assigned = |v: &Volume| Assigned {
            node: Some(NODE),
            pools: vec![here()],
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
        // Nor one that is open here for another use than the grant's, or whose grant ends.
        let mut ending = v.clone();
        ending.status.grants[0].ending = true;
        let mut others = v.clone();
        grant(&mut others, VolumeUse::Instance(Uuid::now_v7()));
        for other in [ending, others] {
            let disks = s.disks(Some(&assigned(&other)), &inst);
            assert_eq!(disks.ready.len(), 0, "{:?}", other.status.grants);
        }
    }

    /// Of the volumes open on the node, an instance gets those of its own project that it lists and
    /// that the controller attached to it, and no other.
    #[test]
    fn an_instance_gets_only_the_volumes_it_lists_that_are_attached_to_it() {
        let inst: Instance = object(
            "i1",
            serde_json::json!({"vcpus": 1, "memory_mib": 256,
                "disks": [{"volume": "own"}, {"volume": "others"}, {"volume": "free"}]}),
            serde_json::json!({}),
        );
        let volume = |name: &str, attached: Option<Uuid>| -> Volume {
            let mut v = object(
                name,
                serde_json::json!({"volume_type": "fast", "size_gib": 1}),
                serde_json::json!({"phase": "ready", "formatted": true, "attached_to": attached}),
            );
            // All are open here, the free one for the instance too.
            let user = attached.unwrap_or(inst.metadata.uid);
            grant(&mut v, VolumeUse::Instance(user));
            v
        };
        // First, so that it is the one found if the name were enough.
        let mut elsewhere = volume("own", Some(inst.metadata.uid));
        elsewhere.metadata.scope = another_project();
        let volumes = [
            elsewhere,
            volume("own", Some(inst.metadata.uid)),
            volume("others", Some(Uuid::now_v7())),
            volume("free", None),
            volume("unlisted", Some(inst.metadata.uid)),
        ];
        let fast = object(
            "fast",
            serde_json::json!({"pools": ["p1"]}),
            serde_json::json!(null),
        );
        let s = storage(&volumes.iter().collect::<Vec<_>>());
        let a = Assigned {
            node: Some(NODE),
            pools: vec![here()],
            volumes: volumes.to_vec(),
            volume_types: vec![fast],
            ..Default::default()
        };
        let disks = s.disks(Some(&a), &inst);
        let ready: Vec<Uuid> = disks.ready.iter().map(|d| d.volume).collect();
        assert_eq!(ready, [volumes[1].metadata.uid]);
        assert_eq!(disks.waiting.as_deref(), Some("waiting for volume others"));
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
        grant(&mut src, VolumeUse::Read(image));
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "format_started": true,
                "fill": {"image": image, "volume": src.metadata.uid, "size_bytes": 1024}}),
        );
        grant(&mut v, VolumeUse::Instance(Uuid::now_v7()));
        let assigned = |v: &Volume| Assigned {
            node: Some(NODE),
            pools: vec![here()],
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

    /// #503 PR 2s: a pool walk that ends early (no view for one of its steps, then a view
    /// again, as an `assigned` that does not decode and then one that does) ends the pass: no
    /// volume is stepped and no mapping is closed, so the mapping of a volume on a pool not
    /// stepped, which an instance uses, stays open.
    #[tokio::test]
    async fn a_pool_walk_that_ends_early_ends_the_pass() {
        let pool = |name: &str| -> StoragePool {
            object(
                name,
                serde_json::json!({"node": "n1", "driver": "zfs", "source": name}),
                serde_json::json!({"node_uid": NODE}),
            )
        };
        let (p1, p2) = (pool("p1"), pool("p2"));
        assert!(p1.metadata.uid < p2.metadata.uid, "p1 is stepped first");
        let inst = Uuid::now_v7();
        let v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready", "attached_to": inst, "formatted": true,
                "epoch": 1, "grants": [testing::granted(VolumeUse::Instance(inst))],
                "granted_bytes": GIB, "pool": {"name": "p2", "uid": p2.metadata.uid}}),
        );
        let name = mapping(v.metadata.uid);
        let a = Arc::new(Assigned {
            node: Some(NODE),
            pools: vec![p1, p2],
            volumes: vec![v.clone()],
            instances: [(
                inst,
                (Scope::Platform, BTreeSet::from([v.metadata.name.clone()])),
            )]
            .into(),
            ..Default::default()
        });
        let crypt = FakeCrypt::default();
        crypt
            .state()
            .open
            .insert(name.clone(), PathBuf::from("/nonexistent"));
        let mut s = Storage::new(NoDriver, crypt.clone(), Uuid::now_v7());
        // The third view asked for, that of the second pool's step, is none; every other is `a`.
        let asked = std::cell::Cell::new(0);
        let newest = || {
            asked.set(asked.get() + 1);
            (asked.get() != 3).then(|| a.clone())
        };
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        // Reports held back: none is sent (no controller here).
        let mut holdback = HeldBack::default();
        assert!(holdback.refused(&exhausted("60000"), tokio::time::Instant::now(), 0));
        let changed = s
            .reconcile(
                &mut client,
                newest,
                &BTreeSet::new(),
                |_| None,
                &mut holdback,
            )
            .await
            .unwrap();
        assert!(!changed);
        assert_eq!(asked.get(), 3, "no step is taken past the missing view");
        assert!(s.volumes.is_empty(), "no volume is stepped");
        assert!(
            crypt.state().open.contains_key(&name),
            "the mapping on a pool not stepped stays open"
        );
    }

    /// Without a view of storage (it cannot be read, or an entry does not decode) a pass does
    /// nothing: a mapping no volume is known for stays open. The control: with an empty view, it
    /// is closed.
    #[tokio::test]
    async fn without_a_view_a_pass_changes_nothing() {
        let crypt = FakeCrypt::default();
        let name = mapping(Uuid::now_v7());
        let open = |c: &FakeCrypt| c.state().open.contains_key(&name);
        crypt
            .state()
            .open
            .insert(name.clone(), PathBuf::from("/nonexistent"));
        let mut s = Storage::new(NoDriver, crypt.clone(), Uuid::now_v7());
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        // The third view asked for is that of the walk of the volumes.
        type View = fn(u32) -> bool;
        let cases: [(&str, View, bool); 3] = [
            ("no view", |_| false, true),
            ("none for a moment of the walk", |asked| asked != 3, true),
            ("an empty view", |_| true, false),
        ];
        for (what, seen, stays) in cases {
            let asked = std::cell::Cell::new(0);
            s.reconcile(
                &mut client,
                || {
                    asked.set(asked.get() + 1);
                    seen(asked.get()).then(Arc::default)
                },
                &BTreeSet::new(),
                |_| None,
                &mut HeldBack::default(),
            )
            .await
            .unwrap();
            assert_eq!(open(&crypt), stays, "{what}");
        }
    }

    /// The image's volume `source`, granted to import it if `images` are imported here.
    fn source_for(source: &Volume, images: &[Image]) -> Volume {
        let mut source = source.clone();
        if !images.is_empty() {
            let VolumeUse::Read(image) = source.status.grants[0].used_for else {
                unreachable!()
            };
            source.status.grants = vec![testing::granted(VolumeUse::Import(image))];
        }
        source
    }

    /// What keeps a volume's mapping open, each with its control: an instance on this node that
    /// lists it and has it attached; an image this node imports, for its own two volumes; such an
    /// instance's volume still to be filled, for the image volume it is filled from. Never one
    /// being deleted, nor one on a pool the pass released.
    #[test]
    fn a_volume_is_open_only_for_an_instance_an_import_or_a_fill_here() {
        let (inst, image) = (Uuid::now_v7(), Uuid::now_v7());
        let pool = drv::Pool {
            uid: Uuid::now_v7().to_string(),
            ..Default::default()
        };
        let on: Uuid = pool.uid.parse().unwrap();
        let mine: Mine = [(on, (pool, StorageDriver::Lvm))].into();
        let on_pool = |name: &str, status: serde_json::Value| -> Volume {
            let mut v = ready_volume(name, status);
            v.status.pool = Some(torngat_api::storage::PoolRef {
                name: Name::new("p1").unwrap(),
                uid: on,
            });
            v
        };
        let granted_for = |used_for| serde_json::json!([testing::granted(used_for)]);
        let source = on_pool(
            "debian-image",
            serde_json::json!({"owner": {"image": image}, "epoch": 1,
                "grants": granted_for(VolumeUse::Read(image))}),
        );
        let used = on_pool(
            "disk",
            serde_json::json!({"attached_to": inst, "epoch": 1,
                "grants": granted_for(VolumeUse::Instance(inst)),
                "fill": {"image": image, "volume": source.metadata.uid, "size_bytes": 1}}),
        );
        let importing: Image = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "debian", "scope": Scope::Platform, "uid": image, "generation": 1},
            "spec": {"volume_type": "fast", "source": {"checksum": {"sha256": "ab".repeat(32)}}},
            "status": {"phase": "importing"},
        }))
        .unwrap();
        let mut pool = here();
        pool.metadata.uid = on;
        let view = |disk: &Volume, lists: &str, images: &[Image]| Assigned {
            node: Some(NODE),
            pools: vec![pool.clone()],
            // Granted as the controller grants it: to import it, or to fill from it.
            volumes: vec![source_for(&source, images), disk.clone()],
            instances: [(
                inst,
                (Scope::Platform, BTreeSet::from([Name::new(lists).unwrap()])),
            )]
            .into(),
            images: images.to_vec(),
            ..Default::default()
        };
        // Whether the disk, and the image volume, stay open.
        let keeps = |a: &Assigned, v: &Volume| granted(a, &mine, v).is_some();
        let kept = |a: &Assigned, disk: &Volume| (keeps(a, disk), keeps(a, &a.volumes[0]));

        assert_eq!(kept(&view(&used, "disk", &[]), &used), (true, true));
        assert_eq!(kept(&view(&used, "other", &[]), &used), (false, false));
        let with = |f: fn(&mut Volume)| {
            let mut v = used.clone();
            f(&mut v);
            kept(&view(&v, "disk", &[]), &v)
        };
        assert_eq!(with(|v| v.status.filled = true), (true, false), "filled");
        let gone = with(|v| v.status.attached_to = Some(Uuid::now_v7()));
        assert_eq!(gone, (false, false), "of an instance not here");
        let across = with(|v| v.metadata.scope = another_project());
        assert_eq!(across, (false, false), "of another project");
        let deleting = with(|v| v.status.phase = VolumePhase::Deleting);
        assert_eq!(deleting, (false, false), "being deleted");
        let ending = with(|v| v.status.grants[0].ending = true);
        assert_eq!(ending, (false, true), "its grant ends");
        let none = with(|v| v.status.grants.clear());
        assert_eq!(none, (false, true), "not granted");
        let other = with(|v| v.status.grants[0].node_uid = Uuid::now_v7());
        assert_eq!(other, (false, true), "granted to another node");
        let before = with(|v| v.status.epoch = 2);
        assert_eq!(before, (false, true), "granted at an epoch before");
        let elsewhere = with(|v| v.status.pool.as_mut().unwrap().uid = Uuid::now_v7());
        assert_eq!(elsewhere, (false, false), "on a pool released");

        // The image's own volume while it is imported here, not another image's.
        let mut other = importing.clone();
        other.metadata.uid = Uuid::now_v7();
        for (images, open) in [([importing], true), ([other], false)] {
            let a = view(&used, "other", &images);
            assert_eq!(kept(&a, &used), (false, open));
        }
    }

    /// An instance gets no boot disk that is not filled from its image yet, and a fill copies only
    /// from the volume the controller recorded, which that image owns.
    #[test]
    fn an_unfilled_boot_disk_is_not_given_and_is_filled_only_from_its_image() {
        let image = Uuid::now_v7();
        let inst: Instance = object(
            "web",
            serde_json::json!({"vcpus": 1, "memory_mib": 256,
                "boot_disk": {"volume_type": "fast", "size_gib": 1}}),
            serde_json::json!({}),
        );
        let mut source = ready_volume(
            "debian-image",
            serde_json::json!({"owner": {"image": image}}),
        );
        grant(&mut source, VolumeUse::Read(image));
        let mut boot = ready_volume(
            "web-boot",
            serde_json::json!({"attached_to": inst.metadata.uid,
                "fill": {"image": image, "volume": source.metadata.uid, "size_bytes": 1024}}),
        );
        grant(&mut boot, VolumeUse::Instance(inst.metadata.uid));
        let s = storage(&[&source, &boot]);
        // How many disks the instance gets, and how many copies run, with these two volumes.
        let with = |source: &Volume, boot: &Volume| {
            let a = Assigned {
                node: Some(NODE),
                pools: vec![here()],
                volumes: vec![source.clone(), boot.clone()],
                volume_types: vec![object(
                    "fast",
                    serde_json::json!({"pools": ["p1"]}),
                    serde_json::json!(null),
                )],
                ..Default::default()
            };
            (s.disks(Some(&a), &inst).ready.len(), s.fills(&a).len())
        };
        assert_eq!(with(&source, &boot), (0, 1), "being filled");
        let mut filled = boot.clone();
        filled.status.filled = true;
        assert_eq!(with(&source, &filled), (1, 0), "filled");
        let mut others = source.clone();
        others.status.owner = Some(VolumeOwner::Image {
            image: Uuid::now_v7(),
        });
        assert_eq!(with(&others, &boot), (0, 0), "another image's volume");
        others.status.owner = None;
        assert_eq!(with(&others, &boot), (0, 0), "a volume of no image");
        let mut another = boot.clone();
        another.status.fill.as_mut().unwrap().volume = boot.metadata.uid;
        assert_eq!(with(&source, &another), (0, 0), "not the one recorded");
    }

    /// Which open mapping is the grant's: by what it was opened for and its mode, never by the epoch.
    /// One of which nothing is kept is of no grant.
    #[test]
    fn an_open_mapping_is_the_grant_s_by_its_use_and_its_mode() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut v = ready_volume("v1", serde_json::json!({}));
        let open = |used_for, read_only| Mapping {
            size: GIB,
            read_only,
            used_for,
        };
        grant(&mut v, VolumeUse::Instance(a));
        let g = v.status.grants[0].clone();
        assert!(is_under(&open(Some(VolumeUse::Instance(a)), false), &g));
        for (what, used_for, read_only) in [
            ("another instance", Some(VolumeUse::Instance(b)), false),
            ("another use", Some(VolumeUse::Import(a)), false),
            ("the other mode", Some(VolumeUse::Instance(a)), true),
            ("an unknown use", None, false),
        ] {
            assert!(!is_under(&open(used_for, read_only), &g), "{what}");
        }
    }

    /// A volume that is open under its grant stays so when its driver fails: an instance keeps its
    /// disk, and an image that is copied stays readable.
    #[tokio::test]
    async fn a_driver_that_fails_takes_no_open_volume_away() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("v1");
        let file = std::fs::File::create(&dev).unwrap();
        file.set_len(GIB + LUKS_HEADER_BYTES).unwrap();
        let (user, image) = (Uuid::now_v7(), Uuid::now_v7());
        let mut source = ready_volume(
            "image",
            serde_json::json!({"granted_bytes": GIB, "owner": {"image": image}}),
        );
        grant(&mut source, VolumeUse::Read(image));
        let mut disk = ready_volume(
            "disk",
            serde_json::json!({"granted_bytes": GIB, "attached_to": user,
                "fill": {"image": image, "volume": source.metadata.uid, "size_bytes": 1}}),
        );
        grant(&mut disk, VolumeUse::Instance(user));
        let crypt = FakeCrypt::default();
        let open = [&source, &disk].map(|v| {
            let (name, used_for) = (mapping(v.metadata.uid), v.status.grants[0].used_for);
            crypt.state().open.insert(name.clone(), dev.clone());
            let read_only = used_for.mode() == VolumeMode::Reader;
            crypt.state().uses.insert(name, (used_for, read_only));
            (v.metadata.uid, (GIB, used_for))
        });
        let names = BTreeSet::from([disk.metadata.name.clone()]);
        let a = Arc::new(Assigned {
            node: Some(NODE),
            pools: vec![here()],
            volumes: vec![source, disk],
            instances: [(user, (Scope::Platform, names))].into(),
            ..Default::default()
        });
        let mut s = Storage::new(NoDriver, crypt, Uuid::now_v7());
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        // Reports held back: none is sent (no controller here).
        let mut holdback = HeldBack::default();
        assert!(holdback.refused(&exhausted("60000"), tokio::time::Instant::now(), 0));
        let none = BTreeSet::new();
        let view = || Some(a.clone());
        let pass = s.reconcile(&mut client, view, &none, |_| None, &mut holdback);
        pass.await.unwrap();
        assert_eq!(s.open, BTreeMap::from(open));
        assert_eq!(s.fills(&a).len(), 1, "the copy goes on");
    }
}

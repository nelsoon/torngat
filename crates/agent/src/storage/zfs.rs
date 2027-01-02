//! ZFS driver: a pool is a ZFS pool that the operator made; a volume is a thick zvol in it,
//! `<pool>/torngat-<uid>`.
//!
//! - The pool's root dataset is marked with the user property `torngat:pool=<cluster>:<pool>`;
//!   volumes carry the same mark, set on them (not inherited). Only zvols with this name and their
//!   own mark are ever changed, and the pool is never created, changed otherwise or destroyed.
//! - Volumes are thick (their space is reserved), `sync=standard`, without compression (they hold
//!   encrypted data) and with only metadata cached (the guest caches its data). `volmode=dev`: the
//!   host never looks for partitions in them. A new zvol reads as zeros: nothing to wipe.
//! - Deleting overwrites the first 16 MiB (the encryption header) through an exclusive open, which
//!   fails while the volume is opened (its decrypted mapping holds it), then destroys it. ZFS
//!   writes the zeros elsewhere (copy on write): the old header stays on the disks until its space
//!   is reused, and is no use without the volume's key. A volume with snapshots is not deleted:
//!   they would keep its header.
//! - Pools are not imported at boot (nothing is opened because a disk is there). A pool that is
//!   not imported is imported when asked for: found only in the search directory
//!   (`/dev/disk/by-id`, where tenants' decrypted volumes never appear), never forced (a pool last
//!   used by another machine stays out), not mounted, without a cache file. One on a tenant's
//!   volume or on a zvol is exported again and refused.
//! - A zvol's device exists as long as the zvol does: attached = its device is there; detaching
//!   changes nothing.
//! - Health comes from `zpool status`; a scrub is started on request and never stopped.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tonic::{Code, Status};
use torngat_api::storage::LUKS_HEADER_BYTES;
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

use super::crypt::kernel_read_only;
use super::driver::{
    Driver, Marked, number, pool_ids, reads_only, run_tool, volume_uid, what, write_zeros,
};

const ZFS: &str = "/usr/sbin/zfs";
const ZPOOL: &str = "/usr/sbin/zpool";
const UDEVADM: &str = "/usr/bin/udevadm";
const PREFIX: &str = "torngat-";
const MARK: &str = "torngat:pool";
/// Volumes are multiples of their block size.
const BLOCK: u64 = 16 << 10;
/// How long udev may take to make a new volume's device link, or to stop looking at a volume.
const DEVICE_WAIT: Duration = Duration::from_secs(10);
/// Where pools are looked for, by default.
const SEARCH: &str = "/dev/disk/by-id";

/// Whether this node has ZFS (an image built with it).
pub fn available() -> bool {
    Path::new(ZFS).exists() && Path::new(ZPOOL).exists()
}

#[derive(Debug, Clone)]
pub struct ZfsDriver {
    /// Where pools to import are looked for.
    search: PathBuf,
}

impl Default for ZfsDriver {
    fn default() -> Self {
        Self::new(SEARCH)
    }
}

impl ZfsDriver {
    /// Looks for pools to import in `search` only.
    pub fn new(search: impl Into<PathBuf>) -> Self {
        Self {
            search: search.into(),
        }
    }
}

/// Runs `tool ARGS`: stdout, or the error from stderr.
async fn run(tool: &str, args: &[&str]) -> Result<String, Status> {
    let out = run_tool(tool, args, &[]).await?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(status(&format!("{}: {err}", what(tool, args))))
}

fn status(msg: &str) -> Status {
    let lower = msg.to_lowercase();
    let has = |n: &[&str]| n.iter().any(|n| lower.contains(n));
    if has(&["out of space", "greater than available", "exceeds"]) {
        Status::resource_exhausted(msg)
    } else if has(&["does not exist", "no such pool"]) {
        Status::not_found(msg)
    } else if has(&["already exists"]) {
        Status::already_exists(msg)
    } else if has(&["busy", "has children", "use '-r'"]) {
        Status::failed_precondition(msg)
    } else {
        Status::internal(msg)
    }
}

async fn zfs(args: &[&str]) -> Result<String, Status> {
    run(ZFS, args).await
}

/// Tab-separated lines of `-H` output.
fn rows(out: &str) -> impl Iterator<Item = Vec<&str>> {
    out.lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').collect())
}

/// From the value and source of `torngat:pool`: only a mark set on the dataset itself counts.
fn marked(value: &str, source: &str, mark: &str) -> Marked {
    if source != "local" {
        Marked::Not
    } else if value == mark {
        Marked::Ours
    } else {
        Marked::Other
    }
}

/// The pool's name and this pool's mark.
fn target(pool: &Option<Pool>) -> Result<(String, String), Status> {
    let (source, cluster, uid) = pool_ids(pool)?;
    Ok((source, format!("{cluster}:{uid}")))
}

/// Rounded up to whole blocks.
fn blocks(bytes: u64) -> Result<u64, Status> {
    bytes
        .checked_next_multiple_of(BLOCK)
        .ok_or_else(|| Status::invalid_argument("size too large"))
}

/// `zfs get` of the mark and `extra` properties of `target` (and of its volumes `depth` deep):
/// `name, property, value, source` rows.
async fn props(target: &str, depth: Option<&str>, extra: &str) -> Result<String, Status> {
    let fields = format!("{MARK},{extra}");
    let mut a = vec!["get", "-H", "-p", "-o", "name,property,value,source"];
    if let Some(d) = depth {
        a.extend(["-r", "-d", d, "-t", "volume"]);
    }
    a.extend([fields.as_str(), target]);
    zfs(&a).await
}

/// How the pool is marked, if it is there.
async fn root_mark(name: &str, mark: &str) -> Result<Marked, Status> {
    let out = props(name, None, "name").await?;
    rows(&out)
        .find(|r| r.get(1) == Some(&MARK))
        .and_then(|r| Some(marked(r.get(2)?, r.get(3)?, mark)))
        .ok_or_else(|| Status::internal("zfs get: unexpected output"))
}

/// The pool's vdevs that are decrypted volumes of this platform or zvols, from
/// `zpool status -P -L`.
fn foreign_vdevs(status: &str) -> Vec<String> {
    let dm_name = |base: &str| std::fs::read_to_string(format!("/sys/block/{base}/dm/name")).ok();
    status
        .split_whitespace()
        .filter(|w| w.starts_with("/dev/"))
        .filter(|dev| {
            let base = Path::new(dev)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            super::crypt::tenant_device(base, dm_name(base).as_deref())
        })
        .map(str::to_owned)
        .collect()
}

/// The health of pool `name` from `zpool status -j --json-int`.
fn health(json: &str, name: &str) -> Result<PoolHealth, Status> {
    use pool_health::State;
    let bad = || Status::internal("zpool status: unexpected output");
    let all: Value = serde_json::from_str(json).map_err(|_| bad())?;
    let pool = &all["pools"][name];
    let int = |v: &Value| v.as_u64().unwrap_or_default();
    let mut h = PoolHealth::default();
    // The devices: errors, and those not working.
    let mut down = 0u64;
    let mut stack: Vec<&Value> = pool["vdevs"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .collect();
    while let Some(v) = stack.pop() {
        match v["vdevs"].as_object() {
            Some(children) => stack.extend(children.values()),
            None => {
                h.read_errors = h.read_errors.saturating_add(int(&v["read_errors"]));
                h.write_errors = h.write_errors.saturating_add(int(&v["write_errors"]));
                h.checksum_errors = h.checksum_errors.saturating_add(int(&v["checksum_errors"]));
                down += u64::from(v["state"].as_str() != Some("ONLINE"));
            }
        }
    }
    let lost = int(&pool["error_count"]);
    let errors = h
        .read_errors
        .saturating_add(h.write_errors)
        .saturating_add(h.checksum_errors);
    let state = match pool["state"].as_str().ok_or_else(bad)? {
        "ONLINE" if lost == 0 && errors == 0 => State::Healthy,
        "ONLINE" | "DEGRADED" => State::Degraded,
        _ => State::Faulted,
    };
    h.state = state.into();
    let mut why = Vec::new();
    if down > 0 {
        why.push(format!("{down} device(s) not online"));
    }
    if errors > 0 {
        why.push(format!("{errors} device error(s)"));
    }
    if lost > 0 {
        why.push(format!("permanent errors in {lost} file(s) or block(s)"));
    }
    if state != State::Healthy {
        if why.is_empty() {
            why.push(format!(
                "pool {}",
                pool["state"].as_str().unwrap_or("?").to_lowercase()
            ));
        }
        h.message = why.join(", ");
    }
    let scan = &pool["scan_stats"];
    let kind = match scan["function"].as_str() {
        Some("SCRUB") => scan::Kind::Scrub,
        Some("RESILVER") => scan::Kind::Resilver,
        _ => scan::Kind::Unspecified,
    };
    match scan["state"].as_str() {
        Some("SCANNING") if kind != scan::Kind::Unspecified => {
            let total = int(&scan["to_examine"]).saturating_sub(int(&scan["skipped"]));
            let done = int(&scan["issued"]);
            let percent = if total == 0 {
                0
            } else {
                (u128::from(done) * 100 / u128::from(total)).min(100)
            };
            h.scan = Some(Scan {
                kind: kind.into(),
                percent: u32::try_from(percent).unwrap_or(100),
            });
        }
        Some("FINISHED") if kind == scan::Kind::Scrub => {
            h.last_scrub_end = i64::try_from(int(&scan["end_time"])).unwrap_or_default();
            h.last_scrub_errors = int(&scan["errors"]);
        }
        _ => {}
    }
    Ok(h)
}

impl ZfsDriver {
    /// How the pool is marked; a pool that is not imported is imported first. A pool on volumes
    /// of this platform is refused, on every call: however it came to be imported.
    async fn pool_mark(&self, name: &str, mark: &str) -> Result<Marked, Status> {
        match root_mark(name, mark).await {
            Err(e) if e.code() == Code::NotFound => self.import(name, mark, e).await?,
            r => {
                r?;
            }
        }
        // A tenant can write a pool's label inside its volume: never take such a pool. If its
        // status cannot be read, this call fails (the pool is not exported: it may be fine).
        let foreign = foreign_vdevs(&run(ZPOOL, &["status", "-P", "-L", name]).await?);
        if !foreign.is_empty() {
            // ZFS can deadlock when a pool goes while its zvols' devices are still being made.
            let _ = run_tool(UDEVADM, &["settle", "--timeout=10"], &[]).await;
            let exported = run(ZPOOL, &["export", name]).await;
            tracing::warn!(pool = name, vdevs = ?foreign, exported = exported.is_ok(), "pool on volumes of this platform refused");
            return Err(Status::failed_precondition(
                "the ZFS pool is on volumes of this platform: refused",
            ));
        }
        root_mark(name, mark).await
    }

    /// Imports the pool, which `zfs` did not find (`missing`).
    async fn import(&self, name: &str, mark: &str, missing: Status) -> Result<(), Status> {
        let search = self
            .search
            .to_str()
            .ok_or_else(|| Status::internal("search directory"))?;
        let import = run(
            ZPOOL,
            &["import", "-N", "-d", search, "-o", "cachefile=none", name],
        )
        .await;
        let Err(i) = import else {
            tracing::info!(pool = name, "pool imported");
            return Ok(());
        };
        tracing::debug!(pool = name, error = %i.message(), "pool not imported");
        // Imported meanwhile (another call), or still not there.
        match root_mark(name, mark).await {
            Err(e) if e.code() == Code::NotFound => Err(Status::not_found(format!(
                "{}; {}",
                missing.message(),
                i.message()
            ))),
            r => r.map(|_| ()),
        }
    }

    /// The pool, if it carries this pool's mark.
    async fn group(&self, pool: &Option<Pool>) -> Result<Group, Status> {
        let (name, mark) = target(pool)?;
        if self.pool_mark(&name, &mark).await? != Marked::Ours {
            return Err(Status::failed_precondition(
                "the ZFS pool is not marked as this pool",
            ));
        }
        Ok(Group { name, mark })
    }
}

/// One of this pool's volumes.
#[derive(Debug, PartialEq, Eq)]
struct Zvol {
    uid: Uuid,
    size: u64,
    reserved: u64,
}

/// A pool marked as the request's.
struct Group {
    name: String,
    mark: String,
}

impl Group {
    fn path(&self, uid: Uuid) -> String {
        format!("{}/{PREFIX}{uid}", self.name)
    }

    fn link(&self, uid: Uuid) -> String {
        format!("/dev/zvol/{}", self.path(uid))
    }

    /// This pool's volumes: zvols directly under the root dataset, named for a uid, with this
    /// pool's mark set on them.
    async fn volumes(&self) -> Result<Vec<Zvol>, Status> {
        let out = props(&self.name, Some("1"), "volsize,refreservation").await?;
        Ok(ours(&out, &self.name, &self.mark))
    }

    /// This pool's volume `uid`, if there is one. One with that name but not this pool's mark is
    /// refused.
    async fn volume(&self, uid: Uuid) -> Result<Option<Zvol>, Status> {
        let path = self.path(uid);
        let out = match props(&path, Some("0"), "volsize,refreservation").await {
            Err(e) if e.code() == Code::NotFound => {
                // The pool itself may be gone meanwhile: not taken as "no such volume".
                zfs(&["list", "-H", "-o", "name", &self.name]).await?;
                return Ok(None);
            }
            r => r?,
        };
        if out.trim().is_empty() {
            return Err(Status::failed_precondition(
                "a dataset with this name is not a volume",
            ));
        }
        match ours(&out, &self.name, &self.mark).pop() {
            Some(v) => Ok(Some(v)),
            None => Err(Status::failed_precondition(
                "a zvol with this name is not this pool's",
            )),
        }
    }

    /// The volume's device, if udev made it.
    async fn device(&self, uid: Uuid) -> Option<String> {
        use std::os::unix::fs::FileTypeExt;
        let dev = tokio::fs::canonicalize(self.link(uid)).await.ok()?;
        let m = tokio::fs::metadata(&dev).await.ok()?;
        if !m.file_type().is_block_device() {
            return None;
        }
        dev.to_str().map(str::to_owned)
    }

    /// The volume's device, once udev made it and the kernel has it in the mode asked for.
    ///
    /// `zfs set readonly` changes the device's mode first and stores the property after that, and ZFS
    /// reads the property again at each opening of a device that nobody has open. So an opening in
    /// between (udev looks at a device after each write and each change of mode) puts the last mode
    /// back, until the device is closed. Hence the check, made with the device held open: the mode
    /// seen then cannot change any more, as every later reading is of the property now stored. The
    /// flag alone, read without opening, can be right just before such an opening turns it back.
    async fn device_in_mode(&self, uid: Uuid, read_only: bool) -> Result<String, Status> {
        let mode = if read_only {
            "readonly=on"
        } else {
            "readonly=off"
        };
        zfs(&["set", mode, &self.path(uid)]).await?;
        let deadline = tokio::time::Instant::now() + DEVICE_WAIT;
        loop {
            let why = match self.device(uid).await {
                None => "no device yet".to_owned(),
                Some(dev) => match kernel_read_only(Path::new(&dev)).await {
                    Ok(ro) if ro == read_only => return Ok(dev),
                    Ok(_) => "still open in its last mode".to_owned(),
                    Err(e) => e.to_string(),
                },
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(Status::unavailable(format!("{}: {why}", self.link(uid))));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// From `zfs get -o name,property,value,source torngat:pool,volsize,refreservation`: the volumes
/// named for a uid directly under `pool`, with `mark` set on them.
fn ours(out: &str, pool: &str, mark: &str) -> Vec<Zvol> {
    #[derive(Default)]
    struct Seen {
        ours: bool,
        size: Option<u64>,
        reserved: u64,
    }
    let mut seen: std::collections::BTreeMap<&str, Seen> = Default::default();
    for row in rows(out) {
        let [name, property, value, source] = row[..] else {
            continue;
        };
        let e = seen.entry(name).or_default();
        match property {
            MARK => e.ours = marked(value, source, mark) == Marked::Ours,
            "volsize" => e.size = value.parse().ok(),
            "refreservation" => e.reserved = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    seen.into_iter()
        .filter_map(|(name, s)| {
            let uid = name
                .strip_prefix(pool)?
                .strip_prefix('/')?
                .strip_prefix(PREFIX)
                .and_then(|u| Uuid::parse_str(u).ok())?;
            // The canonical spelling only: one name per volume.
            (s.ours && name == format!("{pool}/{PREFIX}{uid}")).then_some(Zvol {
                uid,
                size: s.size?,
                reserved: s.reserved,
            })
        })
        .collect()
}

/// What volumes may use in total: their sizes and the free space, less what ZFS needs on top of
/// a volume (metadata, and parity padding on RAID-Z), estimated from the volumes there are.
fn capacity(available: u64, volumes: &[Zvol]) -> u64 {
    let size: u64 = volumes.iter().map(|v| v.size).sum();
    let reserved: u64 = volumes.iter().map(|v| v.reserved.max(v.size)).sum();
    let usable = if reserved == 0 {
        // No volume yet: a margin.
        available - available / 32
    } else {
        // In the same proportion as the volumes there are.
        u64::try_from(u128::from(available) * u128::from(size) / u128::from(reserved))
            .unwrap_or(available)
    };
    size.saturating_add(usable)
}

/// Writes zeros over the first `len` bytes of the block device `dev`, opened exclusively: fails
/// with `FAILED_PRECONDITION` while something holds it (such as its decrypted mapping).
async fn zero_head(dev: &str, len: u64) -> Result<(), Status> {
    let io = |e: std::io::Error| {
        if e.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) {
            Status::failed_precondition(format!("{dev} is in use"))
        } else {
            Status::internal(format!("{dev}: {e}"))
        }
    };
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .custom_flags(rustix::fs::OFlags::EXCL.bits() as i32)
        .open(dev)
        .await
        .map_err(io)?;
    write_zeros(&mut f, 0, len).await.map_err(io)
}

impl Driver for ZfsDriver {
    async fn claim_pool(&self, r: ClaimPoolRequest) -> Result<ClaimPoolResponse, Status> {
        let (name, mark) = target(&r.pool)?;
        match self.pool_mark(&name, &mark).await? {
            Marked::Ours => {}
            Marked::Other => {
                return Err(Status::failed_precondition(
                    "the ZFS pool carries another mark",
                ));
            }
            Marked::Not => {
                zfs(&["set", &format!("{MARK}={mark}"), &name]).await?;
            }
        }
        Ok(ClaimPoolResponse {})
    }

    async fn release_pool(&self, r: ReleasePoolRequest) -> Result<ReleasePoolResponse, Status> {
        let (name, mark) = target(&r.pool)?;
        // A pool that is not found may only be out of sight (its disks missing for a while), with
        // its mark and volumes: never taken as released.
        match self.pool_mark(&name, &mark).await? {
            Marked::Not => {}
            Marked::Other => {
                return Err(Status::failed_precondition(
                    "the ZFS pool carries another mark",
                ));
            }
            Marked::Ours => {
                let g = Group { name, mark };
                if !g.volumes().await?.is_empty() {
                    return Err(Status::failed_precondition("the pool holds volumes"));
                }
                zfs(&["inherit", MARK, &g.name]).await?;
            }
        }
        Ok(ReleasePoolResponse {})
    }

    async fn get_pool(&self, r: GetPoolRequest) -> Result<GetPoolResponse, Status> {
        let g = self.group(&r.pool).await?;
        // Free space and this pool's volumes: what others use is not counted.
        let out = zfs(&["get", "-H", "-p", "-o", "value", "available", &g.name]).await?;
        Ok(GetPoolResponse {
            capacity_bytes: capacity(number(&out)?, &g.volumes().await?),
            capabilities: Some(Capabilities {
                snapshots: false,
                checksums: true,
                scrubs: true,
            }),
            allocation_unit_bytes: BLOCK,
            // Not known if it cannot be read: the pool is still there.
            health: run(ZPOOL, &["status", "-j", "--json-int", "-p", &g.name])
                .await
                .and_then(|out| health(&out, &g.name))
                .inspect_err(|e| tracing::warn!(pool = %g.name, error = %e.message(), "pool health not known"))
                .ok(),
        })
    }

    async fn scrub_pool(&self, r: ScrubPoolRequest) -> Result<ScrubPoolResponse, Status> {
        let g = self.group(&r.pool).await?;
        // A paused scrub goes on.
        match run(ZPOOL, &["scrub", &g.name]).await {
            Ok(_) => Ok(ScrubPoolResponse {}),
            // zpool runs with LC_ALL=C.
            Err(e)
                if ["currently scrubbing", "currently resilvering"]
                    .iter()
                    .any(|m| e.message().contains(m)) =>
            {
                Ok(ScrubPoolResponse {})
            }
            Err(e) => Err(e),
        }
    }

    async fn list_volumes(&self, r: ListVolumesRequest) -> Result<ListVolumesResponse, Status> {
        let g = self.group(&r.pool).await?;
        let mut volumes = Vec::new();
        for v in g.volumes().await? {
            volumes.push(VolumeInfo {
                uid: v.uid.to_string(),
                size_bytes: v.size,
                attached: g.device(v.uid).await.is_some(),
            });
        }
        Ok(ListVolumesResponse { volumes })
    }

    async fn create_volume(&self, r: CreateVolumeRequest) -> Result<CreateVolumeResponse, Status> {
        let g = self.group(&r.pool).await?;
        let uid = volume_uid(&r.uid)?;
        if let Some(v) = g.volume(uid).await? {
            return Ok(CreateVolumeResponse { size_bytes: v.size });
        }
        // Made with its mark and settings at once: a creation cut short leaves nothing.
        let size = blocks(r.size_bytes.max(2 * LUKS_HEADER_BYTES))?.to_string();
        let mark = format!("{MARK}={}", g.mark);
        let made = zfs(&[
            "create",
            "-V",
            &size,
            "-o",
            &format!("volblocksize={BLOCK}"),
            "-o",
            "volmode=dev",
            "-o",
            "compression=off",
            "-o",
            "primarycache=metadata",
            "-o",
            "sync=standard",
            "-o",
            &mark,
            &g.path(uid),
        ])
        .await;
        match made {
            // Made meanwhile by another call: what is there is looked at below.
            Err(e) if e.code() == Code::AlreadyExists => {}
            r => {
                r?;
            }
        }
        let v = g
            .volume(uid)
            .await?
            .ok_or_else(|| Status::internal("zfs: the new volume is not there"))?;
        Ok(CreateVolumeResponse { size_bytes: v.size })
    }

    async fn grow_volume(&self, r: GrowVolumeRequest) -> Result<GrowVolumeResponse, Status> {
        let g = self.group(&r.pool).await?;
        let uid = volume_uid(&r.uid)?;
        let v = g
            .volume(uid)
            .await?
            .ok_or_else(|| Status::not_found("no such volume"))?;
        if r.size_bytes <= v.size {
            return Ok(GrowVolumeResponse { size_bytes: v.size });
        }
        // Its reservation grows with it.
        let size = format!("volsize={}", blocks(r.size_bytes)?);
        zfs(&["set", &size, &g.path(uid)]).await?;
        let v = g
            .volume(uid)
            .await?
            .ok_or_else(|| Status::not_found("no such volume"))?;
        Ok(GrowVolumeResponse { size_bytes: v.size })
    }

    async fn delete_volume(&self, r: DeleteVolumeRequest) -> Result<DeleteVolumeResponse, Status> {
        let g = self.group(&r.pool).await?;
        let uid = volume_uid(&r.uid)?;
        let Some(v) = g.volume(uid).await? else {
            return Ok(DeleteVolumeResponse {});
        };
        let path = g.path(uid);
        // Snapshots would keep its header: never wiped nor destroyed with them.
        let snapshots = zfs(&[
            "list", "-H", "-o", "name", "-t", "snapshot", "-d", "1", &path,
        ])
        .await?;
        if !snapshots.trim().is_empty() {
            return Err(Status::failed_precondition(
                "the volume has snapshots: remove them",
            ));
        }
        // The header first, so that what is left cannot be opened; refused while in use, so that a
        // volume in use is never wiped.
        let dev = g.device_in_mode(uid, false).await?;
        zero_head(&dev, v.size.min(LUKS_HEADER_BYTES)).await?;
        // udev looks at a device once it was written and closed: busy for a moment.
        let deadline = tokio::time::Instant::now() + DEVICE_WAIT;
        loop {
            match zfs(&["destroy", &path]).await {
                // Or deleted meanwhile by another call.
                Ok(_) => break,
                Err(e) if e.code() == Code::NotFound => break,
                Err(e)
                    if e.code() == Code::FailedPrecondition
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(DeleteVolumeResponse {})
    }

    async fn attach_volume(&self, r: AttachVolumeRequest) -> Result<AttachVolumeResponse, Status> {
        let g = self.group(&r.pool).await?;
        let uid = volume_uid(&r.uid)?;
        if g.volume(uid).await?.is_none() {
            return Err(Status::not_found("no such volume"));
        }
        let path = g.device_in_mode(uid, reads_only(&r)?).await?;
        Ok(AttachVolumeResponse {
            device: Some(Device::Block(BlockDevice { path })),
        })
    }

    async fn detach_volume(&self, r: DetachVolumeRequest) -> Result<DetachVolumeResponse, Status> {
        // Nothing to do, but a request for another pool's volume fails as on other drivers.
        let g = self.group(&r.pool).await?;
        g.volume(volume_uid(&r.uid)?).await?;
        Ok(DetachVolumeResponse {})
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// `zpool status -j --json-int` of a mirror (ZFS 2.4), with `b`'s state and the scan given.
    fn status_json(b: &str, scan: &str, errors: u64) -> String {
        let leaf = |n: &str, state: &str, cksum: u64| {
            format!(
                r#""/dev/{n}":{{"name":"/dev/{n}","vdev_type":"disk","state":"{state}","read_errors":0,"write_errors":0,"checksum_errors":{cksum},"slow_ios":0}}"#
            )
        };
        let state = if b == "ONLINE" { "ONLINE" } else { "DEGRADED" };
        format!(
            r#"{{"output_version":{{"command":"zpool status","vers_major":0,"vers_minor":1}},"pools":{{"tank":{{"name":"tank","state":"{state}",{scan}"vdevs":{{"tank":{{"name":"tank","vdev_type":"root","state":"{state}","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{{"mirror-0":{{"name":"mirror-0","vdev_type":"mirror","state":"{state}","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{{{},{}}}}}}}}}}},"error_count":{errors}}}}}}}"#,
            leaf("a", "ONLINE", 0),
            leaf("b", b, if b == "ONLINE" { 0 } else { 2 }),
        )
    }

    #[test]
    fn pool_health_from_zpool_status() {
        use pool_health::State;
        let finished = r#""scan_stats":{"function":"SCRUB","state":"FINISHED","start_time":1795921545,"end_time":1795921600,"to_examine":148992,"examined":76800,"skipped":55296,"errors":0,"scrub_pause":0,"issued":73728},"#;
        let h = health(&status_json("ONLINE", finished, 0), "tank").unwrap();
        assert_eq!(h.state(), State::Healthy);
        assert_eq!(
            (h.last_scrub_end, h.scan, h.message.as_str()),
            (1795921600, None, "")
        );

        let resilver = r#""scan_stats":{"function":"RESILVER","state":"SCANNING","to_examine":1000,"skipped":200,"issued":400,"errors":0},"#;
        let h = health(&status_json("OFFLINE", resilver, 0), "tank").unwrap();
        assert_eq!(h.state(), State::Degraded);
        assert_eq!(h.checksum_errors, 2);
        let scan = h.scan.unwrap();
        assert_eq!((scan.kind(), scan.percent), (scan::Kind::Resilver, 50));
        // The last scrub is not known while another scan is the last one.
        assert_eq!(h.last_scrub_end, 0);
        assert_eq!(h.message, "1 device(s) not online, 2 device error(s)");

        // Never scanned; data lost.
        let h = health(&status_json("ONLINE", "", 3), "tank").unwrap();
        assert_eq!(h.state(), State::Degraded);
        assert_eq!(h.message, "permanent errors in 3 file(s) or block(s)");

        let faulted = status_json("ONLINE", "", 0).replacen(
            r#""state":"ONLINE""#,
            r#""state":"SUSPENDED""#,
            1,
        );
        let h = health(&faulted, "tank").unwrap();
        assert_eq!(h.state(), State::Faulted);
        assert_eq!(h.message, "pool suspended");

        // Another pool, or not JSON.
        assert!(health(&status_json("ONLINE", "", 0), "other").is_err());
        assert!(health("cannot open", "tank").is_err());
    }

    #[test]
    fn marks_names_and_sizes() {
        assert_eq!(marked("-", "-", "a:b"), Marked::Not);
        // Inherited from the pool: not the volume's own.
        assert_eq!(marked("a:b", "inherited from tank", "a:b"), Marked::Not);
        assert_eq!(marked("a:b", "local", "a:b"), Marked::Ours);
        assert_eq!(marked("a:c", "local", "a:b"), Marked::Other);

        let (u, w, x) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let out = format!(
            "tank/torngat-{u}\ttorngat:pool\ta:b\tlocal\n\
             tank/torngat-{u}\tvolsize\t33554432\tlocal\n\
             tank/torngat-{u}\trefreservation\t34000000\tlocal\n\
             tank/torngat-{w}\ttorngat:pool\ta:b\tinherited from tank\n\
             tank/torngat-{w}\tvolsize\t33554432\tlocal\n\
             tank/other\ttorngat:pool\ta:b\tlocal\n\
             tank/other\tvolsize\t1024\tlocal\n\
             tank/torngat-{}\ttorngat:pool\ta:b\tlocal\n\
             tank/torngat-{}\tvolsize\t1024\tlocal\n\
             tank/torngat-{x}\ttorngat:pool\ta:c\tlocal\n\
             tank/torngat-{x}\tvolsize\t1024\tlocal\n",
            x.simple(),
            x.simple(),
        );
        assert_eq!(
            ours(&out, "tank", "a:b"),
            vec![Zvol {
                uid: u,
                size: 32 << 20,
                reserved: 34_000_000
            }]
        );
        assert!(ours(&out, "tan", "a:b").is_empty());

        assert_eq!(blocks(1).unwrap(), BLOCK);
        assert_eq!(blocks(BLOCK).unwrap(), BLOCK);
        assert_eq!(blocks(63 << 20).unwrap(), 63 << 20);
        assert!(blocks(u64::MAX).is_err());

        // What ZFS needs on top of the volumes is kept out.
        assert_eq!(capacity(3200, &[]), 3100);
        let big = Zvol {
            uid: u,
            size: 1000,
            reserved: 1250,
        };
        assert_eq!(capacity(1000, &[big]), 1000 + 800);

        let c = Uuid::now_v7();
        let p = Uuid::now_v7();
        let pool = |source: &str| {
            Some(Pool {
                uid: p.to_string(),
                cluster_uid: c.to_string(),
                source: source.into(),
            })
        };
        assert_eq!(
            target(&pool("tank")).unwrap(),
            ("tank".into(), format!("{c}:{p}"))
        );
        for bad in ["", "-x", "a/b", "../x", "A", "@tag", "tank@snap"] {
            assert!(target(&pool(bad)).is_err(), "{bad}");
        }

        for (msg, code) in [
            ("zfs create: out of space", Code::ResourceExhausted),
            (
                "cannot set property: size is greater than available space",
                Code::ResourceExhausted,
            ),
            ("cannot open 'tank': dataset does not exist", Code::NotFound),
            (
                "cannot destroy 'tank/x': dataset is busy",
                Code::FailedPrecondition,
            ),
            (
                "cannot destroy 'tank/x': volume has children",
                Code::FailedPrecondition,
            ),
            (
                "cannot create 'tank/x': dataset already exists",
                Code::AlreadyExists,
            ),
        ] {
            assert_eq!(status(msg).code(), code, "{msg}");
        }

        let st = "\tNAME\tSTATE\n\ttank\tONLINE\n\t  /dev/sdb1\tONLINE\n\t  /dev/zd16\tONLINE\n";
        assert_eq!(foreign_vdevs(st), vec!["/dev/zd16".to_string()]);
    }
}

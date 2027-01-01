//! Storage pools, volume types and volumes.
//!
//! Operators describe *pools* (storage on one node) and group them into *volume types*. Tenants
//! create *volumes* of a type and never see pools or drivers. Local volumes get their node at first
//! use by an instance, so that both land where there is room.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Name;
use crate::meta::Object;

pub const GIB: u64 = 1024 * 1024 * 1024;
/// Space at the start of a device for the LUKS2 header.
pub const LUKS_HEADER_BYTES: u64 = 16 * 1024 * 1024;

pub const MAX_VOLUME_GIB: u64 = 64 * 1024;
/// A pool's record lists its reservations and is written as a whole for each.
pub const MAX_VOLUMES_PER_POOL: usize = 1024;
pub const MAX_POOLS_PER_TYPE: usize = 1024;
pub const MAX_DESCRIPTION_LEN: usize = 255;
/// Days between scrubs of a pool, by default.
pub const SCRUB_INTERVAL_DAYS: u32 = 30;
pub const MAX_SCRUB_INTERVAL_DAYS: u32 = 3650;
/// A last scrub that ends further ahead than this is not believed: a clock was ahead, and that
/// pool would not be scrubbed again until the clock caught up.
pub const MAX_SCRUB_AHEAD_SECS: i64 = 3600;
/// Largest disk limit (IOPS or bytes per second). With the largest burst it stays within what QEMU
/// takes (a burst's rate times its length at most 10^15).
pub const MAX_DISK_LIMIT: u64 = 10_000_000_000;
pub const MAX_BURST_FACTOR: u32 = 10;
pub const MAX_BURST_SECONDS: u32 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    #[error(
        "source must be 1 to 63 lowercase letters, digits, '-' and '_', starting with a letter or digit"
    )]
    Source,
    #[error("size_gib must be between 1 and {MAX_VOLUME_GIB}")]
    Size,
    #[error("a volume type needs 1 to {MAX_POOLS_PER_TYPE} pools")]
    Pools,
    #[error("description is longer than {MAX_DESCRIPTION_LEN} bytes or has control characters")]
    Description,
    #[error("a volume cannot get smaller than the space it was given")]
    Shrink,
    #[error("the type of a volume cannot change")]
    Type,
    #[error("scrub_interval_days must be at most {MAX_SCRUB_INTERVAL_DAYS} (0: never)")]
    ScrubInterval,
    #[error("not enough free space in the pool")]
    NoSpace,
    #[error("the volume has no space in the pool")]
    NotReserved,
    #[error("the pool holds too many volumes")]
    TooManyVolumes,
    #[error("limits: {0}")]
    Limits(&'static str),
    #[error("a volume's grants: {0}")]
    Grants(&'static str),
}

// ---------- pools ----------

pub type StoragePool = Object<StoragePoolSpec, StoragePoolStatus>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StorageDriver {
    /// Thick logical volumes in an LVM volume group.
    Lvm,
    /// Volumes in a ZFS pool.
    Zfs,
}

/// Storage on one node, made by the operator: the platform uses it but never creates or erases it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StoragePoolSpec {
    pub node: Name,
    pub driver: StorageDriver,
    /// Name of the volume group or ZFS pool.
    pub source: String,
    /// No new volumes are placed here.
    #[serde(default)]
    pub unschedulable: bool,
    /// Days between scrubs, which the node starts on its own; 0: never.
    #[serde(default = "scrub_interval_days")]
    pub scrub_interval_days: u32,
}

fn scrub_interval_days() -> u32 {
    SCRUB_INTERVAL_DAYS
}

impl StoragePoolSpec {
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.scrub_interval_days > MAX_SCRUB_INTERVAL_DAYS {
            return Err(StorageError::ScrubInterval);
        }
        // The name ends up in command lines and device paths on the node.
        let ok = (1..=63).contains(&self.source.len())
            && self.source.as_bytes()[0].is_ascii_alphanumeric()
            && self
                .source
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if ok {
            Ok(())
        } else {
            Err(StorageError::Source)
        }
    }

    /// Whether both name the same storage: the same machine's, by its name (a pool on no node
    /// that names the machine still blocks its storage until it is deleted).
    pub fn same_storage(&self, other: &Self) -> bool {
        self.node == other.node && self.driver == other.driver && self.source == other.source
    }
}

/// What a pool can do, reported by its driver and never inferred from its name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StorageCapabilities {
    #[serde(default)]
    pub snapshots: bool,
    #[serde(default)]
    pub checksums: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StoragePoolStatus {
    /// Server-set. The id of the node that `spec.node` names, as it was when the pool was made: the
    /// pool is on the node of that name only while that one has this id.
    ///
    /// The unique id of the node `spec.node` names (#181), server-set: copied from that node's
    /// record when the pool is created, kept by every later write of the status, never taken
    /// from a client. The pool is on that node only while the node's record under that name holds
    /// this id: without it, or with another, it is on no node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    /// The node may have marked the storage as this pool's. Set before it is asked to, and cleared
    /// after it removed the mark.
    #[serde(default)]
    pub claimed: bool,
    /// The node has found the storage and marked it.
    #[serde(default)]
    pub ready: bool,
    /// What volumes may use in total: without what the pool itself needs or others use.
    #[serde(default)]
    pub capacity_bytes: u64,
    /// Devices are multiples of this.
    #[serde(default)]
    pub allocation_unit_bytes: u64,
    #[serde(default)]
    pub capabilities: StorageCapabilities,
    /// Space promised to volumes, by uid: the size of their devices.
    ///
    /// Written with compare-and-swap, so the same space is never promised twice, after the volume
    /// names this pool in its status. Deleting a volume always writes this, even if there is
    /// nothing to release, so that a late reservation for it fails; the controller also releases
    /// those of volumes that are gone.
    #[serde(default)]
    pub reservations: BTreeMap<Uuid, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// As the node last saw it.
    #[serde(default)]
    pub health: PoolHealth,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PoolHealthState {
    /// Not known: the node has not looked, or could not.
    #[default]
    Unknown,
    Healthy,
    /// Still works, with less redundancy or with errors.
    Degraded,
    /// Lost devices or data: no new volumes are placed here.
    Faulted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    /// Reads everything to find and repair errors.
    Scrub,
    /// Rebuilds redundancy onto a device.
    Resilver,
}

/// A scrub or resilver in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PoolScan {
    pub kind: ScanKind,
    /// 0 to 100.
    pub percent: u8,
}

/// Health of a pool's storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PoolHealth {
    #[serde(default)]
    pub state: PoolHealthState,
    /// Errors counted by the storage since it was opened or the counts were cleared, over all
    /// its devices.
    #[serde(default)]
    pub read_errors: u64,
    #[serde(default)]
    pub write_errors: u64,
    #[serde(default)]
    pub checksum_errors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<PoolScan>,
    /// When the last scrub that ran to the end ended.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_scrub_time: Option<time::OffsetDateTime>,
    /// Errors that the last scrub found.
    #[serde(default)]
    pub last_scrub_errors: u64,
    /// Why it is not healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl StoragePoolStatus {
    pub fn reserved_bytes(&self) -> u64 {
        self.reservations
            .values()
            .fold(0, |sum, b| sum.saturating_add(*b))
    }

    /// Reserves `bytes` for a volume that is being placed. Nothing changes on error.
    pub fn reserve(&mut self, volume: Uuid, bytes: u64) -> Result<(), StorageError> {
        if !self.reservations.contains_key(&volume)
            && self.reservations.len() >= MAX_VOLUMES_PER_POOL
        {
            return Err(StorageError::TooManyVolumes);
        }
        self.set(volume, bytes)
    }

    /// Reserves more for a volume that has a reservation. Nothing changes on error.
    pub fn grow(&mut self, volume: Uuid, bytes: u64) -> Result<(), StorageError> {
        match self.reservations.get(&volume) {
            None => Err(StorageError::NotReserved),
            Some(current) if *current >= bytes => Ok(()),
            Some(_) => self.set(volume, bytes),
        }
    }

    fn set(&mut self, volume: Uuid, bytes: u64) -> Result<(), StorageError> {
        let current = self.reservations.get(&volume).copied().unwrap_or_default();
        let others = self.reserved_bytes().saturating_sub(current);
        if others.saturating_add(bytes) > self.capacity_bytes {
            return Err(StorageError::NoSpace);
        }
        self.reservations.insert(volume, bytes);
        Ok(())
    }

    pub fn release(&mut self, volume: &Uuid) {
        self.reservations.remove(volume);
    }
}

// ---------- volume types ----------

pub type VolumeType = Object<VolumeTypeSpec>;

/// What tenants choose from. Its pools are the operator's business.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VolumeTypeSpec {
    pub pools: BTreeSet<Name>,
    #[serde(default)]
    pub description: String,
    /// What each disk of this type may do. Changes apply to running instances too.
    #[serde(default, skip_serializing_if = "DiskLimits::is_empty")]
    pub limits: DiskLimits,
}

/// One limit: the same for every volume (`value`), or by the volume's size (`per_gib`, within
/// `min` and `max`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Limit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_gib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
}

impl Limit {
    fn validate(&self) -> Result<(), StorageError> {
        let ok = |n: u64| (1..=MAX_DISK_LIMIT).contains(&n);
        let fine = match (self.value, self.per_gib) {
            (Some(v), None) => ok(v) && self.min.is_none() && self.max.is_none(),
            (None, Some(p)) => {
                ok(p)
                    && self.min.is_none_or(ok)
                    && self.max.is_none_or(ok)
                    && !matches!((self.min, self.max), (Some(a), Some(b)) if a > b)
            }
            _ => false,
        };
        if fine {
            Ok(())
        } else {
            Err(StorageError::Limits(
                "each is a value, or per_gib with an optional min and max (1 to 10^10, min <= max)",
            ))
        }
    }

    /// The limit for a volume of `size_gib`.
    pub fn for_size(&self, size_gib: u64) -> u64 {
        let n = match (self.value, self.per_gib) {
            (Some(v), _) => v,
            (None, Some(p)) => p
                .saturating_mul(size_gib)
                .max(self.min.unwrap_or(0))
                .min(self.max.unwrap_or(MAX_DISK_LIMIT)),
            (None, None) => 0,
        };
        n.min(MAX_DISK_LIMIT)
    }
}

/// For a while, a disk may go `factor` times faster than its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Burst {
    pub factor: u32,
    pub seconds: u32,
}

/// What each disk of a volume type may do. A kind (IOPS, bytes per second) is limited in total or
/// for reads and writes apart, not both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiskLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iops: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_iops: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_iops: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_bytes_per_sec: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_bytes_per_sec: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<Burst>,
}

/// What a disk gets, as QEMU takes it: 0 is no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Throttle {
    pub iops: u64,
    pub iops_rd: u64,
    pub iops_wr: u64,
    pub bps: u64,
    pub bps_rd: u64,
    pub bps_wr: u64,
    pub burst: Option<Burst>,
}

impl Throttle {
    /// The limits by QEMU's names.
    pub fn fields(&self) -> [(&'static str, u64); 6] {
        [
            ("iops", self.iops),
            ("iops_rd", self.iops_rd),
            ("iops_wr", self.iops_wr),
            ("bps", self.bps),
            ("bps_rd", self.bps_rd),
            ("bps_wr", self.bps_wr),
        ]
    }
}

impl DiskLimits {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn all(&self) -> [Option<Limit>; 6] {
        [
            self.iops,
            self.read_iops,
            self.write_iops,
            self.bytes_per_sec,
            self.read_bytes_per_sec,
            self.write_bytes_per_sec,
        ]
    }

    pub fn validate(&self) -> Result<(), StorageError> {
        for l in self.all().iter().flatten() {
            l.validate()?;
        }
        let split = |r: &Option<Limit>, w: &Option<Limit>| r.is_some() || w.is_some();
        if (self.iops.is_some() && split(&self.read_iops, &self.write_iops))
            || (self.bytes_per_sec.is_some()
                && split(&self.read_bytes_per_sec, &self.write_bytes_per_sec))
        {
            return Err(StorageError::Limits(
                "a kind is limited in total or for reads and writes, not both",
            ));
        }
        if let Some(b) = self.burst {
            if self.all().iter().all(Option::is_none) {
                return Err(StorageError::Limits("a burst needs a limit"));
            }
            if !(2..=MAX_BURST_FACTOR).contains(&b.factor)
                || !(1..=MAX_BURST_SECONDS).contains(&b.seconds)
            {
                return Err(StorageError::Limits(
                    "burst factor is 2 to 10 and seconds 1 to 3600",
                ));
            }
        }
        Ok(())
    }

    /// The limits of a disk of `size_gib`.
    pub fn for_size(&self, size_gib: u64) -> Throttle {
        let get = |l: Option<Limit>| l.map_or(0, |l| l.for_size(size_gib));
        Throttle {
            iops: get(self.iops),
            iops_rd: get(self.read_iops),
            iops_wr: get(self.write_iops),
            bps: get(self.bytes_per_sec),
            bps_rd: get(self.read_bytes_per_sec),
            bps_wr: get(self.write_bytes_per_sec),
            burst: self.burst,
        }
    }
}

impl VolumeTypeSpec {
    pub fn validate(&self) -> Result<(), StorageError> {
        if !(1..=MAX_POOLS_PER_TYPE).contains(&self.pools.len()) {
            return Err(StorageError::Pools);
        }
        if self.description.len() > MAX_DESCRIPTION_LEN
            || self.description.chars().any(crate::is_hidden)
        {
            return Err(StorageError::Description);
        }
        self.limits.validate()
    }
}

// ---------- volumes ----------

pub type Volume = Object<VolumeSpec, VolumeStatus>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VolumeSpec {
    pub volume_type: Name,
    pub size_gib: u64,
    /// Deleting the volume is refused while set.
    #[serde(default)]
    pub delete_protection: bool,
}

impl VolumeSpec {
    pub fn validate(&self) -> Result<(), StorageError> {
        if !(1..=MAX_VOLUME_GIB).contains(&self.size_gib) {
            return Err(StorageError::Size);
        }
        Ok(())
    }

    /// Whether a volume may change from `self` to `new`. A size that was not granted yet can be
    /// taken back.
    pub fn validate_update(&self, status: &VolumeStatus, new: &Self) -> Result<(), StorageError> {
        new.validate()?;
        if new.volume_type != self.volume_type {
            return Err(StorageError::Type);
        }
        if new.size_bytes() < status.granted_bytes {
            return Err(StorageError::Shrink);
        }
        Ok(())
    }

    /// Size that the instance sees.
    pub fn size_bytes(&self) -> u64 {
        self.size_gib.saturating_mul(GIB)
    }

    /// Size of the device: what is reserved and created.
    pub fn device_bytes(&self) -> u64 {
        self.size_bytes().saturating_add(LUKS_HEADER_BYTES)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VolumePhase {
    /// Not placed yet: waits for its first use.
    #[default]
    Pending,
    /// A pool was chosen; its space may not be reserved yet.
    Placing,
    /// Has space in a pool; not created on the node yet.
    Placed,
    Ready,
    Deleting,
    Failed,
}

/// What a volume was made for, by the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum VolumeOwner {
    /// An instance's boot disk.
    Instance {
        /// The instance's uid.
        instance: Uuid,
        /// Deleted when the instance is (unless `boot_disk.keep`).
        delete_with_it: bool,
    },
    /// Holds an image, or is where it is downloaded. Read-only for tenants, never attached as a
    /// disk, deleted with the image.
    Image {
        /// The image's uid.
        image: Uuid,
    },
}

impl VolumeOwner {
    /// The instance whose boot disk it is.
    pub fn instance(&self) -> Option<Uuid> {
        match self {
            VolumeOwner::Instance { instance, .. } => Some(*instance),
            VolumeOwner::Image { .. } => None,
        }
    }

    /// The image that it holds.
    pub fn image(&self) -> Option<Uuid> {
        match self {
            VolumeOwner::Image { image } => Some(*image),
            VolumeOwner::Instance { .. } => None,
        }
    }
}

/// The image that a volume is filled from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Fill {
    /// The image's uid.
    pub image: Uuid,
    /// The uid of the image's volume.
    pub volume: Uuid,
    /// The size of the image's disk: what is copied.
    pub size_bytes: u64,
}

/// A pool, and not one made later with the same name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PoolRef {
    pub name: Name,
    pub uid: Uuid,
}

/// How a node may use a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VolumeMode {
    /// Reads and writes.
    Writer,
    /// Reads only.
    Reader,
}

/// What a volume is granted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VolumeUse {
    /// An instance (its uid) that has it as a disk.
    Instance(Uuid),
    /// The import of an image (its uid), which writes it.
    Import(Uuid),
    /// Boot disks being filled from an image (its uid), which the volume holds.
    Fill(Uuid),
}

impl VolumeUse {
    /// The uid of the instance or the image.
    pub fn uid(&self) -> Uuid {
        match self {
            VolumeUse::Instance(u) | VolumeUse::Import(u) | VolumeUse::Fill(u) => *u,
        }
    }

    /// An instance and an import write it; a fill only reads it.
    pub fn mode(&self) -> VolumeMode {
        match self {
            VolumeUse::Instance(_) | VolumeUse::Import(_) => VolumeMode::Writer,
            VolumeUse::Fill(_) => VolumeMode::Reader,
        }
    }
}

/// A node may open the volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Grant {
    /// The node's unique id.
    pub node_uid: Uuid,
    pub mode: VolumeMode,
    /// The volume's `epoch` when it was made.
    pub epoch: u64,
    #[serde(rename = "for")]
    pub used_for: VolumeUse,
    /// It is over: the node closes the volume and reports it, and then the grant is removed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ending: bool,
}

/// A node has the volume open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Held {
    /// The node's unique id.
    pub node_uid: Uuid,
    pub mode: VolumeMode,
    /// The epoch of the grant under which it was opened.
    pub epoch: u64,
}

impl Held {
    /// Open under `grant`.
    pub fn under(grant: &Grant) -> Self {
        Self {
            node_uid: grant.node_uid,
            mode: grant.mode,
            epoch: grant.epoch,
        }
    }
}

fn no_epoch(epoch: &u64) -> bool {
    *epoch == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VolumeStatus {
    #[serde(default)]
    pub phase: VolumePhase,
    /// Operator's view; not for tenants. Once set, the volume is deleted by releasing it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolRef>,
    /// Size that the instance may have, the header not counted; the node grows the volume to at most
    /// this. Placement writes it before reserving, and clears it with the pool if there is no space.
    /// Growth reserves first: a size that is refused was never granted.
    #[serde(default)]
    pub granted_bytes: u64,
    /// Size that the instance sees. Smaller than the spec until a resize is done.
    #[serde(default)]
    pub size_bytes: u64,
    /// The node opened the device after it formatted it, or found it formatted (it reports it): it
    /// is never formatted again, whatever is found on it.
    #[serde(default)]
    pub formatted: bool,
    /// Operator's view; not for tenants. The node is about to format the device for the first
    /// time: it saw its first 16 MiB zero (it reports it). The node formats only once this is
    /// stored; one that was not `formatted` yet and does not open with its key is wiped and
    /// formatted again (a format that was cut). Never cleared.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub format_started: bool,
    /// uid of the one instance that uses it, set with compare-and-swap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_to: Option<Uuid>,
    /// Operator's view, with the next three; not for tenants. Raised with each grant made where none
    /// stood. It goes down only with the whole store, restored from a backup.
    #[serde(default, skip_serializing_if = "no_epoch")]
    pub epoch: u64,
    /// Which node may open it now, how and for what. Stored before the node opens it, and removed
    /// once the node reported that it holds nothing of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    /// Where it is open, as the node with the grant reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<Held>,
    /// Open since before there were `grants`, on a node that it does not name. Not set any more: it
    /// goes with the volume's first grant, or once its node reported it closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open: bool,
    /// What the platform made it for, if it made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<VolumeOwner>,
    /// Filled from an image by its node, at its first use: a boot disk made from an image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<Fill>,
    /// The node filled it (it reports it): its instance may start. Never cleared.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The operation of its delete (`metadata.delete_time`), done when it is removed. None where the
    /// platform deletes it by itself, until a delete is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<Uuid>,
}

/// The most grants of one volume.
const MAX_GRANTS: usize = 2;

impl VolumeStatus {
    /// Whether some node has it open.
    pub fn is_open(&self) -> bool {
        self.open || !self.held.is_empty()
    }

    /// Whether it may be given to another use, or to another node: nothing may open it and no node
    /// has it open. Only its nodes' own reports lead here: one that does not answer keeps it.
    pub fn is_released(&self) -> bool {
        self.grants.is_empty() && !self.is_open()
    }

    /// The grant of node `node_uid` at the present epoch.
    pub fn grant_of(&self, node_uid: Uuid) -> Option<&Grant> {
        self.grants
            .iter()
            .find(|g| g.node_uid == node_uid && g.epoch == self.epoch)
    }

    /// Whether the node of `grant` reported it open under it.
    pub fn is_held_under(&self, grant: &Grant) -> bool {
        self.held.contains(&Held::under(grant))
    }

    /// Whether its grants, and where it is open, can stand together.
    pub fn validate(&self) -> Result<(), StorageError> {
        let wrong = |why| Err(StorageError::Grants(why));
        if self.grants.len() > MAX_GRANTS {
            return wrong("at most two grants");
        }
        if self.grants.iter().any(|g| g.epoch != self.epoch) {
            return wrong("each grant is of its present epoch");
        }
        if let [a, b] = &self.grants[..] {
            if a.node_uid == b.node_uid {
                return wrong("one grant on a node");
            }
            if a.mode == b.mode {
                return wrong("one writer, and readers on one node");
            }
        }
        let granted = |h: &Held| self.grants.iter().any(|g| Held::under(g) == *h);
        if self.open && !self.grants.is_empty() {
            return wrong("none while it is open on a node that it does not name");
        }
        if !self.held.iter().all(granted) {
            return wrong("open only under a grant");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(node: u128, used_for: VolumeUse, epoch: u64) -> Grant {
        Grant {
            node_uid: Uuid::from_u128(node),
            mode: used_for.mode(),
            epoch,
            used_for,
            ending: false,
        }
    }

    /// How the grants of a volume are stored, for each use: known answers, only ever added.
    #[test]
    fn the_grants_of_a_volume_known_answer() {
        let node = "0193a5b0-7e00-7000-8000-000000000001";
        let user = "0193a5b0-7e00-7000-8000-000000000002";
        for (used, mode) in [
            ("instance", "writer"),
            ("import", "writer"),
            ("fill", "reader"),
        ] {
            let stored = serde_json::json!({
                "phase": "ready", "granted_bytes": 0, "size_bytes": 0, "formatted": false,
                "epoch": 7,
                "grants": [{"node_uid": node, "mode": mode, "epoch": 7, "for": {used: user},
                            "ending": true}],
                "held": [{"node_uid": node, "mode": mode, "epoch": 7}],
            });
            let status: VolumeStatus =
                serde_json::from_value(stored.clone()).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(status.validate(), Ok(()));
            let grant = &status.grants[0];
            assert_eq!(grant.used_for.uid().to_string(), user);
            assert_eq!(grant.used_for.mode(), grant.mode);
            assert!(status.is_held_under(grant));
            let again = serde_json::to_value(&status).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(again, stored);
        }
        // Nothing is written of none, nor of a grant that is not ending that it is not.
        let none = serde_json::to_value(VolumeStatus::default()).unwrap_or_default();
        for field in ["epoch", "grants", "held", "open"] {
            assert!(none.get(field).is_none(), "{field}: {none}");
        }
        let used = VolumeUse::Instance(Uuid::from_u128(9));
        let plain = serde_json::to_value(grant(1, used, 1)).unwrap_or_default();
        assert!(plain.get("ending").is_none(), "{plain}");
    }

    /// A record of before the grants that says `open` is never read as closed.
    #[test]
    fn a_volume_open_before_the_grants_is_read_as_open() {
        let read = |json: &str| -> VolumeStatus {
            serde_json::from_str(json).unwrap_or_else(|e| unreachable!("{e}"))
        };
        let open = read(r#"{"open": true}"#);
        assert!(open.is_open() && !open.is_released() && open.held.is_empty());
        assert_eq!((open.validate(), open.epoch), (Ok(()), 0));
        let again = serde_json::to_string(&open).unwrap_or_default();
        assert_eq!(read(&again), open);
        let beside = VolumeStatus {
            grants: vec![grant(1, VolumeUse::Instance(Uuid::from_u128(9)), 0)],
            ..open
        };
        assert!(beside.validate().is_err(), "granted beside it");
        for closed in [r#"{"open": false}"#, "{}"] {
            assert!(read(closed).is_released());
        }
    }

    #[test]
    fn a_volume_has_one_writer() {
        let image = Uuid::from_u128(8);
        let writer = |node, epoch| grant(node, VolumeUse::Instance(Uuid::from_u128(9)), epoch);
        let reader = |node| grant(node, VolumeUse::Fill(image), 3);
        let refused = |grants: &[Grant], held: &[&Grant]| {
            let status = VolumeStatus {
                epoch: 3,
                grants: grants.to_vec(),
                held: held.iter().map(|g| Held::under(g)).collect(),
                ..Default::default()
            };
            status.validate().is_err()
        };
        let one = writer(1, 3);
        assert!(!refused(&[], &[]));
        assert!(!refused(std::slice::from_ref(&one), &[]));
        assert!(!refused(std::slice::from_ref(&one), &[&one]));
        assert!(!refused(&[one.clone(), reader(2)], &[&one, &reader(2)]));
        assert!(refused(&[one.clone(), writer(2, 3)], &[]), "two writers");
        assert!(refused(&[writer(1, 2)], &[]), "of an epoch before");
        assert!(refused(&[writer(1, 4)], &[]), "of an epoch to come");
        assert!(
            refused(&[reader(2), reader(3)], &[]),
            "readers on two nodes"
        );
        assert!(refused(&[one.clone(), reader(1)], &[]), "twice on a node");
        let three = [one.clone(), reader(2), reader(2)];
        assert!(refused(&three, &[]), "three grants");
        assert!(
            refused(std::slice::from_ref(&one), &[&reader(2)]),
            "another's"
        );
        assert!(refused(&[], &[&one]), "open without a grant");
    }

    /// #181: `node_uid` on the wire, a known answer added: written as a string beside the node,
    /// left out when empty, and a status of an earlier release (without it) still read.
    #[test]
    fn a_storage_pool_status_node_uid_known_answer() {
        let uid: uuid::Uuid = "0193a5b0-7e00-7000-8000-000000000001"
            .parse()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let with = StoragePoolStatus {
            node_uid: Some(uid),
            ..StoragePoolStatus::default()
        };
        let v = serde_json::to_value(&with).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(v["node_uid"], "0193a5b0-7e00-7000-8000-000000000001");
        let back: StoragePoolStatus =
            serde_json::from_value(v).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, with);
        let without = serde_json::to_value(StoragePoolStatus::default())
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(without.get("node_uid").is_none(), "{without}");
        let old: StoragePoolStatus =
            serde_json::from_str("{}").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(old.node_uid, None);
    }

    fn name(s: &str) -> Name {
        Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn limits(json: &str) -> Result<DiskLimits, String> {
        let l: DiskLimits = serde_json::from_str(json).map_err(|e| e.to_string())?;
        l.validate().map_err(|e| e.to_string())?;
        Ok(l)
    }

    #[test]
    fn disk_limits() {
        let l = limits(
            r#"{"iops":{"per_gib":3,"min":100,"max":3000},"write_bytes_per_sec":{"value":1000000},
               "burst":{"factor":2,"seconds":60}}"#,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        let t = |gib| l.for_size(gib);
        assert_eq!(t(10).iops, 100);
        assert_eq!(t(500).iops, 1500);
        assert_eq!(t(4096).iops, 3000);
        assert_eq!(t(1).bps_wr, 1_000_000);
        assert_eq!((t(1).bps, t(1).iops_rd), (0, 0));
        assert_eq!(
            t(1).burst,
            Some(Burst {
                factor: 2,
                seconds: 60
            })
        );
        // Unlimited per GiB still stays within what QEMU takes.
        let big = limits(r#"{"bytes_per_sec":{"per_gib":10000000000}}"#)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(big.for_size(MAX_VOLUME_GIB).bps, MAX_DISK_LIMIT);
        assert!(DiskLimits::default().for_size(10) == Throttle::default());
        assert!(limits("{}").is_ok_and(|l| l.is_empty()));

        for bad in [
            r#"{"iops":{"value":10},"read_iops":{"value":5}}"#,
            r#"{"bytes_per_sec":{"value":10},"write_bytes_per_sec":{"value":5}}"#,
            r#"{"iops":{"value":0}}"#,
            r#"{"iops":{"value":10000000001}}"#,
            r#"{"iops":{}}"#,
            r#"{"iops":{"value":10,"per_gib":1}}"#,
            r#"{"iops":{"value":10,"max":20}}"#,
            r#"{"iops":{"per_gib":1,"min":20,"max":10}}"#,
            r#"{"burst":{"factor":2,"seconds":10}}"#,
            r#"{"iops":{"value":10},"burst":{"factor":1,"seconds":10}}"#,
            r#"{"iops":{"value":10},"burst":{"factor":11,"seconds":10}}"#,
            r#"{"iops":{"value":10},"burst":{"factor":2,"seconds":0}}"#,
            r#"{"iops":{"value":10},"burst":{"factor":2,"seconds":3601}}"#,
            r#"{"iopz":{"value":10}}"#,
        ] {
            assert!(limits(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn source_names() {
        let spec = |source: &str| StoragePoolSpec {
            node: name("n1"),
            driver: StorageDriver::Lvm,
            source: source.into(),
            unschedulable: false,
            scrub_interval_days: SCRUB_INTERVAL_DAYS,
        };
        for ok in ["data", "vg_1", "0a", "a-b"] {
            assert_eq!(spec(ok).validate(), Ok(()), "{ok}");
        }
        let long = "a".repeat(64);
        for bad in [
            "", "-data", "_d", ".", "..", "a/b", "a b", "a@b", "Data", "é", &long,
        ] {
            assert_eq!(spec(bad).validate(), Err(StorageError::Source), "{bad}");
        }
    }

    #[test]
    fn scrub_interval() {
        let mut spec: StoragePoolSpec =
            serde_json::from_str(r#"{"node":"n1","driver":"zfs","source":"tank"}"#)
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(spec.scrub_interval_days, SCRUB_INTERVAL_DAYS);
        spec.scrub_interval_days = 0;
        assert_eq!(spec.validate(), Ok(()));
        spec.scrub_interval_days = MAX_SCRUB_INTERVAL_DAYS + 1;
        assert_eq!(spec.validate(), Err(StorageError::ScrubInterval));
    }

    #[test]
    fn reservations_never_exceed_capacity() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut s = StoragePoolStatus {
            capacity_bytes: 100,
            ..Default::default()
        };
        assert_eq!(s.reserve(a, 60), Ok(()));
        assert_eq!(s.reserve(b, 41), Err(StorageError::NoSpace));
        assert_eq!(s.reserve(b, u64::MAX), Err(StorageError::NoSpace));
        assert_eq!(s.reserve(b, 40), Ok(()));
        // Growing counts only the difference; a refused growth keeps the old reservation.
        assert_eq!(s.grow(a, 61), Err(StorageError::NoSpace));
        assert_eq!(s.reserved_bytes(), 100);
        s.release(&b);
        assert_eq!(s.grow(b, 1), Err(StorageError::NotReserved));
        assert_eq!(s.grow(a, 100), Ok(()));
        // Never less.
        assert_eq!(s.grow(a, 1), Ok(()));
        assert_eq!(s.reserved_bytes(), 100);
        s.release(&a);
        assert_eq!(s.reserved_bytes(), 0);
    }

    #[test]
    fn too_many_volumes() {
        let mut s = StoragePoolStatus {
            capacity_bytes: u64::MAX,
            ..Default::default()
        };
        for i in 0..MAX_VOLUMES_PER_POOL {
            assert_eq!(s.reserve(Uuid::from_u128(i as u128), 1), Ok(()));
        }
        assert_eq!(s.reserve(Uuid::max(), 1), Err(StorageError::TooManyVolumes));
        assert_eq!(s.reserve(Uuid::from_u128(0), 2), Ok(()));
    }

    #[test]
    fn owners_keep_their_json() {
        let u = Uuid::from_u128(7);
        let boot = VolumeOwner::Instance {
            instance: u,
            delete_with_it: true,
        };
        let json = serde_json::to_value(boot).unwrap_or_default();
        assert_eq!(
            json,
            serde_json::json!({"instance": u, "delete_with_it": true})
        );
        let image = VolumeOwner::Image { image: u };
        for o in [boot, image] {
            let back: VolumeOwner =
                serde_json::from_value(serde_json::to_value(o).unwrap_or_default())
                    .unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(back, o);
        }
        assert_eq!((boot.instance(), boot.image()), (Some(u), None));
        assert_eq!((image.instance(), image.image()), (None, Some(u)));
    }

    #[test]
    fn volumes_only_grow() {
        let v = VolumeSpec {
            volume_type: name("fast"),
            size_gib: 10,
            delete_protection: false,
        };
        let with = |size_gib| VolumeSpec {
            size_gib,
            ..v.clone()
        };
        let placed = VolumeStatus {
            granted_bytes: v.size_bytes(),
            ..Default::default()
        };
        assert_eq!(v.validate_update(&placed, &with(11)), Ok(()));
        assert_eq!(v.validate_update(&placed, &with(10)), Ok(()));
        assert_eq!(
            v.validate_update(&placed, &with(9)),
            Err(StorageError::Shrink)
        );
        // Growth that was never granted can be taken back, as can anything before placement.
        assert_eq!(with(99).validate_update(&placed, &with(10)), Ok(()));
        let pending = VolumeStatus::default();
        assert_eq!(v.validate_update(&pending, &with(1)), Ok(()));
        assert_eq!(
            v.validate_update(&placed, &with(MAX_VOLUME_GIB + 1)),
            Err(StorageError::Size)
        );
        assert_eq!(v.device_bytes() - v.size_bytes(), LUKS_HEADER_BYTES);
        assert_eq!(with(0).validate(), Err(StorageError::Size));
        let other = VolumeSpec {
            volume_type: name("slow"),
            ..v.clone()
        };
        assert_eq!(v.validate_update(&placed, &other), Err(StorageError::Type));
    }
}

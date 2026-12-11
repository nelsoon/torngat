//! The stage command (`torngatd host-update stage|status|cancel`, issue 87, part 4): writes a
//! signed host image to the slot the node did not boot from, and installs its boot image, with
//! one try, as the next boot. It never reboots.
//!
//! The steps of [`stage`], in this order, and what a power cut at each leaves:
//!
//! 0. An exclusive lock ([`Disk::lock`]) is taken, without waiting: a second `stage` or `cancel`
//!    at the same time stops at once ("another host-update command is running") and writes
//!    nothing.
//! 1. The controller names this node's target version ([`TargetSource`], `GetHostTarget`): no
//!    answer, an error, an old controller or no target is a refusal, and nothing is written.
//! 2. A node whose running boot is from a counted boot entry that was not marked good (a trial
//!    not yet confirmed, or an entry with no tries left chosen by hand) is refused
//!    ([`Disk::running_not_marked_good`]; unreadable is refused too): the other slot holds the
//!    fallback, and it is not overwritten before the running version is kept. A boot image of
//!    any version other than the running one, the one in the other slot and the one staged is
//!    refused too, and left in place (a file of size 0 is not a boot image of a version: see
//!    [`BootFile`]). Before that, in this order, two refusals of the boot partition's directory
//!    ([`check_boot_dir`]): a temporary boot image file beside a non-empty boot image of the same version, any
//!    counter, and size (the two may share their data after a power cut), then a file ending in `.efi` (any case)
//!    that is not a temporary file and not named `torngat_<version>[+tries[-done]].efi`; `cancel`
//!    makes the same two before it changes anything. The boot partition must have room for the new boot image and
//!    [`BOOT_SPACE_MARGIN`], counting what is removed first: a refusal, nothing changed. Then the bundle
//!    ([`bundle`]) is checked with `torngat_hostupdate::check` (the boot image is
//!    signed by the node's own image certificate, the verity signature matches, all files name one
//!    version, the PCR policy key in the boot image is the one this node booted with, the version
//!    is newer than the running one, the disk is layout 1, the other slot can take it). The
//!    version it signs must be exactly the target. "Running" is what the node measures itself
//!    (`IMAGE_VERSION` of the booted `/usr`, and the label of the booted slot), never the reported
//!    host status. The version already running is "already running", nothing is written.
//! 3. [`Disk::preflight`] (the device node of each of the three partitions of the slot to write
//!    resolves, is not one the running `/usr` is built on and can be opened exclusively for
//!    writing, as the write does (a busy partition is a refusal that changes nothing; a check, not
//!    a guarantee); the booted slot's three are only looked up; the boot partition is writable) and the removal of what an earlier run left (temporary files): a
//!    failure here leaves the disk as it was. Then the record ([`record`], with the kernel's
//!    boot id) is written, synced, before the slot is touched.
//! 4. The boot image of the version in the target slot is removed (never one of the running
//!    version), then the slot's three labels are set to `_empty`: from here no boot entry points
//!    at it.
//! 5. The three partitions are written and synced, then read back: the data partition is verified
//!    against the signed root hash (`veritysetup verify`), the hash and signature partitions are
//!    compared byte for byte with the files.
//! 6. The target is asked again: if it is not exactly this version any more, the write is
//!    abandoned (the slot stays labelled empty, no boot image, no record).
//! 7. The slot is labelled with the version (and given its partition UUIDs), then the boot image
//!    is installed as `torngat_<version>+1.efi` (written to a file beside it that does not end in
//!    `.efi`, synced, renamed, the directory synced, then the file under its final name synced:
//!    see `system::replace_file` for why in this order), then the record is written again with `installed` set: node status shows `staged`
//!    only from that (the node daemon cannot read the boot partition). On a development image
//!    only, a test can stop the command for good at a point of that install ([`StopPoint`],
//!    [`test_stop`]), to cut the power there.
//!
//! A power cut leaves one of: the old state; the record and an empty (or half emptied, or half
//! labelled) slot, shown as `failed` with `write_interrupted`; the record and a complete slot with
//! no boot image or with a record not yet marked installed, the same. Never a file ending in
//! `.efi` for a slot that was not fully written, verified and labelled, and never a write to the
//! slot that is booted. On a vfat boot partition the rename of the boot image is not atomic: a cut
//! right after it can leave the final name with size 0 for a slot that is complete and labelled
//! (the record is then not marked installed, so status says `write_interrupted`; the boot loader
//! ignores the file; `stage` and `cancel` remove it). [`cancel`] cleans each of these states: after the machine has started
//! since (the boot id is not the one in the record) only when the slot does not hold the record's
//! version complete, which therefore cannot have been tried. Everything that touches the disk, the
//! boot partition or the record goes through [`Disk`], so that the whole sequence runs on plain
//! files in the tests.
//!
//! Nothing here re-seals or touches the TPM: the disk is bound to the Secure Boot state and to
//! the signed policy inside each boot image.

pub mod bundle;
pub mod record;
pub mod state;
pub mod system;

#[cfg(test)]
mod testdisk;
#[cfg(test)]
mod tests;

use std::io::{Read, Seek};

use time::OffsetDateTime;
use torngat_hostupdate::layout::{self, SlotImage, Slots};
use torngat_hostupdate::{
    ImageCertificate, Node, Partition, Refusal, RootHash, Slot, Version, check,
};
use uuid::Uuid;

use crate::host::Target;
use bundle::Files;
use record::{Record, RecordError};
use state::ukis_of;

/// The start of the name of the file a boot image or the record is written to before it is
/// renamed. A boot image's is `.stage-<name>.tmp`: it does not end in `.efi`, so no boot entry can
/// be made of a half-written one. Removed by the next run ([`Disk::clean_temps`]).
pub const TEMP_PREFIX: &str = ".stage-";

/// The name of the temporary file the boot image `name` is written to before it is renamed.
pub fn temp_name(name: &str) -> String {
    format!("{TEMP_PREFIX}{name}.tmp")
}

/// The word on the kernel command line that lets a test stop `stage` while it installs the boot
/// image. `image/build.sh --dev` puts it on every development image's signed command line, and
/// `image/check-cmdline.sh` refuses any `torngat.test.` word in a release build.
pub const STOP_SWITCH: &str = "torngat.test.stage-stop";
/// The variable that names the point to stop at, for one run of `stage`.
pub const STOP_VARIABLE: &str = "TORNGAT_TEST_STAGE_STOP";

/// A point of the boot image's install (`system::replace_file`) where a test stops `stage`, so
/// that it can cut the power there (`image/test/host-update.sh` scenario 12). Development images
/// only: see [`test_stop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopPoint {
    /// Right after the rename of the temporary file to the boot image's name.
    Rename,
    /// After the first sync after the rename (the directory's).
    Fsync1,
    /// After the second (the file's, under its final name).
    Fsync2,
}

impl StopPoint {
    const ALL: [StopPoint; 3] = [StopPoint::Rename, StopPoint::Fsync1, StopPoint::Fsync2];

    /// Its name in [`STOP_VARIABLE`], and in the line `stage` prints when it stops.
    pub fn name(self) -> &'static str {
        match self {
            StopPoint::Rename => "rename",
            StopPoint::Fsync1 => "fsync1",
            StopPoint::Fsync2 => "fsync2",
        }
    }

    /// The stop a test asks for: none unless `cmdline` (the running kernel's) has the word
    /// [`STOP_SWITCH`]; then the point `asked` ([`STOP_VARIABLE`]) names, if it is set. A name
    /// that is no point (or is not UTF-8) is refused, so that a test never runs a whole `stage`
    /// it meant to cut: on a development image with the switch, a bad value fails every `stage`
    /// (it alone reads the variable: `cancel` and the node's status never do).
    pub fn asked(
        cmdline: &[u8],
        asked: Option<&std::ffi::OsStr>,
    ) -> Result<Option<StopPoint>, DiskError> {
        let switch = cmdline
            .split(u8::is_ascii_whitespace)
            .any(|w| w == STOP_SWITCH.as_bytes());
        match asked {
            Some(name) if switch => StopPoint::ALL
                .into_iter()
                .find(|p| name == p.name())
                .map(Some)
                .ok_or_else(|| {
                    DiskError(format!(
                        "{STOP_VARIABLE} must be rename, fsync1 or fsync2, not {}",
                        crate::sanitize_to(&name.to_string_lossy(), 32)
                    ))
                }),
            _ => Ok(None),
        }
    }
}

/// The stop `stage` makes: the one asked for ([`Disk::asked_stop`]) only when the node's own
/// image certificate (from its verified `/usr`) is a development one. On a release image there is
/// none, whatever the command line or the environment says.
pub fn test_stop(asked: Option<StopPoint>, certificate: &ImageCertificate) -> Option<StopPoint> {
    asked.filter(|_| certificate.is_development())
}

/// A partition of the system disk, as its GPT entry says. The table is the eight entries of
/// layout 1, in order: the boot partition, slot A (data, hash, signature), slot B, the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartInfo {
    pub type_uuid: Uuid,
    pub uuid: Uuid,
    pub label: String,
    pub size: u64,
}

/// What the node measures of the image it booted. Read from the booted image only, never from the
/// bundle (`torngat_hostupdate` documents where each comes from).
#[derive(Debug, Clone)]
pub struct Booted {
    /// `IMAGE_VERSION` of the booted `/usr`.
    pub running_version: String,
    /// The one `usrhash=` of the kernel command line.
    pub usrhash: RootHash,
    /// `/run/systemd/tpm2-pcr-public-key.pem`, as it is.
    pub pcr_public_key: Vec<u8>,
    /// `/usr/lib/verity.d/torngat.crt` (PEM).
    pub certificate: Vec<u8>,
    /// The kernel's boot id of this boot (`/proc/sys/kernel/random/boot_id`): the record keeps it,
    /// and a different one later means the machine has started since.
    pub boot_id: String,
}

/// The boot partition must have this much room left over the new boot image: file system
/// rounding (a file takes whole clusters, up to 32 KiB each) and the directory growing. Taken
/// from the free space the partition reports, never a guarantee.
pub const BOOT_SPACE_MARGIN: u64 = 8 << 20;

/// A file of the boot partition's directory of boot images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootFile {
    pub name: String,
    pub size: u64,
}

/// A failure of the disk, the boot partition or the record: a message, never contents.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DiskError(pub String);

impl DiskError {
    /// A partition that cannot be opened exclusively: mounted, or open elsewhere.
    pub fn in_use(partition: impl std::fmt::Display) -> Self {
        Self(format!(
            "{partition} is in use (mounted, or open in another program): nothing was changed"
        ))
    }

    pub fn io(what: impl std::fmt::Display, e: &std::io::Error) -> Self {
        Self(format!("{what}: {e}"))
    }
}

/// A file or a partition image to read from the start.
pub trait Source: Read + Seek {}
impl<T: Read + Seek> Source for T {}

/// Everything the stage command does to the machine, in one place: the tests give it a disk made
/// of plain files. Partitions are numbered by their place in the table (0 is the boot partition).
#[allow(async_fn_in_trait, reason = "used with one concrete type, on one task")]
pub trait Disk {
    /// Takes the lock of the host-update commands, exclusive and without waiting: `Ok(false)` when
    /// another command holds it. [`stage`] and [`cancel`] release it ([`Disk::unlock`]) when they
    /// end; a disk that is dropped releases it too.
    fn lock(&mut self) -> Result<bool, DiskError>;
    fn unlock(&mut self);
    /// Checks, before anything is written, what the writes need: the device node of each of the
    /// three partitions of `target` resolves and is not one the running `/usr` is built on (the
    /// booted slot's partitions always are: they are only looked up, never passed through that
    /// guard), each of the three can be opened exclusively for writing (the open the write makes:
    /// a check, not a guarantee, as the partition can be taken between this and the write, which
    /// then fails the same way), and the boot partition is writable.
    fn preflight(&mut self, target: Slot) -> Result<(), DiskError>;
    /// The bytes free on the boot partition.
    fn boot_free_space(&mut self) -> Result<u64, DiskError>;
    /// Whether the running boot is from a boot entry with a counter that was not marked good: a
    /// trial boot not yet confirmed, or an entry with no tries left chosen by hand. An error when
    /// that cannot be told.
    async fn running_not_marked_good(&mut self) -> Result<bool, DiskError>;
    /// Removes the temporary files an earlier run may have left (the record's and the boot
    /// partition's).
    fn clean_temps(&mut self) -> Result<(), DiskError>;
    fn booted(&mut self) -> Result<Booted, DiskError>;
    /// The GPT, read now.
    fn partitions(&mut self) -> Result<Vec<PartInfo>, DiskError>;
    /// The record, as written: `None` when there is none.
    fn read_record(&mut self) -> Result<Option<Vec<u8>>, DiskError>;
    /// Writes the record to a temporary file, syncs it, renames it, syncs the directory.
    fn write_record(&mut self, bytes: &[u8]) -> Result<(), DiskError>;
    fn clear_record(&mut self) -> Result<(), DiskError>;
    /// The files in the boot partition's directory of boot images, with their sizes. A file of
    /// size 0 is never a boot image (after a power cut a vfat rename can leave one under the
    /// entry's name): see [`BootFile`] and `live`.
    fn boot_images(&mut self) -> Result<Vec<BootFile>, DiskError>;
    /// The stop a test asks for ([`StopPoint::asked`]), read by `stage` only (so that `cancel`
    /// never fails on it); honoured only as [`test_stop`] says.
    fn asked_stop(&mut self) -> Result<Option<StopPoint>, DiskError>;
    /// Writes `bytes` to a temporary file in the directory, syncs it, renames it to `name`, syncs
    /// the directory, then syncs the file. With `stop` (a development image's test only:
    /// [`test_stop`]) it stops for good at that point.
    fn install_boot_image(
        &mut self,
        name: &str,
        bytes: &[u8],
        stop: Option<StopPoint>,
    ) -> Result<(), DiskError>;
    fn remove_boot_image(&mut self, name: &str) -> Result<(), DiskError>;
    fn set_label(&mut self, part: usize, label: &str) -> Result<(), DiskError>;
    fn set_uuid(&mut self, part: usize, uuid: Uuid) -> Result<(), DiskError>;
    /// Writes the whole of `src` to the partition, which it must fill exactly, and syncs.
    fn write_partition(&mut self, part: usize, src: &mut dyn Source) -> Result<(), DiskError>;
    /// Whether the partition, read back from the disk, is byte for byte `src`.
    fn partition_matches(&mut self, part: usize, src: &mut dyn Source) -> Result<bool, DiskError>;
    /// `veritysetup verify` of the data and hash partitions against the signed root hash.
    fn verify_usr(&mut self, data: usize, hash: usize, root: &RootHash) -> Result<(), DiskError>;
}

/// Why the controller's target could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("this node's controller is too old: it does not know host targets (UNIMPLEMENTED)")]
    Unimplemented,
    #[error("{0}")]
    Failed(String),
}

/// Where the target version comes from: the controller, over the node's own identity. Asked at
/// the start and again before the boot image is installed.
#[allow(async_fn_in_trait, reason = "used with one concrete type, on one task")]
pub trait TargetSource {
    async fn fetch(&mut self) -> Result<Target, TargetError>;
}

/// Why the command stopped. Never carries contents of the bundle.
#[derive(Debug, thiserror::Error)]
pub enum StageError {
    #[error("this command changes the host image and needs root")]
    NotRoot,
    #[error("the update files: {0}")]
    Bundle(String),
    #[error("cannot learn this node's target version: {0}")]
    Target(TargetError),
    #[error(
        "no target is set for this node (an administrator sets it with `torngat node set-host-version`)"
    )]
    NoTarget,
    #[error("the files are version {bundle}, the target of this node is {target}")]
    NotTarget { bundle: Version, target: Version },
    #[error("the target of this node changed while the image was written: {0}")]
    TargetChanged(String),
    #[error("version {bundle} is older than the running version {running}")]
    Older { bundle: Version, running: Version },
    #[error("the files are refused: {0}")]
    Refused(#[from] Refusal),
    #[error("the running version is not a release version")]
    RunningVersion,
    #[error("the disk: {0}")]
    Slot(String),
    #[error("the record of the last update: {0}")]
    Record(#[from] RecordError),
    #[error("{0}")]
    Disk(#[from] DiskError),
    #[error("what was written to {0} is not what the files hold: nothing is installed")]
    Verify(&'static str),
    #[error("another host-update command is running")]
    Busy,
    #[error("nothing is staged")]
    NothingStaged,
    #[error(
        "the running version was never confirmed (its boot entry was not marked good): restart into a confirmed version, or wait until this one is confirmed"
    )]
    NotMarkedGood,
    #[error(
        "the boot partition holds {0}, a boot image of a version this command does not expect: remove it, then stage again"
    )]
    UnexpectedBootImage(String),
    #[error(
        "the boot partition is short of space: {need_mib} MiB are needed for the new boot image and {have_mib} MiB are free; nothing was changed"
    )]
    BootSpace { need_mib: u64, have_mib: u64 },
    #[error(
        "the boot partition holds {0}, a file ending in .efi that is not named like a boot image of this system: a boot image must be named torngat_<version>.efi. Rename it to its version's name if it is a boot image of this system, or remove it if it is not, then run the command again; nothing was changed"
    )]
    BootImageName(String),
    #[error(
        "the boot partition holds {0} and a temporary boot image file of the same version and size: after a power cut the two files may share their data, and removing either could destroy the other. Repair the boot partition from a rescue system (fsck.vfat), then run the command again; nothing was changed"
    )]
    SharedBootImage(String),
    #[error("cannot cancel: {0}")]
    CannotCancel(&'static str),
}

/// What a successful run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Written and installed: the next boot tries it.
    Staged(Version),
    /// The files are the version this node runs: nothing was written.
    AlreadyRunning(Version),
}

/// What [`stage`] needs besides the disk, the controller and the files.
#[derive(Debug, Clone, Copy)]
pub struct Params<'a> {
    /// This node's name, for the log.
    pub node: &'a str,
    /// The sizes the data, hash and signature files must have ([`layout::SLOT_SIZES`]).
    pub sizes: [u64; 3],
    pub now: OffsetDateTime,
}

impl<'a> Params<'a> {
    pub fn new(node: &'a str, now: OffsetDateTime) -> Self {
        Self {
            node,
            sizes: layout::SLOT_SIZES,
            now,
        }
    }
}

fn root_only(is_root: bool) -> Result<(), StageError> {
    is_root.then_some(()).ok_or(StageError::NotRoot)
}

/// Refuses unless this process runs as root.
pub fn require_root() -> Result<(), StageError> {
    root_only(rustix::process::geteuid().is_root())
}

/// The table positions of a slot's data, hash and signature partitions.
fn slot_parts(slot: Slot) -> [usize; 3] {
    match slot {
        Slot::A => [1, 2, 3],
        Slot::B => [4, 5, 6],
    }
}

fn other(slot: Slot) -> Slot {
    match slot {
        Slot::A => Slot::B,
        Slot::B => Slot::A,
    }
}

fn view(table: &[PartInfo]) -> Vec<Partition<'_>> {
    table
        .iter()
        .map(|p| Partition {
            type_uuid: p.type_uuid,
            uuid: p.uuid,
            label: &p.label,
            size: p.size,
        })
        .collect()
}

/// The slots of `table`, with the booted one being the one that has the halves of `booted`.
fn slots_of(table: &[PartInfo], booted: &RootHash) -> Result<Slots, StageError> {
    layout::slots(&view(table), booted).ok_or_else(|| {
        StageError::Slot("the disk is not layout 1, or neither slot is the one booted from".into())
    })
}

/// The slot to write: the one the node did not boot from, found again on the table as it is now.
fn target_slot(disk: &mut impl Disk, booted: &RootHash) -> Result<Slot, StageError> {
    let table = disk.partitions()?;
    Ok(other(slots_of(&table, booted)?.booted))
}

/// The version text in a label of the slot's partition number `k` (0 data, 1 hash, 2 signature).
fn label_version(label: &str, k: usize) -> Option<Version> {
    let rest = label.strip_prefix("torngat_")?;
    let text = match k {
        0 => rest,
        1 => rest.strip_suffix("_verity")?,
        _ => rest.strip_suffix("_verity_sig")?,
    };
    Version::parse(text)
}

/// What the target slot's labels say.
struct Held {
    /// The one version the labels that are not `_empty` name; `None` when all three are.
    version: Option<Version>,
    /// Some of the three labels are `_empty` and some are not.
    partial: bool,
}

/// The slot's labels, or a refusal when they are not all `_empty` or of one valid version.
fn held(table: &[PartInfo], parts: [usize; 3]) -> Result<Held, StageError> {
    let unknown =
        || StageError::Slot("the other slot holds something this command did not write".into());
    let mut versions = Vec::new();
    for (k, &i) in parts.iter().enumerate() {
        let label = table.get(i).ok_or_else(unknown)?.label.as_str();
        if label != layout::EMPTY {
            versions.extend([label_version(label, k).ok_or_else(unknown)?]);
        }
    }
    let version = versions.first().copied();
    if versions.iter().any(|v| Some(*v) != version) {
        return Err(unknown());
    }
    Ok(Held {
        version,
        partial: !versions.is_empty() && versions.len() < parts.len(),
    })
}

/// What the target slot holds, for the rule of which slot contents may be overwritten.
struct Plan {
    /// The version whose boot image is removed first, if the slot holds (part of) an image.
    overwritten: Option<Version>,
    /// The slot's labels are shown to the checks as empty: it is the bundle's own version (an
    /// earlier try of the same files), or a write of ours that did not finish.
    hide: bool,
}

/// The rule: the slot may be empty, or hold one complete image of another version (the previous
/// one, or a newer one that is staged or failed). A slot half emptied or half labelled is
/// accepted only when the record names the version the remaining labels name, or the version
/// being staged (`new`): a record of any other version does not unlock it. A slot whose labels
/// name the running version is never accepted, whole or half. Anything else is refused.
fn plan(
    table: &[PartInfo],
    parts: [usize; 3],
    record: Option<&Record>,
    running: Version,
    new: Version,
) -> Result<Plan, StageError> {
    let held = held(table, parts)?;
    let Some(version) = held.version else {
        return Ok(Plan {
            overwritten: None,
            hide: false,
        });
    };
    if version == running {
        return Err(StageError::Slot(
            "the other slot holds the running version".into(),
        ));
    }
    if held.partial && !record.is_some_and(|r| r.version == version || r.version == new) {
        return Err(StageError::Slot(
            "the other slot holds something this command did not write".into(),
        ));
    }
    Ok(Plan {
        overwritten: Some(version),
        hide: held.partial || version == new,
    })
}

/// `table` as the checks see it: the target slot's partitions will all be rewritten, so their
/// UUIDs are not facts (a try of the same files left the new UUIDs there), and when `hide` the
/// slot counts as empty.
fn masked(table: &[PartInfo], parts: [usize; 3], hide: bool) -> Vec<PartInfo> {
    let mut t = table.to_vec();
    for (k, &i) in parts.iter().enumerate() {
        t[i].uuid = Uuid::from_u128(0x5eed_0000_0000_0000_0000_0000_0000_0000 + k as u128);
        if hide {
            t[i].label = layout::EMPTY.into();
        }
    }
    t
}

/// Labels `_empty` the partitions of `parts` that are not (`table` is what the disk said).
fn relabel_empty(
    disk: &mut impl Disk,
    table: &[PartInfo],
    parts: [usize; 3],
) -> Result<(), DiskError> {
    for i in parts {
        if table[i].label != layout::EMPTY {
            disk.set_label(i, layout::EMPTY)?;
        }
    }
    Ok(())
}

/// The names of the files that are boot images: a file of size 0 is not (it cannot boot, and the
/// boot loader ignores it), so no decision about versions is taken from it.
fn live(files: &[BootFile]) -> impl Iterator<Item = &str> {
    files.iter().filter(|f| f.size > 0).map(|f| f.name.as_str())
}

/// What `stage` and `cancel` require of the boot partition's directory before anything is
/// changed, and before the temporary files are removed:
///
/// 1. No temporary boot image file (`.stage-<name>.tmp`, `<name>` a boot image name of version
///    V) beside a non-empty file that is a boot image of the same version V, whatever its counter
///    (or none), with the same size (names compared without regard to case: the partition is
///    vfat). After a power cut at the rename of a vfat boot partition the two names may both be
///    live and share one cluster chain, and the boot loader then renames the boot image
///    (`+1` to `+0-1`, then no counter) while the temporary file keeps its name: removing either
///    frees the other's data, possibly the running version's boot image. The check compares
///    names and sizes and cannot see the cluster chain: a chain shared with a file of another
///    version or size is not detected (a temporary file is only ever renamed to a boot image of
///    its own version, and sizes of different versions can coincide, and refusing on them
///    would refuse states that share nothing, with no way out but a repair). The command never produces the matched state itself: a
///    temporary file is written only after every boot image of its version, any counter, was
///    removed and the temporary files were cleaned, so a normal recovery is never refused.
/// 2. No file ending in `.efi` (any case) that is not one of this command's temporary files and
///    does not parse as a boot image name, empty or not: `stage` and `cancel` decide from the
///    names, and a boot image they cannot read the version of would be overwritten, kept or
///    removed wrongly.
fn check_boot_dir(files: &[BootFile]) -> Result<(), StageError> {
    let shown = |name: &str| crate::sanitize_to(name, 128);
    for temp in files {
        let version = temp
            .name
            .strip_prefix(TEMP_PREFIX)
            .and_then(|n| n.strip_suffix(".tmp"))
            .and_then(state::parse_uki_name)
            .map(|(v, _)| v);
        if let Some(version) = version
            && let Some(f) = files.iter().find(|f| {
                f.size > 0
                    && f.size == temp.size
                    && state::parse_uki_name(&f.name.to_ascii_lowercase())
                        .is_some_and(|(v, _)| v == version)
            })
        {
            return Err(StageError::SharedBootImage(shown(&f.name)));
        }
    }
    match files.iter().find(|f| {
        !f.name.starts_with(TEMP_PREFIX)
            && f.name.to_ascii_lowercase().ends_with(".efi")
            && state::parse_uki_name(&f.name).is_none()
    }) {
        Some(f) => Err(StageError::BootImageName(shown(&f.name))),
        None => Ok(()),
    }
}

/// Removes every boot image of `version` from the boot partition. Never one of `running`,
/// whatever the caller says: that is the image this node booted from.
fn remove_boot_images(
    disk: &mut impl Disk,
    names: &[String],
    running: Version,
    version: Version,
) -> Result<(), DiskError> {
    if version == running {
        return Err(DiskError(
            "refusing to remove the boot image of the running version".into(),
        ));
    }
    for n in ukis_of(names.iter().map(String::as_str), version) {
        disk.remove_boot_image(n)?;
    }
    Ok(())
}

/// Stages the bundle `files`: see the module documentation. Logs the staged or refused version
/// with the node's name, never the contents of the files.
pub async fn stage(
    disk: &mut impl Disk,
    targets: &mut impl TargetSource,
    mut files: Files,
    params: &Params<'_>,
) -> Result<Outcome, StageError> {
    let version = named_version(&files);
    let result = match take_lock(disk) {
        Ok(()) => {
            let result = stage_steps(disk, targets, &mut files, params).await;
            disk.unlock();
            result
        }
        Err(e) => Err(e),
    };
    match &result {
        Ok(Outcome::Staged(v)) => {
            tracing::info!(node = params.node, version = %v, "host image staged: the next boot tries it");
        }
        Ok(Outcome::AlreadyRunning(v)) => {
            tracing::info!(node = params.node, version = %v, "host image already running: nothing written");
        }
        Err(e) => {
            tracing::warn!(node = params.node, version = ?version.map(|v| v.to_string()), error = %e, "host image not staged");
        }
    }
    result
}

/// The version the boot image's file name says (only for the log: the checks decide).
fn named_version(files: &Files) -> Option<Version> {
    torngat_hostupdate::version::uki_file(&files.uki_name).ok()
}

async fn stage_steps(
    disk: &mut impl Disk,
    targets: &mut impl TargetSource,
    files: &mut Files,
    params: &Params<'_>,
) -> Result<Outcome, StageError> {
    let booted = disk.booted()?;
    // Before anything is written: a bad value of the test stop's variable fails here.
    let asked = disk.asked_stop()?;
    let running = Version::parse(&booted.running_version).ok_or(StageError::RunningVersion)?;
    let certificate = ImageCertificate::from_pem(&booted.certificate)?;
    let named = torngat_hostupdate::version::uki_file(&files.uki_name)?;
    if [files.usr_len, files.verity_len] != [params.sizes[0], params.sizes[1]] {
        return Err(StageError::Bundle(
            "a partition file is not the size of a slot's partition".into(),
        ));
    }

    // 1. The target, from the controller.
    let first = targets.fetch().await.map_err(StageError::Target)?;
    let target = first.version.ok_or(StageError::NoTarget)?;

    // What the node runs, as it measures it: the same version is done, an older one is refused.
    match named.cmp(&running) {
        std::cmp::Ordering::Equal => return Ok(Outcome::AlreadyRunning(running)),
        std::cmp::Ordering::Less => {
            return Err(StageError::Older {
                bundle: named,
                running,
            });
        }
        std::cmp::Ordering::Greater => {}
    }

    // The running version is not the only copy that boots: while it is not marked good, the other
    // slot is the fallback.
    if disk.running_not_marked_good().await? {
        return Err(StageError::NotMarkedGood);
    }

    // 2. The checks, on the table as it is and the slot as the rule allows it.
    let table = disk.partitions()?;
    let slots = slots_of(&table, &booted.usrhash)?;
    let slot = other(slots.booted);
    let parts = slot_parts(slot);
    let record = match disk.read_record()? {
        Some(bytes) => Some(Record::parse(&bytes)?),
        None => None,
    };
    let plan = plan(&table, parts, record.as_ref(), running, named)?;
    let checked = masked(&table, parts, plan.hide);
    let disk_view = view(&checked);
    let node = Node {
        certificate: &certificate,
        pcr_public_key: &booted.pcr_public_key,
        running_version: &booted.running_version,
        booted_usrhash: booted.usrhash,
        disk: &disk_view,
    };
    let verified = check(
        &node,
        &torngat_hostupdate::Bundle {
            uki_name: &files.uki_name,
            uki: &files.uki,
            usr_name: &files.usr_name,
            verity_name: &files.verity_name,
            verity_sig_name: &files.sig_name,
            verity_sig: &files.sig,
        },
    )?;
    // The version the boot image signs is exactly the one the controller named.
    if verified.version() != target {
        return Err(StageError::NotTarget {
            bundle: verified.version(),
            target,
        });
    }
    if verified.target() != slot || slot == slots.booted {
        return Err(StageError::Slot(
            "the slot to write is not the one that was not booted".into(),
        ));
    }

    // Boot images of other versions would sort before the try-once entry, or point at a slot that
    // no longer exists: refused, never deleted. An empty file is not a boot image.
    let on_boot = disk.boot_images()?;
    // Both refusals of the directory come first, before the one for another version (which reads
    // only names that parse) and the space check; all of them before `preflight` and
    // `clean_temps`, the first change.
    check_boot_dir(&on_boot)?;
    let names: Vec<String> = on_boot.iter().map(|f| f.name.clone()).collect();
    let expected = |v: Version| v == running || v == named || Some(v) == plan.overwritten;
    if let Some(name) =
        live(&on_boot).find(|n| state::parse_uki_name(n).is_some_and(|(v, _)| !expected(v)))
    {
        return Err(StageError::UnexpectedBootImage(crate::sanitize_to(
            name, 128,
        )));
    }

    // The boot partition has room for the new boot image, counting what is removed first. A file
    // system with lost clusters reports them as used: this refuses before anything is changed,
    // not at the write with the old boot image already gone.
    // Temporary files left by an interrupted run are removed by `clean_temps` after this check.
    let reclaimed: u64 = on_boot
        .iter()
        .filter(|f| {
            f.name.starts_with(TEMP_PREFIX)
                || state::parse_uki_name(&f.name)
                    .is_some_and(|(v, _)| v == named || Some(v) == plan.overwritten)
        })
        .map(|f| f.size)
        .sum();
    let have = disk.boot_free_space()?.saturating_add(reclaimed);
    let need = (files.uki.len() as u64).saturating_add(BOOT_SPACE_MARGIN);
    if have < need {
        const MIB: u64 = 1 << 20;
        return Err(StageError::BootSpace {
            need_mib: need.div_ceil(MIB),
            have_mib: have / MIB,
        });
    }

    // The slot is found again before the record, and before the first write.
    if target_slot(disk, &booted.usrhash)? != slot {
        return Err(StageError::Slot("the slots changed while checking".into()));
    }

    // 3. Everything the writes need is there, then the record, before the slot is touched.
    disk.preflight(slot)?;
    disk.clean_temps()?;
    let mut record = Record {
        version: verified.version(),
        generation: first.generation,
        time: params.now,
        boot_id: booted.boot_id.clone(),
        installed: false,
    };
    disk.write_record(&record.to_bytes())?;

    // 4. No boot image for what is overwritten, then the slot is empty.
    for v in plan.overwritten.into_iter().chain([verified.version()]) {
        remove_boot_images(disk, &names, running, v)?;
    }
    relabel_empty(disk, &table, parts)?;
    if target_slot(disk, &booted.usrhash)? != slot {
        return Err(StageError::Slot("the slots changed while checking".into()));
    }

    // 5. The three partitions, read back.
    let [data, hash, signature] = parts;
    disk.write_partition(data, &mut files.usr)?;
    disk.write_partition(hash, &mut files.verity)?;
    let mut sig = std::io::Cursor::new(&files.sig);
    disk.write_partition(signature, &mut sig)?;
    disk.verify_usr(data, hash, &verified.usrhash())?;
    if !disk.partition_matches(hash, &mut files.verity)? {
        return Err(StageError::Verify("the hash partition"));
    }
    if !disk.partition_matches(signature, &mut sig)? {
        return Err(StageError::Verify("the signature partition"));
    }

    // 6. The target again: only this exact version goes on.
    let again = targets.fetch().await;
    if again.as_ref().ok().and_then(|t| t.version) != Some(verified.version()) {
        disk.clear_record()?;
        return Err(StageError::TargetChanged(match again {
            Ok(Target { version: None, .. }) => "it was cleared".into(),
            Ok(Target {
                version: Some(v), ..
            }) => format!("it is {v}"),
            Err(e) => format!("it cannot be read again: {e}"),
        }));
    }

    // 7. The version's labels and UUIDs, then the boot image with its one try.
    let uuids = [
        verified.usr_uuid(),
        verified.verity_uuid(),
        verified.verity_sig_uuid(),
    ];
    let labels = layout::labels(verified.version());
    for ((i, uuid), label) in parts.into_iter().zip(uuids).zip(&labels) {
        disk.set_uuid(i, uuid)?;
        disk.set_label(i, label)?;
    }
    disk.install_boot_image(
        &format!("torngat_{}+1.efi", verified.version()),
        &files.uki,
        test_stop(asked, &certificate),
    )?;
    // Only now does the record say so: node status shows `staged` from it.
    record.installed = true;
    disk.write_record(&record.to_bytes())?;
    Ok(Outcome::Staged(verified.version()))
}

fn take_lock(disk: &mut impl Disk) -> Result<(), StageError> {
    disk.lock()?.then_some(()).ok_or(StageError::Busy)
}

/// Cancels the version of the record: removes its boot image and any temporary file, empties its
/// slot, deletes the record, in this order, whatever the record says of the boot image. It cleans
/// a staged version and a write that did not finish alike, and needs no controller.
///
/// Refused when the record's version is not newer than the running one, when the booted slot's
/// labels do not name the running version, when the other slot holds the running version, and
/// when the machine has started since the record was written (the boot id differs) and the other
/// slot holds the record's version complete: that version may have been tried. A slot that does
/// not hold it complete (empty, half emptied, half labelled, half written) never had a boot image
/// for it, so it cannot have been tried, and is cleaned whatever the boot id says. So is a
/// complete slot with a record not marked installed and no non-empty boot image of the version,
/// with or without an empty file or a temporary file (a cut during the write of the boot image,
/// see [`BootFile`]).
///
/// The slot is emptied when it holds, whole or in part, the record's version, or is half emptied
/// or half labelled, or holds a complete image of another version that has no boot image (it
/// cannot be started, and status would show it as a failed update that was never tried); a
/// complete image of another version with its boot image stays (the write had not reached it).
/// Returns the version.
pub fn cancel(disk: &mut impl Disk) -> Result<Version, StageError> {
    take_lock(disk)?;
    let result = cancel_steps(disk);
    disk.unlock();
    result
}

fn cancel_steps(disk: &mut impl Disk) -> Result<Version, StageError> {
    let bytes = disk.read_record()?.ok_or(StageError::NothingStaged)?;
    let record = Record::parse(&bytes)?;
    let booted = disk.booted()?;
    let running = Version::parse(&booted.running_version).ok_or(StageError::RunningVersion)?;
    if record.version <= running {
        return Err(StageError::CannotCancel(
            "that version is not newer than the running one",
        ));
    }
    let table = disk.partitions()?;
    let slots = slots_of(&table, &booted.usrhash)?;
    let slot = other(slots.booted);
    let parts = slot_parts(slot);
    let booted_image = match slots.booted {
        Slot::A => slots.a,
        Slot::B => slots.b,
    };
    if booted_image != SlotImage::Image(running) {
        return Err(StageError::CannotCancel(
            "the booted slot does not hold the running version",
        ));
    }
    let held = held(&table, parts)?;
    if held.version == Some(running) {
        return Err(StageError::CannotCancel(
            "the other slot holds the running version",
        ));
    }
    let on_boot = disk.boot_images()?;
    check_boot_dir(&on_boot)?;
    let names: Vec<String> = on_boot.iter().map(|f| f.name.clone()).collect();
    // A version that has no boot image (none at all, or only a file of size 0 left by a vfat rename
    // cut by a power loss, which cannot boot) was never started, whatever the boot id says, as
    // long as the record does not say the boot image was installed: a record marked installed is
    // never bypassed. The write cut before the rename leaves a slot complete and only a temporary
    // file beside.
    let never_booted =
        !record.installed && ukis_of(live(&on_boot), record.version).next().is_none();
    if record.boot_id != booted.boot_id
        && held.version == Some(record.version)
        && !held.partial
        && !never_booted
    {
        return Err(StageError::CannotCancel(
            "the machine has started since, and that version may have been tried",
        ));
    }
    disk.preflight(slot)?;
    disk.clean_temps()?;
    // What is emptied: a slot that holds the record's version, or part of an image, or a complete
    // image that has no boot image.
    let empty = held.version.filter(|v| {
        held.partial || *v == record.version || ukis_of(live(&on_boot), *v).next().is_none()
    });
    for v in [Some(record.version), empty].into_iter().flatten() {
        remove_boot_images(disk, &names, running, v)?;
    }
    if empty.is_some() {
        relabel_empty(disk, &table, parts)?;
    }
    disk.clear_record()?;
    tracing::info!(version = %record.version, "staged host image cancelled");
    Ok(record.version)
}

//! The real [`Disk`] and [`TargetSource`]: the node's system disk, its boot partition mounted on
//! `/efi` (by `torngat-esp-generator`, on first use), the record in `/var/lib/torngat`, and the
//! controller over the node's own identity.
//!
//! Two commands never run at once: a lock file beside the record is held (`flock`, exclusive, not
//! waiting) while one runs (and released if the process ends, whichever way).
//!
//! Tools used, all in the host image: `sfdisk` (package `fdisk`) to read the GPT and to change a
//! partition's label or UUID (a change to that one entry, written to both copies of the table),
//! and `veritysetup` (`cryptsetup-bin`) to verify the written `/usr`. A partition is opened with
//! `O_EXCL`, so the kernel refuses one that is mounted or held by another device (the booted
//! `/usr`'s partitions are held by dm-verity), and a partition the running `/usr` is built on is
//! refused here too.
//!
//! None of it runs in the unit tests, which use files for a disk (`testdisk`): what only a real
//! machine shows is listed in the pull request.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{Access, Advice, FlockOperation, OFlags};
use serde::Deserialize;
use torngat_hostupdate::cert::MAX_CERTIFICATE_SIZE;
use torngat_hostupdate::uki::MAX_PCRPKEY_SIZE;
use torngat_hostupdate::{BOOTED_PCR_PUBLIC_KEY, RootHash, Slot, osrel};
use uuid::Uuid;

use super::record::{BOOT_IMAGES, LOCK_PATH, RECORD_PATH};
use super::{
    BootFile, Booted, Disk, DiskError, PartInfo, STOP_SWITCH, STOP_VARIABLE, Source, StopPoint,
    TEMP_PREFIX, TargetError, TargetSource, other, slot_parts, temp_name,
};
use crate::AgentConfig;
use crate::host::Target;

const SFDISK: &str = "/usr/sbin/sfdisk";
const VERITYSETUP: &str = "/usr/sbin/veritysetup";
const OS_RELEASE: &str = "/usr/lib/os-release";
const CMDLINE: &str = "/proc/cmdline";
const CERTIFICATE: &str = "/usr/lib/verity.d/torngat.crt";
/// Bytes copied at a time.
const CHUNK: usize = 1 << 20;

fn read_capped(path: &str, cap: usize) -> Result<Vec<u8>, DiskError> {
    let mut out = Vec::new();
    File::open(path)
        .and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut out))
        .map_err(|e| DiskError::io(path, &e))?;
    if out.len() > cap {
        return Err(DiskError(format!("{path} is larger than {cap} bytes")));
    }
    Ok(out)
}

/// The output of `program`, which must exit 0. Nothing it prints is shown but its first line of
/// complaint: none of these tools handles anything secret.
fn run(program: &str, args: &[&str]) -> Result<Vec<u8>, DiskError> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| DiskError::io(program, &e))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let said = crate::sanitize_to(said.lines().next().unwrap_or_default(), 200);
    Err(DiskError(format!(
        "{program} failed ({}): {said}",
        out.status
    )))
}

/// Syncs the directory, so that a rename or removal in it is on disk.
fn sync_dir(dir: &Path) -> Result<(), DiskError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| DiskError::io(dir.display(), &e))?;
    did(Op::SyncDir);
    Ok(())
}

/// The steps of [`replace_file`] that make the boot image durable, as tests see them: what
/// `host-update.sh` scenario 12 used to check on the node with a system call trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// The temporary file synced.
    SyncTemp,
    /// Renamed to its final name.
    Rename,
    /// Its directory synced.
    SyncDir,
    /// The file synced again under its final name.
    SyncFile,
}

#[cfg(test)]
thread_local! {
    /// What this thread's [`replace_file`] calls did, in order (tests only).
    static OPS: std::cell::RefCell<Vec<Op>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Notes `op` as done, for the tests; nothing otherwise.
fn did(op: Op) {
    #[cfg(test)]
    OPS.with(|o| o.borrow_mut().push(op));
    #[cfg(not(test))]
    let _ = op;
}

/// Syncs the file `f`, and notes it as `op`.
fn sync_file(f: &File, op: Op) -> std::io::Result<()> {
    f.sync_all()?;
    did(op);
    Ok(())
}

/// `dir/name` with `bytes`: written to `dir/tmp`, synced, renamed, then the directory synced, then
/// the file under its final name synced. The temporary file is removed again when the write
/// fails.
///
/// What each step is for, on a vfat boot partition (the record's directory is ext4, where the
/// directory sync is what makes a rename durable and the file sync after it changes nothing):
/// the kernel's vfat rename writes the new directory entry with size 0 and no start cluster and
/// deletes the old name's entry, both in memory; the file's own sync is what writes its start
/// cluster and size into the new entry. Syncing the file first would write the new entry's
/// cluster and size to disk while the deletion of the temporary name may still be unwritten, and
/// a power cut then leaves both names live over one cluster chain (a later removal of the
/// temporary name frees the clusters of the boot image). So the directory is synced first: that
/// writes the new entry (empty) and the deletion of the old one together, and only then does the
/// file's sync give the entry its cluster and size. No second directory sync follows: the file's
/// sync already writes the entry that changed, and nothing else in the directory is pending.
///
/// What remains: a cut between the two syncs leaves the final name with size 0 and the data
/// clusters belonging to no entry, a state `stage` and `cancel` handle (an empty file is no boot
/// image). After the directory sync the new entry holds no chain yet (the file's own sync gives it
/// one), so the two names cannot share a chain at that point. What remains of the two-names state
/// is reasoned from the driver, not observed: a background write-back of the file's inode between
/// the rename and the directory sync (it writes the start cluster and size into the new entry
/// while the deletion of the old name may still be unwritten), and a rename done by the boot
/// loader or the firmware (not by this function) that a power cut interrupts. `stage` and
/// `cancel` refuse such a state (`check_boot_dir`, by names and sizes) rather than remove either
/// file.
///
/// `at` is called at each [`StopPoint`], in order, once that step is done: a development image's
/// test stops there ([`halt_at`]); otherwise it does nothing.
fn replace_file(
    dir: &Path,
    tmp: &str,
    name: &str,
    bytes: &[u8],
    at: &mut dyn FnMut(StopPoint),
) -> Result<(), DiskError> {
    let write = || -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(dir.join(tmp))?;
        f.write_all(bytes)?;
        sync_file(&f, Op::SyncTemp)?;
        std::fs::rename(dir.join(tmp), dir.join(name))?;
        did(Op::Rename);
        Ok(())
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(dir.join(tmp));
        return Err(DiskError::io(name, &e));
    }
    at(StopPoint::Rename);
    sync_dir(dir)?;
    at(StopPoint::Fsync1);
    File::open(dir.join(name))
        .and_then(|f| sync_file(&f, Op::SyncFile))
        .map_err(|e| DiskError::io(name, &e))?;
    at(StopPoint::Fsync2);
    Ok(())
}

/// [`Disk::install_boot_image`] in `dir`: the boot image written by [`replace_file`] under a
/// temporary name, with the test stop `stop` ([`halt_at`]).
fn install_into(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    stop: Option<StopPoint>,
) -> Result<(), DiskError> {
    // Not ending in `.efi`: a half-written file is never a boot entry.
    replace_file(dir, &temp_name(name), name, bytes, &mut |p| {
        halt_at(stop, p)
    })
}

/// A development image's test stop ([`super::test_stop`]): at `stop`, says so on standard error
/// and waits for good, so that the test cuts the power with the boot partition exactly as that
/// step left it: nothing more is written, and the command keeps the stage lock until the power is
/// cut. Never returns there; at any other point, or without a stop, does nothing.
fn halt_at(stop: Option<StopPoint>, point: StopPoint) {
    if stop != Some(point) {
        return;
    }
    let _ = writeln!(
        std::io::stderr(),
        "host-update stage: stopped for a test after {} ({STOP_SWITCH}, {STOP_VARIABLE}={}): cut the power now",
        match point {
            StopPoint::Rename => "the boot image's rename",
            StopPoint::Fsync1 => "the first sync after the boot image's rename",
            StopPoint::Fsync2 => "the second sync after the boot image's rename",
        },
        point.name()
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn remove(dir: &Path, name: &str) -> Result<(), DiskError> {
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DiskError::io(name, &e)),
    }
    sync_dir(dir)
}

/// Opens a partition for writing, exclusively: the kernel refuses (`EBUSY`) one that is mounted or
/// held by another device. A flag that cannot be passed is an error, never a write without it.
fn open_exclusive(node: &Path) -> Result<File, DiskError> {
    let excl = i32::try_from(OFlags::EXCL.bits())
        .map_err(|_| DiskError("cannot open a partition exclusively".into()))?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(excl)
        .open(node)
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == rustix::io::Errno::BUSY.raw_os_error() => {
                DiskError::in_use(node.display())
            }
            _ => DiskError::io(node.display(), &e),
        })
}

/// A name that is one file of the directory.
fn plain_name(name: &str) -> Result<(), DiskError> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(DiskError("not a file name".into()));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Dump {
    partitiontable: Table,
}

#[derive(Deserialize)]
struct Table {
    label: String,
    #[serde(default)]
    sectorsize: Option<u64>,
    partitions: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    node: String,
    size: u64,
    #[serde(rename = "type")]
    kind: String,
    uuid: String,
    #[serde(default)]
    name: String,
}

/// The node's system disk and boot partition.
#[derive(Debug)]
pub struct SystemDisk {
    /// `/dev/sda`: the disk the running `/usr` is on.
    device: PathBuf,
    /// The device of each partition of the table, as of the last read.
    nodes: Vec<PathBuf>,
    /// The lock of the host-update commands, held until `unlock` or until this is dropped.
    lock: Option<File>,
}

impl SystemDisk {
    /// The disk the running `/usr` is on (`/dev/mapper/usr`'s partitions' disk).
    pub fn open() -> Result<Self, DiskError> {
        let name = crate::host::boot_disk(Path::new("/"))
            .ok_or_else(|| DiskError("cannot find the disk the running /usr is on".into()))?;
        Ok(Self {
            device: Path::new("/dev").join(name),
            nodes: Vec::new(),
            lock: None,
        })
    }

    fn dir() -> PathBuf {
        Path::new("/").join(BOOT_IMAGES)
    }

    fn record_path() -> PathBuf {
        Path::new("/").join(RECORD_PATH)
    }

    /// The record's directory and file name.
    fn record_parts() -> Result<(PathBuf, String), DiskError> {
        let path = Self::record_path();
        match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            (Some(dir), Some(name)) => Ok((dir.to_owned(), name.to_owned())),
            _ => Err(DiskError("the record's path".into())),
        }
    }

    /// The device node of partition `part` of the table, as of the last [`Disk::partitions`], for
    /// a write path (labels, UUIDs, contents): never one the running `/usr` is built on.
    fn node(&self, part: usize) -> Result<&Path, DiskError> {
        let node = self
            .nodes
            .get(part)
            .filter(|_| (1..=6).contains(&part))
            .ok_or_else(|| DiskError(format!("no partition {part} in a slot")))?;
        let held = usr_partitions()?;
        let name = node.file_name().and_then(|n| n.to_str());
        if name.is_none_or(|n| held.iter().any(|h| h == n)) {
            return Err(DiskError(
                "refusing to write a partition the running /usr is built on".into(),
            ));
        }
        Ok(node)
    }

    /// Partition `part`'s number for `sfdisk`: its place in the table, from 1.
    fn number(part: usize) -> String {
        (part + 1).to_string()
    }

    fn sfdisk(&self, option: &str, part: usize, value: &str) -> Result<(), DiskError> {
        self.node(part)?;
        let device = self.device.to_string_lossy();
        run(SFDISK, &[option, &device, &Self::number(part), value]).map(drop)
    }
}

/// The number a device node name ends in (`/dev/sda2`: 2, `/dev/nvme0n1p11`: 11).
fn trailing_number(node: &str) -> Option<usize> {
    let start = node
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |i| i + 1);
    node[start..].parse().ok()
}

/// The names of the partitions (`sda2`) the dm-verity device `usr` is built on.
fn usr_partitions() -> Result<Vec<String>, DiskError> {
    let err = |e: std::io::Error| DiskError::io("/sys/block", &e);
    for entry in std::fs::read_dir("/sys/block").map_err(err)?.flatten() {
        let dir = entry.path();
        if std::fs::read_to_string(dir.join("dm/name")).is_ok_and(|n| n == "usr\n") {
            return std::fs::read_dir(dir.join("slaves"))
                .map_err(err)?
                .flatten()
                .map(|e| {
                    e.file_name()
                        .into_string()
                        .map_err(|_| DiskError("a partition with an odd name".into()))
                })
                .collect();
        }
    }
    Err(DiskError(
        "the running /usr is not on a dm-verity device".into(),
    ))
}

/// Whether the boot is from a counted entry that was not marked good. `counted` is the boot
/// loader's counter for this boot only (a trial, or an entry chosen by hand with no tries left);
/// an entry marked good and booted again has no counter. `blessed` is only asked of a trial.
pub(crate) fn not_marked_good(boot: crate::host::Boot) -> bool {
    boot.counted && !boot.blessed
}

/// A dropped disk releases its lock, as [`Disk::unlock`] does.
impl Drop for SystemDisk {
    fn drop(&mut self) {
        self.unlock();
    }
}

/// The lock file at `path`, exclusively locked without waiting; `None` if another holder has it.
fn try_lock(path: &Path) -> Result<Option<File>, DiskError> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| DiskError::io(path.display(), &e))?;
    match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(DiskError(format!("{}: {e}", path.display()))),
    }
}

impl Disk for SystemDisk {
    fn lock(&mut self) -> Result<bool, DiskError> {
        // A lock already held is kept when a second call is refused.
        match try_lock(&Path::new("/").join(LOCK_PATH))? {
            Some(file) => {
                self.lock = Some(file);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn unlock(&mut self) {
        // Unlocked, not only closed: a `flock` lasts while any copy of the descriptor is open, for
        // example in a child process between its fork and its exec.
        if let Some(file) = self.lock.take() {
            let _ = rustix::fs::flock(&file, FlockOperation::Unlock);
        }
    }

    fn preflight(&mut self, target: Slot) -> Result<(), DiskError> {
        // The target slot's partitions are the ones written: they pass the guard. The booted
        // slot's are always the ones the running /usr is built on, which the guard refuses by
        // design: they are only looked up.
        // The write opens each of them exclusively: a busy one is refused here, before anything is
        // changed. A check only: it can be taken between now and the write, which then fails.
        for part in slot_parts(target) {
            open_exclusive(self.node(part)?)?;
        }
        for part in slot_parts(other(target)) {
            self.nodes
                .get(part)
                .ok_or_else(|| DiskError(format!("no partition {part} in a slot")))?;
        }
        let (record_dir, _) = Self::record_parts()?;
        for dir in [Self::dir(), record_dir] {
            rustix::fs::access(&dir, Access::WRITE_OK)
                .map_err(|e| DiskError(format!("{} is not writable: {e}", dir.display())))?;
        }
        Ok(())
    }

    fn boot_free_space(&mut self) -> Result<u64, DiskError> {
        let dir = Self::dir();
        let stat =
            rustix::fs::statvfs(&dir).map_err(|e| DiskError(format!("{}: {e}", dir.display())))?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }

    async fn running_not_marked_good(&mut self) -> Result<bool, DiskError> {
        let boot = crate::host::boot(Path::new("/")).await.ok_or_else(|| {
            DiskError("cannot tell whether the running version was marked good".into())
        })?;
        Ok(not_marked_good(boot))
    }

    fn clean_temps(&mut self) -> Result<(), DiskError> {
        let (dir, name) = Self::record_parts()?;
        remove(&dir, &format!("{TEMP_PREFIX}{name}"))?;
        for f in self.boot_images()? {
            if f.name.starts_with(TEMP_PREFIX) {
                remove(&Self::dir(), &f.name)?;
            }
        }
        Ok(())
    }

    fn booted(&mut self) -> Result<Booted, DiskError> {
        let os_release = read_capped(OS_RELEASE, 16 * 1024)?;
        let running_version = osrel::one_value(&os_release, "IMAGE_VERSION")
            .ok_or_else(|| DiskError(format!("{OS_RELEASE} has no IMAGE_VERSION")))?
            .to_owned();
        let cmdline = read_capped(CMDLINE, 16 * 1024)?;
        let usrhash = RootHash::from_cmdline(&cmdline)
            .map_err(|e| DiskError(format!("the kernel command line: {e}")))?;
        Ok(Booted {
            running_version,
            usrhash,
            pcr_public_key: read_capped(BOOTED_PCR_PUBLIC_KEY, MAX_PCRPKEY_SIZE)?,
            certificate: read_capped(CERTIFICATE, MAX_CERTIFICATE_SIZE)?,
            boot_id: crate::host::boot_id(Path::new("/"))
                .ok_or_else(|| DiskError("cannot read this boot's id".into()))?,
        })
    }

    fn asked_stop(&mut self) -> Result<Option<StopPoint>, DiskError> {
        let cmdline = read_capped(CMDLINE, 16 * 1024)?;
        StopPoint::asked(&cmdline, std::env::var_os(STOP_VARIABLE).as_deref())
    }

    fn partitions(&mut self) -> Result<Vec<PartInfo>, DiskError> {
        let json = run(SFDISK, &["-J", &self.device.to_string_lossy()])?;
        let dump: Dump = serde_json::from_slice(&json)
            .map_err(|_| DiskError("cannot read the partition table".into()))?;
        let table = dump.partitiontable;
        if table.label != "gpt" {
            return Err(DiskError("the system disk has no GPT".into()));
        }
        let sector = table.sectorsize.unwrap_or(512);
        let mut parts = Vec::new();
        let mut nodes = Vec::new();
        for (i, e) in table.partitions.iter().enumerate() {
            // The table's order is the partitions' numbers (layout 1 has no gaps).
            let number = i + 1;
            let node = PathBuf::from(&e.node);
            if !node.starts_with("/dev") || trailing_number(&e.node) != Some(number) {
                return Err(DiskError(format!(
                    "partition {number} is not where it is expected"
                )));
            }
            let bad = |_| DiskError(format!("partition {number} has a UUID that is not one"));
            parts.push(PartInfo {
                type_uuid: Uuid::try_parse(&e.kind).map_err(bad)?,
                uuid: Uuid::try_parse(&e.uuid).map_err(bad)?,
                label: e.name.clone(),
                size: e
                    .size
                    .checked_mul(sector)
                    .ok_or_else(|| DiskError("a size".into()))?,
            });
            nodes.push(node);
        }
        self.nodes = nodes;
        Ok(parts)
    }

    fn read_record(&mut self) -> Result<Option<Vec<u8>>, DiskError> {
        match std::fs::read(Self::record_path()) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DiskError::io("the record of the last host update", &e)),
        }
    }

    fn write_record(&mut self, bytes: &[u8]) -> Result<(), DiskError> {
        let (dir, name) = Self::record_parts()?;
        replace_file(
            &dir,
            &format!("{TEMP_PREFIX}{name}"),
            &name,
            bytes,
            &mut |_| {},
        )
    }

    fn clear_record(&mut self) -> Result<(), DiskError> {
        let (dir, name) = Self::record_parts()?;
        remove(&dir, &name)
    }

    fn boot_images(&mut self) -> Result<Vec<BootFile>, DiskError> {
        let dir = Self::dir();
        let err = |e: std::io::Error| DiskError::io(dir.display(), &e);
        std::fs::read_dir(&dir)
            .map_err(err)?
            .map(|e| {
                let entry = e.map_err(err)?;
                Ok(BootFile {
                    name: entry
                        .file_name()
                        .into_string()
                        .map_err(|_| DiskError("a boot image with an odd name".into()))?,
                    size: entry.metadata().map_err(err)?.len(),
                })
            })
            .collect()
    }

    fn install_boot_image(
        &mut self,
        name: &str,
        bytes: &[u8],
        stop: Option<StopPoint>,
    ) -> Result<(), DiskError> {
        plain_name(name)?;
        install_into(&Self::dir(), name, bytes, stop)
    }

    fn remove_boot_image(&mut self, name: &str) -> Result<(), DiskError> {
        plain_name(name)?;
        remove(&Self::dir(), name)
    }

    fn set_label(&mut self, part: usize, label: &str) -> Result<(), DiskError> {
        self.sfdisk("--part-label", part, label)
    }

    fn set_uuid(&mut self, part: usize, uuid: Uuid) -> Result<(), DiskError> {
        self.sfdisk("--part-uuid", part, &uuid.to_string())
    }

    fn write_partition(&mut self, part: usize, src: &mut dyn Source) -> Result<(), DiskError> {
        let node = self.node(part)?;
        let err = |e: std::io::Error| DiskError::io(node.display(), &e);
        let mut dev = open_exclusive(node)?;
        let size = dev.seek(SeekFrom::End(0)).map_err(err)?;
        let want = src.seek(SeekFrom::End(0)).map_err(err)?;
        if size != want {
            return Err(DiskError(format!(
                "{} holds {size} bytes, the file {want}",
                node.display()
            )));
        }
        dev.rewind().map_err(err)?;
        src.rewind().map_err(err)?;
        let mut buf = vec![0; CHUNK];
        loop {
            let n = src.read(&mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            dev.write_all(&buf[..n]).map_err(err)?;
        }
        dev.sync_all().map_err(err)
    }

    fn partition_matches(&mut self, part: usize, src: &mut dyn Source) -> Result<bool, DiskError> {
        let node = self.node(part)?;
        let err = |e: std::io::Error| DiskError::io(node.display(), &e);
        let mut dev = fresh_read(node)?;
        src.rewind().map_err(err)?;
        let (mut a, mut b) = (vec![0; CHUNK], vec![0; CHUNK]);
        loop {
            let n = src.read(&mut a).map_err(err)?;
            if n == 0 {
                // The partition ends where the file does.
                return Ok(dev.read(&mut b[..1]).map_err(err)? == 0);
            }
            if dev.read_exact(&mut b[..n]).is_err() || a[..n] != b[..n] {
                return Ok(false);
            }
        }
    }

    fn verify_usr(&mut self, data: usize, hash: usize, root: &RootHash) -> Result<(), DiskError> {
        let (data, hash) = (self.node(data)?, self.node(hash)?);
        // Read from the disk, not from what was just written.
        fresh_read(data)?;
        fresh_read(hash)?;
        run(
            VERITYSETUP,
            &[
                "verify",
                &data.to_string_lossy(),
                &hash.to_string_lossy(),
                &root.to_string(),
            ],
        )
        .map(drop)
    }
}

/// `node` opened for reading with what the kernel cached of it dropped (it was written and synced
/// by this process, so nothing is lost).
fn fresh_read(node: &Path) -> Result<File, DiskError> {
    let err = |e: &dyn std::fmt::Display| DiskError(format!("{}: {e}", node.display()));
    let dev = File::open(node).map_err(|e| err(&e))?;
    rustix::fs::fadvise(&dev, 0, None, Advice::DontNeed).map_err(|e| err(&e))?;
    Ok(dev)
}

/// The controller that leads, as the node's own identity reaches it ([`crate::to_leader`]). Each
/// answer is asked over a new connection: the one at the end of a long write may be gone.
#[derive(Debug)]
pub struct ControllerTargets(pub AgentConfig);

impl TargetSource for ControllerTargets {
    async fn fetch(&mut self) -> Result<Target, TargetError> {
        crate::to_leader(&self.0, |mut client| async move {
            crate::host::target(&mut client).await
        })
        .await
        .map_err(target_error)
    }
}

/// An answer of the controller that is not a target: `UNIMPLEMENTED` is an old controller, which
/// does not know host targets; anything else is a failure with a short message.
fn target_error(e: crate::AgentError) -> TargetError {
    match e {
        crate::AgentError::Rpc(s) if s.code() == tonic::Code::Unimplemented => {
            TargetError::Unimplemented
        }
        e => TargetError::Failed(crate::sanitize_to(&e.to_string(), 300)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]
    use super::{
        OPS, Op, StopPoint, SystemDisk, TargetError, halt_at, install_into, replace_file,
        target_error, trailing_number, try_lock,
    };
    use crate::stage::Disk;

    #[test]
    fn unlock_releases_the_lock_while_a_copy_of_the_descriptor_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-update.lock");
        let file = try_lock(&path).unwrap().unwrap();
        assert!(try_lock(&path).unwrap().is_none(), "held");
        // A copy, as a child between fork and exec holds: closing the descriptor is not enough.
        let _copy = file.try_clone().unwrap();
        let mut disk = SystemDisk {
            device: "/dev/null".into(),
            nodes: Vec::new(),
            lock: Some(file),
        };
        disk.unlock();
        assert!(try_lock(&path).unwrap().is_some(), "released");
    }

    #[test]
    fn an_old_controller_is_told_from_a_failure() {
        let rpc = |s: tonic::Status| target_error(crate::AgentError::Rpc(s));
        assert_eq!(
            rpc(tonic::Status::unimplemented("no such method")),
            TargetError::Unimplemented
        );
        for other in [
            tonic::Status::unavailable("down"),
            tonic::Status::permission_denied("no"),
            tonic::Status::invalid_argument("the host target is not a release version"),
        ] {
            assert!(matches!(rpc(other), TargetError::Failed(_)));
        }
        // What it says is shown without hidden characters.
        let TargetError::Failed(said) = rpc(tonic::Status::unavailable("a\u{1b}[2Jb")) else {
            panic!("not a failure");
        };
        assert!(!said.contains('\u{1b}'), "{said:?}");
    }

    #[test]
    fn a_node_is_known_by_its_number_not_by_how_its_name_ends() {
        assert_eq!(trailing_number("/dev/sda1"), Some(1));
        assert_eq!(trailing_number("/dev/sda11"), Some(11));
        assert_eq!(trailing_number("/dev/nvme0n1p2"), Some(2));
        assert_eq!(trailing_number("/dev/vda"), None);
        assert_ne!(trailing_number("/dev/sda11"), Some(1));
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        replace_file(dir.path(), ".stage-x.tmp", "x", b"one", &mut |_| {}).unwrap();
        assert_eq!(std::fs::read(dir.path().join("x")).unwrap(), b"one");
        assert!(!dir.path().join(".stage-x.tmp").exists());
        // The rename fails (the name is a directory that holds something): the temporary file is
        // removed again, and what was there is as it was.
        std::fs::create_dir(dir.path().join("y")).unwrap();
        std::fs::write(dir.path().join("y/keep"), b"k").unwrap();
        assert!(replace_file(dir.path(), ".stage-y.tmp", "y", b"two", &mut |_| {}).is_err());
        assert!(!dir.path().join(".stage-y.tmp").exists());
        assert!(dir.path().join("y/keep").exists());
    }

    /// The test stops of `host-update.sh` scenario 12 are where it says they are: the first right
    /// after the rename (the final name there, the temporary one gone), then one after each of the
    /// two syncs, in that order; none when the write fails.
    #[test]
    fn the_test_stops_follow_the_rename_and_each_sync_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut seen = Vec::new();
        replace_file(dir.path(), ".stage-x.tmp", "x", b"one", &mut |p| {
            let final_name = std::fs::read(dir.path().join("x")).ok();
            let temp = dir.path().join(".stage-x.tmp").exists();
            seen.push((p, final_name, temp));
        })
        .unwrap();
        let after = |p| (p, Some(b"one".to_vec()), false);
        assert_eq!(
            seen,
            [
                after(StopPoint::Rename),
                after(StopPoint::Fsync1),
                after(StopPoint::Fsync2)
            ]
        );

        std::fs::create_dir(dir.path().join("y")).unwrap();
        std::fs::write(dir.path().join("y/keep"), b"k").unwrap();
        let mut seen = Vec::new();
        assert!(
            replace_file(dir.path(), ".stage-y.tmp", "y", b"two", &mut |p| seen
                .push(p))
            .is_err()
        );
        assert!(seen.is_empty(), "{seen:?}");
    }

    /// A stop waits for good at its own point and passes every other one.
    #[test]
    fn a_test_stop_halts_only_at_its_point() {
        for stop in [None, Some(StopPoint::Fsync1), Some(StopPoint::Fsync2)] {
            halt_at(stop, StopPoint::Rename);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        // Never joined: the thread sleeps at its stop until the test program ends.
        std::thread::spawn(move || {
            halt_at(Some(StopPoint::Fsync1), StopPoint::Fsync1);
            let _ = tx.send(());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "returned from its own point"
        );
    }

    /// What `host-update.sh` scenario 12 checked on the node with a system call trace, before
    /// the test stop replaced it: the temporary file synced, renamed, then the directory synced,
    /// then the file synced under its final name, in that order, with the test stops after the
    /// rename and after each of the two syncs.
    #[test]
    fn the_boot_image_is_synced_renamed_and_synced_twice_in_that_order() {
        #[derive(Debug, PartialEq)]
        enum Seen {
            Did(Op),
            Stop(StopPoint),
        }
        let drain = || {
            OPS.with(|o| std::mem::take(&mut *o.borrow_mut()))
                .into_iter()
                .map(Seen::Did)
                .collect::<Vec<_>>()
        };
        let dir = tempfile::tempdir().unwrap();
        drain();
        let mut seen = Vec::new();
        replace_file(dir.path(), ".stage-x.tmp", "x", b"one", &mut |p| {
            seen.extend(drain());
            seen.push(Seen::Stop(p));
        })
        .unwrap();
        seen.extend(drain());
        use Seen::*;
        assert_eq!(
            seen,
            [
                Did(Op::SyncTemp),
                Did(Op::Rename),
                Stop(StopPoint::Rename),
                Did(Op::SyncDir),
                Stop(StopPoint::Fsync1),
                Did(Op::SyncFile),
                Stop(StopPoint::Fsync2),
            ]
        );
    }

    /// The boot image's install stops where a development image's test asks, and only there:
    /// the boot image renamed, nothing more done.
    #[test]
    fn the_boot_image_s_install_halts_at_the_stop_asked() {
        let dir = tempfile::tempdir().unwrap();
        install_into(dir.path(), "a.efi", b"a", None).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_owned();
        // Never joined: the thread sleeps at its stop until the test program ends (it holds no
        // file open there, so the directory is still removed when the test returns).
        std::thread::spawn(move || {
            let _ = install_into(&path, "c.efi", b"c", Some(StopPoint::Rename));
            let _ = tx.send(());
        });
        // Its stop comes after the rename, and the rename after a sync that a busy disk makes long:
        // whether it goes past the stop is asked only once it is there (#139).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !dir.path().join("c.efi").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the boot image is not renamed within 60 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "returned past its stop"
        );
        assert_eq!(std::fs::read(dir.path().join("c.efi")).unwrap(), b"c");
        assert_eq!(std::fs::read(dir.path().join("a.efi")).unwrap(), b"a");
    }
}

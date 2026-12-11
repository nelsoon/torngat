//! A [`Disk`] made of plain files, for the tests of the whole sequence: the table, six partitions
//! (small files; the table says what layout 1 says), a boot partition directory and the record
//! live in one directory. Every call is an operation that is counted and logged, and can be made
//! to fail or to be cut by a power loss: after that every call fails, and what is on the files
//! stays as it was left (a new `FileDisk` on the directory is the node after the reboot). A cut
//! during `install_boot_image` leaves a truncated temporary file (never a file ending in `.efi`),
//! one during `write_record` a truncated temporary file beside the old record (never a
//! half-written record). With [`Faults::cut_empty`] a cut during `install_boot_image` is the one
//! of a vfat rename that reached the disk without the file's inode: the final name exists and is
//! empty, the temporary file is gone. With [`Faults::cut_shared`] both names exist with the whole
//! boot image.

#![allow(clippy::unwrap_used)]

use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use torngat_hostupdate::{RootHash, Slot};
use uuid::{Uuid, uuid};

use super::{
    BootFile, Booted, Disk, DiskError, PartInfo, Source, StopPoint, TEMP_PREFIX, slot_parts,
    temp_name,
};

const ESP: Uuid = uuid!("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
const USR: Uuid = uuid!("8484680c-9521-48c6-9c11-b0720656f69e");
const USR_VERITY: Uuid = uuid!("77ff5f63-e7b6-4633-acf4-1565b864c0e6");
const USR_VERITY_SIG: Uuid = uuid!("e7bb33fb-06cf-4e81-8273-e543b413e2e2");
const ROOT: Uuid = uuid!("4f68bce3-e8cd-4db1-96e7-fbcaf984b709");
const MIB: u64 = 1 << 20;

/// The sizes of the partition files (the data, hash and signature partition of a slot).
pub const SIZES: [u64; 3] = [64 * 1024, 32 * 1024, 16 * 1024];

/// How a call is made to fail.
#[derive(Debug, Clone, Copy, Default)]
pub struct Faults {
    /// The call with this number (from 1) fails without effect; the next ones work.
    pub fail_at: Option<usize>,
    /// Power is cut during the call with this number: it has a partial effect, and every later
    /// call fails.
    pub cut_at: Option<usize>,
    /// The `write_partition` call with this number (from 1) writes a changed byte.
    pub corrupt_write: Option<usize>,
    /// A power cut during `install_boot_image` leaves the final name present and empty (a vfat
    /// rename whose inode was not written), not a truncated temporary file.
    pub cut_empty: bool,
    /// A power cut during `install_boot_image` leaves both the final name and the temporary
    /// file, each with the whole boot image (a vfat rename whose new entry reached the disk with
    /// its clusters while the deletion of the old entry did not): the two share their data.
    pub cut_shared: bool,
    /// From the `partitions` call with this number on, the booted slot is the other one.
    pub swap_from: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    type_uuid: Uuid,
    uuid: Uuid,
    label: String,
    size: u64,
}

pub struct FileDisk {
    dir: PathBuf,
    pub booted: Booted,
    pub faults: Faults,
    calls: usize,
    writes: usize,
    tables: usize,
    dead: bool,
    lock: Option<std::fs::File>,
    /// What the data and hash partitions must hold for [`Disk::verify_usr`] to pass (a stand-in
    /// for `veritysetup`, which needs a real hash tree).
    pub good_usr: Option<(Vec<u8>, Vec<u8>)>,
    /// The root hash [`Disk::verify_usr`] must be given to pass (what `veritysetup verify` would
    /// compare the hash tree's root with); `None`: any.
    pub good_root: Option<RootHash>,
    /// What the boot loader and `systemd-bless-boot` say, as [`Disk::running_not_marked_good`]
    /// answers it: `Some(true)` the running boot is from a counted entry not marked good, `None`
    /// that it cannot be told.
    pub not_marked_good: Option<bool>,
    /// The root hash of every `verify_usr` call.
    pub verified: Vec<RootHash>,
    /// Partitions (table positions) that cannot be opened exclusively: mounted, or held open.
    pub busy: Vec<usize>,
    /// The bytes free on the boot partition.
    pub boot_free: u64,
    /// Every call, by name, in order.
    pub log: Vec<String>,
    /// The test stop given to each `install_boot_image` call, in order.
    pub stops: Vec<Option<StopPoint>>,
    /// The stop a test asks for, as [`Disk::asked_stop`] answers it.
    pub test_stop: Option<StopPoint>,
    /// [`Disk::asked_stop`] fails, as a bad value of the variable makes it.
    pub bad_test_stop: bool,
    /// [`Disk::asked_stop`] was called.
    pub test_stop_read: bool,
}

/// A dropped disk releases its lock, as a dropped [`SystemDisk`] does, through [`Disk::unlock`].
///
/// [`SystemDisk`]: super::system::SystemDisk
impl Drop for FileDisk {
    fn drop(&mut self) {
        self.unlock();
    }
}

impl std::fmt::Debug for FileDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDisk")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Operations that change something (the others only read).
pub const MUTATING: [&str; 7] = [
    "write_record",
    "clear_record",
    "install_boot_image",
    "remove_boot_image",
    "set_label",
    "set_uuid",
    "write_partition",
];

impl FileDisk {
    /// A new disk in `dir`: the node booted `booted` from `booted_slot` (labelled with
    /// `running`), the other slot has `other` labels and `other_bytes` contents.
    pub fn create(
        dir: &Path,
        booted: Booted,
        booted_slot: Slot,
        running: &str,
        other: [&str; 3],
    ) -> Self {
        let (usr, verity) = booted.usrhash.uuids();
        let n = |i: u8| Uuid::from_bytes([i; 16]);
        let label = |v: &str| {
            [
                format!("torngat_{v}"),
                format!("torngat_{v}_verity"),
                format!("torngat_{v}_verity_sig"),
            ]
        };
        let mine = label(running);
        let theirs = other.map(String::from);
        let (a, b, a_uuids, b_uuids) = match booted_slot {
            Slot::A => (mine, theirs, [usr, verity, n(4)], [n(5), n(6), n(7)]),
            Slot::B => (theirs, mine, [n(5), n(6), n(7)], [usr, verity, n(4)]),
        };
        let slot = [USR, USR_VERITY, USR_VERITY_SIG];
        let nominal = [3 * 1024 * MIB, 256 * MIB, 16 * 1024];
        let mut table = vec![Entry {
            type_uuid: ESP,
            uuid: n(1),
            label: "esp".into(),
            size: 512 * MIB,
        }];
        for (labels, uuids) in [(&a, a_uuids), (&b, b_uuids)] {
            for k in 0..3 {
                table.push(Entry {
                    type_uuid: slot[k],
                    uuid: uuids[k],
                    label: labels[k].clone(),
                    size: nominal[k],
                });
            }
        }
        table.push(Entry {
            type_uuid: ROOT,
            uuid: n(8),
            label: "root".into(),
            size: 100 << 30,
        });
        std::fs::create_dir_all(dir.join("esp")).unwrap();
        std::fs::write(dir.join("table.json"), serde_json::to_vec(&table).unwrap()).unwrap();
        for i in 1..=6 {
            // Each partition has contents of its own: a write over it shows.
            let k = (i - 1) % 3;
            let fill = u8::try_from(0x10 * i).unwrap();
            std::fs::write(
                dir.join(format!("p{i}")),
                vec![fill; usize::try_from(SIZES[k]).unwrap()],
            )
            .unwrap();
        }
        Self::open(dir, booted)
    }

    /// The disk in `dir`, as a node finds it after a reboot.
    pub fn open(dir: &Path, booted: Booted) -> Self {
        Self {
            dir: dir.to_owned(),
            booted,
            faults: Faults::default(),
            calls: 0,
            writes: 0,
            tables: 0,
            dead: false,
            lock: None,
            good_usr: None,
            good_root: None,
            not_marked_good: Some(false),
            verified: Vec::new(),
            busy: Vec::new(),
            boot_free: 1 << 30,
            log: Vec::new(),
            stops: Vec::new(),
            test_stop: None,
            bad_test_stop: false,
            test_stop_read: false,
        }
    }

    fn table(&self) -> Vec<Entry> {
        serde_json::from_slice(&std::fs::read(self.dir.join("table.json")).unwrap()).unwrap()
    }

    fn save(&self, table: &[Entry]) {
        std::fs::write(
            self.dir.join("table.json"),
            serde_json::to_vec(table).unwrap(),
        )
        .unwrap();
    }

    /// The table as it is on the files, without counting a call.
    pub fn peek_table(&self) -> Vec<PartInfo> {
        self.table()
            .into_iter()
            .map(|e| PartInfo {
                type_uuid: e.type_uuid,
                uuid: e.uuid,
                label: e.label,
                size: e.size,
            })
            .collect()
    }

    pub fn peek_partition(&self, i: usize) -> Vec<u8> {
        std::fs::read(self.dir.join(format!("p{i}"))).unwrap()
    }

    pub fn peek_boot_images(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.dir.join("esp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    pub fn peek_boot_image(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.join("esp").join(name)).unwrap()
    }

    /// A boot image whose file the disk lost the contents of: the name stays, with size 0.
    pub fn empty_boot_image(&self, name: &str) {
        self.put_boot_image(name, b"");
    }

    /// A copy of the lock's descriptor: what a process started by another thread holds until its
    /// `exec`.
    pub fn copy_of_lock(&self) -> std::fs::File {
        self.lock.as_ref().unwrap().try_clone().unwrap()
    }

    pub fn put_boot_image(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.dir.join("esp").join(name), bytes).unwrap();
    }

    pub fn peek_record(&self) -> Option<Vec<u8>> {
        std::fs::read(self.dir.join("record")).ok()
    }

    /// A temporary file of the record (what a cut during its write leaves) exists.
    pub fn has_record_temp(&self) -> bool {
        self.dir.join("record.tmp").exists()
    }

    pub fn put_record(&self, bytes: &[u8]) {
        std::fs::write(self.dir.join("record"), bytes).unwrap();
    }

    pub fn set_entry(&self, i: usize, label: Option<&str>, uuid: Option<Uuid>) {
        let mut t = self.table();
        if let Some(l) = label {
            t[i].label = l.into();
        }
        if let Some(u) = uuid {
            t[i].uuid = u;
        }
        self.save(&t);
    }

    pub fn remove_entry(&self, i: usize) {
        let mut t = self.table();
        t.remove(i);
        self.save(&t);
    }

    /// How many calls so far.
    pub fn calls(&self) -> usize {
        self.calls
    }

    /// The names of the calls that changed something.
    pub fn changes(&self) -> Vec<&str> {
        self.log
            .iter()
            .map(String::as_str)
            .filter(|n| MUTATING.contains(n))
            .collect()
    }

    /// Counts the call. `Err` when it must fail without effect; `Ok(true)` when power is cut
    /// during it (the caller does the partial effect, then calls [`Self::cut`]).
    fn call(&mut self, name: &str) -> Result<bool, DiskError> {
        self.log.push(name.into());
        if self.dead {
            return Err(DiskError("power is off".into()));
        }
        self.calls += 1;
        if self.faults.fail_at == Some(self.calls) {
            return Err(DiskError(format!("injected failure in {name}")));
        }
        Ok(self.faults.cut_at == Some(self.calls))
    }

    fn cut(&mut self) -> DiskError {
        self.dead = true;
        DiskError("power cut".into())
    }

    /// The partitions (of a slot) the running `/usr` is built on: the ones that have the UUIDs of
    /// the halves of the booted root hash, whatever the table's order says.
    fn usr_built_on(&self) -> Vec<usize> {
        let (usr, verity) = self.booted.usrhash.uuids();
        let table = self.peek_table();
        (1..=6)
            .filter(|&i| table[i].uuid == usr || table[i].uuid == verity)
            .collect()
    }

    /// The file of partition `part` for a write path, as [`SystemDisk`]'s `node` gives it: a slot
    /// partition, and never one the running `/usr` is built on.
    ///
    /// [`SystemDisk`]: super::system::SystemDisk
    fn part_path(&self, part: usize) -> Result<PathBuf, DiskError> {
        if !(1..=6).contains(&part) || self.usr_built_on().contains(&part) {
            return Err(DiskError(format!(
                "refusing to write partition {part}: not a slot's, or the running /usr is built on it"
            )));
        }
        Ok(self.dir.join(format!("p{part}")))
    }
}

impl Disk for FileDisk {
    fn lock(&mut self) -> Result<bool, DiskError> {
        if self.call("lock")? {
            return Err(self.cut());
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("lock"))
            .unwrap();
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                self.lock = Some(file);
                Ok(true)
            }
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(false),
            Err(e) => Err(DiskError(format!("flock: {e}"))),
        }
    }

    fn unlock(&mut self) {
        // Unlocked, not only closed: a process another thread starts (the tests run in parallel
        // in one process) holds a copy of every descriptor until its `exec`, and a `flock` lasts
        // while a copy is open.
        if let Some(file) = self.lock.take() {
            let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::Unlock);
        }
    }

    fn preflight(&mut self, target: Slot) -> Result<(), DiskError> {
        if self.call("preflight")? {
            return Err(self.cut());
        }
        // Only the target slot's partitions go through the guard of the write paths.
        for part in slot_parts(target) {
            self.part_path(part)?;
            if self.busy.contains(&part) {
                return Err(DiskError::in_use(format!("partition {part}")));
            }
        }
        Ok(())
    }

    fn boot_free_space(&mut self) -> Result<u64, DiskError> {
        if self.call("boot_free_space")? {
            return Err(self.cut());
        }
        Ok(self.boot_free)
    }

    async fn running_not_marked_good(&mut self) -> Result<bool, DiskError> {
        if self.call("running_not_marked_good")? {
            return Err(self.cut());
        }
        self.not_marked_good.ok_or_else(|| {
            DiskError("cannot tell whether the running version was marked good".into())
        })
    }

    fn clean_temps(&mut self) -> Result<(), DiskError> {
        if self.call("clean_temps")? {
            return Err(self.cut());
        }
        let _ = std::fs::remove_file(self.dir.join("record.tmp"));
        for name in self.peek_boot_images() {
            if name.starts_with(TEMP_PREFIX) {
                std::fs::remove_file(self.dir.join("esp").join(name)).unwrap();
            }
        }
        Ok(())
    }

    fn booted(&mut self) -> Result<Booted, DiskError> {
        if self.call("booted")? {
            return Err(self.cut());
        }
        Ok(self.booted.clone())
    }

    fn partitions(&mut self) -> Result<Vec<PartInfo>, DiskError> {
        if self.call("partitions")? {
            return Err(self.cut());
        }
        self.tables += 1;
        let mut parts = self.peek_table();
        if self.faults.swap_from.is_some_and(|n| self.tables >= n) {
            // Slot A's and slot B's UUIDs change places: what was the other slot is booted.
            for k in 0..3 {
                let (a, b) = (parts[1 + k].uuid, parts[4 + k].uuid);
                parts[1 + k].uuid = b;
                parts[4 + k].uuid = a;
            }
        }
        Ok(parts)
    }

    fn read_record(&mut self) -> Result<Option<Vec<u8>>, DiskError> {
        if self.call("read_record")? {
            return Err(self.cut());
        }
        Ok(self.peek_record())
    }

    fn write_record(&mut self, bytes: &[u8]) -> Result<(), DiskError> {
        let cut = self.call("write_record")?;
        if cut {
            // A truncated temporary file, not renamed: the record is the old one, or none.
            std::fs::write(self.dir.join("record.tmp"), &bytes[..bytes.len() / 2]).unwrap();
            return Err(self.cut());
        }
        std::fs::write(self.dir.join("record"), bytes).unwrap();
        Ok(())
    }

    fn clear_record(&mut self) -> Result<(), DiskError> {
        if self.call("clear_record")? {
            return Err(self.cut());
        }
        let _ = std::fs::remove_file(self.dir.join("record"));
        Ok(())
    }

    fn boot_images(&mut self) -> Result<Vec<BootFile>, DiskError> {
        if self.call("boot_images")? {
            return Err(self.cut());
        }
        Ok(self
            .peek_boot_images()
            .into_iter()
            .map(|name| BootFile {
                size: self.peek_boot_image(&name).len() as u64,
                name,
            })
            .collect())
    }

    fn asked_stop(&mut self) -> Result<Option<StopPoint>, DiskError> {
        self.test_stop_read = true;
        if self.bad_test_stop {
            return Err(DiskError("a bad test stop".into()));
        }
        Ok(self.test_stop)
    }

    fn install_boot_image(
        &mut self,
        name: &str,
        bytes: &[u8],
        stop: Option<StopPoint>,
    ) -> Result<(), DiskError> {
        self.stops.push(stop);
        let cut = self.call("install_boot_image")?;
        let esp = self.dir.join("esp");
        if cut && self.faults.cut_empty {
            // Renamed, and the disk has the new entry without its size and clusters.
            std::fs::write(esp.join(name), b"").unwrap();
            return Err(self.cut());
        }
        if cut && self.faults.cut_shared {
            std::fs::write(esp.join(name), bytes).unwrap();
            std::fs::write(esp.join(temp_name(name)), bytes).unwrap();
            return Err(self.cut());
        }
        if cut {
            // Written beside, truncated, not renamed, and not named like a boot image.
            let temp = temp_name(name);
            std::fs::write(esp.join(temp), &bytes[..bytes.len() / 2]).unwrap();
            return Err(self.cut());
        }
        std::fs::write(esp.join(name), bytes).unwrap();
        Ok(())
    }

    fn remove_boot_image(&mut self, name: &str) -> Result<(), DiskError> {
        if self.call("remove_boot_image")? {
            return Err(self.cut());
        }
        let _ = std::fs::remove_file(self.dir.join("esp").join(name));
        Ok(())
    }

    fn set_label(&mut self, part: usize, label: &str) -> Result<(), DiskError> {
        if self.call("set_label")? {
            return Err(self.cut());
        }
        self.part_path(part)?;
        self.set_entry(part, Some(label), None);
        Ok(())
    }

    fn set_uuid(&mut self, part: usize, uuid: Uuid) -> Result<(), DiskError> {
        if self.call("set_uuid")? {
            return Err(self.cut());
        }
        self.part_path(part)?;
        self.set_entry(part, None, Some(uuid));
        Ok(())
    }

    fn write_partition(&mut self, part: usize, src: &mut dyn Source) -> Result<(), DiskError> {
        let cut = self.call("write_partition")?;
        self.writes += 1;
        let path = self.part_path(part)?;
        if self.busy.contains(&part) {
            return Err(DiskError("Device or resource busy (os error 16)".into()));
        }
        let mut bytes = Vec::new();
        src.rewind().unwrap();
        src.read_to_end(&mut bytes).unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        if bytes.len() as u64 != size {
            return Err(DiskError("the file does not fill the partition".into()));
        }
        if cut {
            // Half of it.
            let mut old = std::fs::read(&path).unwrap();
            let half = bytes.len() / 2;
            old[..half].copy_from_slice(&bytes[..half]);
            std::fs::write(&path, old).unwrap();
            return Err(self.cut());
        }
        if self.faults.corrupt_write == Some(self.writes) {
            bytes[0] ^= 0xff;
        }
        std::fs::write(&path, bytes).unwrap();
        Ok(())
    }

    fn partition_matches(&mut self, part: usize, src: &mut dyn Source) -> Result<bool, DiskError> {
        if self.call("partition_matches")? {
            return Err(self.cut());
        }
        self.part_path(part)?;
        let mut bytes = Vec::new();
        src.seek(SeekFrom::Start(0)).unwrap();
        src.read_to_end(&mut bytes).unwrap();
        Ok(bytes == self.peek_partition(part))
    }

    fn verify_usr(&mut self, data: usize, hash: usize, root: &RootHash) -> Result<(), DiskError> {
        if self.call("verify_usr")? {
            return Err(self.cut());
        }
        self.part_path(data)?;
        self.part_path(hash)?;
        self.verified.extend([*root]);
        if self.good_root.is_some_and(|good| good != *root) {
            return Err(DiskError(
                "the hash tree's root is not the root hash given".into(),
            ));
        }
        match &self.good_usr {
            Some((d, h)) if *d != self.peek_partition(data) || *h != self.peek_partition(hash) => {
                Err(DiskError(
                    "the data does not verify against the root hash".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

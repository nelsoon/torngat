//! What the uploads of this directory may take of the disk, and how many parts come at once.
//!
//! The disk is also the store's, and a full one stops every write of the cluster. So no byte is
//! written that would leave less than a floor free ([`Disk::floor`]), what the parts under way here
//! still bring counted. An organization's uploads take at most as much as is then left above the floor:
//! alone it gets half of the room there is, and the others always find some.
//!
//! All is counted in memory, by the program that writes the files: what is kept is measured from the
//! disk at the first upload, with the organization that each upload's directory names, so the bounds
//! hold again after a restart.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use torngat_api::Name;
use uuid::Uuid;

use crate::{Target, UploadError, part_number, upload_uid, write_whole};

/// Parts written at once, each with a buffer of 1 MiB. This figure and the ones below are a starting
/// judgement, to be set by a load run.
pub const PARTS_AT_ONCE: usize = 32;
/// Those of one organization.
pub const PARTS_AT_ONCE_OF_ONE: usize = 4;
/// Uploads that are being finished at once, each reading all of it from the disk; one of an
/// organization.
pub const FINISHES_AT_ONCE: usize = 4;
/// The part of the disk that uploads leave free: one in this many bytes, and files.
const FLOOR_PART: u64 = 5;
/// The least that they leave free: the journal and an update take as much on a small disk too.
const FLOOR_AT_LEAST: u64 = 5 << 30;
/// The most that they leave free. The other writers do not grow with the disk: the largest, the
/// system's journal, keeps to 4 GiB.
const FLOOR_AT_MOST: u64 = 50 << 30;
/// What a file counts for its organization at least, so that many tiny parts are not free.
const SMALLEST: u64 = 64 << 10;

/// In an upload's directory: the name of its organization, for the count after a restart.
const ORG: &str = "organization";

/// What a file system has, as [`Uploads::keeping_free`](crate::Uploads::keeping_free) reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disk {
    pub bytes: u64,
    /// Of them, free for this program.
    pub free: u64,
    pub files: u64,
    pub files_free: u64,
}

impl Disk {
    /// The file system of `path`.
    pub fn of(path: &Path) -> std::io::Result<Self> {
        let s = rustix::fs::statvfs(path)?;
        Ok(Self {
            bytes: s.f_blocks.saturating_mul(s.f_frsize),
            free: s.f_bavail.saturating_mul(s.f_frsize),
            files: s.f_files,
            files_free: s.f_favail,
        })
    }

    /// The bytes that uploads leave free.
    pub fn floor(&self) -> u64 {
        (self.bytes / FLOOR_PART).clamp(FLOOR_AT_LEAST, FLOOR_AT_MOST)
    }

    /// What is free above the floor: nothing when too few files are left.
    fn above(&self) -> u64 {
        if self.files_free < self.files / FLOOR_PART {
            return 0;
        }
        self.free.saturating_sub(self.floor())
    }
}

/// How the disk is read ([`Disk::of`], or a test's).
type Read = Arc<dyn Fn(&Path) -> std::io::Result<Disk> + Send + Sync>;

/// One upload's files on the disk.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    org: Option<Name>,
    /// What its parts count for its organization.
    counts: u64,
}

fn counted(len: u64) -> u64 {
    len.max(SMALLEST)
}

impl Kept {
    /// What is in the upload's directory `dir`: nothing, if it is not there.
    pub fn read(dir: &Path) -> std::io::Result<Self> {
        let mut kept = Self::default();
        let entries = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(kept),
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let len = match entry.metadata() {
                // A temporary file of a request that ended meanwhile.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                m => m?.len(),
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if part_number(name).is_some() {
                kept.counts += counted(len);
            } else if name == ORG {
                let org = std::fs::read_to_string(entry.path())?;
                kept.org = Name::new(org).ok();
            }
        }
        Ok(kept)
    }
}

/// Writes in `dir` that its upload is of `org`.
pub(crate) fn name_org(dir: &Path, org: &Name) -> std::io::Result<()> {
    write_whole(dir, ORG, org.as_str().as_bytes())
}

#[derive(Debug)]
struct UnderWay {
    of: Target,
    /// What it was let write, and what it has written.
    may: u64,
    written: u64,
}

#[derive(Debug, Default)]
struct State {
    kept: HashMap<Uuid, Kept>,
    under_way: HashMap<u64, UnderWay>,
    last: u64,
    /// The uploads whose parts are read to finish them, each with its organization.
    finishing: HashMap<Uuid, Option<Name>>,
    /// The uploads whose files are being removed.
    removing: HashSet<Uuid>,
}

impl State {
    /// Whether what is under way may be written, `id` among it.
    fn check(&self, id: u64, disk: Disk) -> Result<(), UploadError> {
        let to_come = self.under_way.values();
        let to_come: u64 = to_come.map(|w| w.may.saturating_sub(w.written)).sum();
        let Some(left) = disk.above().checked_sub(to_come) else {
            return Err(UploadError::DiskFull(disk));
        };
        let this = self.under_way.get(&id);
        let org = this.and_then(|w| w.of.org.as_ref());
        if org.is_none() {
            return Ok(());
        }
        let kept = self.kept.values().filter(|k| k.org.as_ref() == org);
        let coming = self.under_way.values().filter(|w| w.of.org.as_ref() == org);
        let own = kept.map(|k| k.counts).sum::<u64>() + coming.map(|w| counted(w.may)).sum::<u64>();
        if own <= left {
            return Ok(());
        }
        // Not for what the organization has already, which it could finish or delete.
        if left == 0 || own == this.map_or(0, |w| counted(w.may)) {
            return Err(UploadError::DiskFull(disk));
        }
        Err(UploadError::ShareFull)
    }
}

/// The count of one directory's uploads, shared by the clones of its
/// [`Uploads`](crate::Uploads).
#[derive(Default)]
pub(crate) struct Space {
    /// `None`: no floor and no share, as in tests.
    disk: Option<Read>,
    /// Held while files get or lose their names, so that what is counted is what is there; whether
    /// the directory was measured. A removal deletes without it, once the upload is in `removing`:
    /// nothing else changes its files then, and it counts until they are gone.
    pub files: Arc<tokio::sync::Mutex<bool>>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Space {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Space").finish_non_exhaustive()
    }
}

impl Space {
    /// On a disk that is what `read` says.
    pub fn on(read: impl Fn(&Path) -> std::io::Result<Disk> + Send + Sync + 'static) -> Self {
        Self {
            disk: Some(Arc::new(read)),
            ..Self::default()
        }
    }

    pub fn keeps_free(&self) -> bool {
        self.disk.is_some()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Measures every upload under `root`. One that cannot be looked at is said and not counted: it
    /// holds nobody's uploads back.
    pub fn measure(&self, root: &Path) -> std::io::Result<()> {
        let mut kept = HashMap::new();
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let Some(image) = entry.file_name().to_str().and_then(upload_uid) else {
                continue;
            };
            match Kept::read(&entry.path()) {
                Ok(found) => drop(kept.insert(image, found)),
                Err(error) => tracing::warn!(%image, %error, "an upload cannot be measured"),
            }
        }
        self.lock().kept = kept;
        Ok(())
    }

    /// The organization that `image`'s upload is counted for.
    pub fn org(&self, image: Uuid) -> Option<Name> {
        self.lock().kept.get(&image)?.org.clone()
    }

    pub fn set(&self, image: Uuid, kept: Kept) {
        self.lock().kept.insert(image, kept);
    }

    pub fn forget(&self, image: Uuid) {
        self.lock().kept.remove(&image);
    }

    /// Whether `image`'s parts are read to finish it: none may change meanwhile.
    pub fn is_finishing(&self, image: Uuid) -> bool {
        self.lock().finishing.contains_key(&image)
    }

    /// Whether a part of `image` is on its way, or its parts are read to finish it.
    pub fn is_under_way(&self, image: Uuid) -> bool {
        let st = self.lock();
        st.finishing.contains_key(&image) || st.under_way.values().any(|w| w.of.image == image)
    }

    /// Refuses `image` while its files are removed.
    pub fn stays(&self, image: Uuid) -> Result<(), UploadError> {
        match self.lock().removing.contains(&image) {
            true => Err(UploadError::Removing),
            false => Ok(()),
        }
    }

    /// Lets the files of `image` be removed, until what this gives is dropped: once at a time.
    pub fn remove(self: &Arc<Self>, image: Uuid) -> Result<Removing, UploadError> {
        if !self.lock().removing.insert(image) {
            return Err(UploadError::Removing);
        }
        Ok(Removing {
            space: self.clone(),
            image,
        })
    }

    /// Lets the parts of `image` be read to finish it, until what this gives is dropped: once at a
    /// time, one image of an organization, and [`FINISHES_AT_ONCE`] in all.
    pub fn finish(self: &Arc<Self>, image: Uuid) -> Result<Finishing, UploadError> {
        let mut st = self.lock();
        let org = st.kept.get(&image).and_then(|k| k.org.clone());
        if st.finishing.contains_key(&image) {
            return Err(UploadError::Finishing);
        }
        if org.is_some() && st.finishing.values().any(|o| *o == org) {
            return Err(UploadError::ShareFinishing);
        }
        if st.finishing.len() >= FINISHES_AT_ONCE {
            return Err(UploadError::FinishesBusy);
        }
        st.finishing.insert(image, org);
        Ok(Finishing {
            space: self.clone(),
            image,
        })
    }

    /// Lets a part of `of` begin, with `len` bytes to come if that is known, or refuses it before a
    /// byte is read.
    pub fn begin(
        self: &Arc<Self>,
        root: &Path,
        of: Target,
        len: u64,
    ) -> Result<Under, UploadError> {
        let mut st = self.lock();
        let own = |w: &&UnderWay| of.org.is_some() && w.of.org == of.org;
        if st.under_way.values().filter(own).count() >= PARTS_AT_ONCE_OF_ONE {
            return Err(UploadError::ShareBusy);
        }
        if st.under_way.len() >= PARTS_AT_ONCE {
            return Err(UploadError::Busy);
        }
        st.last += 1;
        let id = st.last;
        let (may, written) = (0, 0);
        st.under_way.insert(id, UnderWay { of, may, written });
        drop(st);
        let under = Under {
            space: self.clone(),
            id,
        };
        under.may_write(root, len)?;
        Ok(under)
    }
}

/// An upload whose parts are read to finish it, until this is dropped.
#[derive(Debug)]
pub(crate) struct Finishing {
    space: Arc<Space>,
    image: Uuid,
}

impl Drop for Finishing {
    fn drop(&mut self) {
        self.space.lock().finishing.remove(&self.image);
    }
}

/// An upload whose files are being removed, until this is dropped.
#[derive(Debug)]
pub(crate) struct Removing {
    space: Arc<Space>,
    image: Uuid,
}

impl Drop for Removing {
    fn drop(&mut self) {
        self.space.lock().removing.remove(&self.image);
    }
}

/// A part that is being written, until it is dropped.
#[derive(Debug)]
pub(crate) struct Under {
    space: Arc<Space>,
    id: u64,
}

impl Under {
    /// Lets it write `len` bytes in all, or refuses that. What it was let write before stands.
    pub fn may_write(&self, root: &Path, len: u64) -> Result<(), UploadError> {
        let Some(read) = &self.space.disk else {
            return Ok(());
        };
        let mut st = self.space.lock();
        let Some(this) = st.under_way.get_mut(&self.id) else {
            return Ok(());
        };
        let before = this.may;
        if len <= before && before > 0 {
            return Ok(());
        }
        this.may = len;
        // Read with the count held, so that no byte is in neither.
        let checked = read(root)
            .map_err(UploadError::from)
            .and_then(|disk| st.check(self.id, disk));
        if checked.is_err()
            && let Some(this) = st.under_way.get_mut(&self.id)
        {
            this.may = before;
        }
        checked
    }

    pub fn wrote(&self, bytes: u64) {
        if let Some(this) = self.space.lock().under_way.get_mut(&self.id) {
            this.written += bytes;
        }
    }

    /// Its part, `len` bytes, is there now in place of one of `replaced`.
    pub fn landed(self, len: u64, replaced: Option<u64>) {
        let mut st = self.space.lock();
        let Some(UnderWay { of, .. }) = st.under_way.remove(&self.id) else {
            return;
        };
        let kept = st.kept.entry(of.image).or_default();
        kept.counts = kept.counts.saturating_sub(replaced.map_or(0, counted)) + counted(len);
    }
}

impl Drop for Under {
    fn drop(&mut self) {
        self.space.lock().under_way.remove(&self.id);
    }
}

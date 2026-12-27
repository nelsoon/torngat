//! What the uploads of this directory may take of the disk, and how many parts come at once.
//!
//! The disk is also the store's, and a full one stops every write of the cluster. So no byte is
//! written that would leave less than a floor free ([`Disk::floor`]), what the parts under way still
//! bring counted. An organization's uploads take at most as much as is then left above the floor:
//! alone it gets half of the room there is, and the others always find some.
//!
//! All is counted in memory, by the program that writes the files: what is kept is measured from the
//! disk at the first upload, with the organization that each upload's directory names, so the bounds
//! hold again after a restart.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use torngat_api::Name;
use uuid::Uuid;

use crate::{FILE, UploadError, part_number, upload_uid};

/// Parts written at once, each with a buffer of 1 MiB. This figure and the ones below are a starting
/// judgement, to be set by a load run.
pub const PARTS_AT_ONCE: usize = 32;
/// Those of one organization.
pub const PARTS_AT_ONCE_OF_ONE: usize = 4;
/// The part of the disk that uploads leave free: one in this many bytes, and files.
const FLOOR_PART: u64 = 5;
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
        (self.bytes / FLOOR_PART).min(FLOOR_AT_MOST)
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
    pub org: Option<Name>,
    /// Its parts together.
    parts: u64,
    /// What all of it counts for its organization.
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
                kept.parts += len;
                kept.counts += counted(len);
            } else if name == FILE {
                kept.counts += counted(len);
            } else if name == ORG {
                let org = std::fs::read_to_string(entry.path())?;
                kept.org = Name::new(org).ok();
            }
        }
        Ok(kept)
    }
}

/// Writes in `dir` that its upload is of `org`: whole, or not at all.
pub(crate) fn name_org(dir: &Path, org: &Name) -> std::io::Result<()> {
    let tmp = dir.join(format!("{ORG}.{}.tmp", Uuid::now_v7()));
    let named =
        std::fs::write(&tmp, org.as_str()).and_then(|()| std::fs::rename(&tmp, dir.join(ORG)));
    if named.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    named
}

/// What is being written to an upload: a part, or its parts put together.
#[derive(Debug)]
pub(crate) struct Writing {
    pub image: Uuid,
    pub org: Option<Name>,
    /// `None`: the parts put together.
    pub part: Option<u32>,
    /// The bytes of the part of this number that is there.
    pub replaces: u64,
    /// The most that the image's parts may be together.
    pub max: u64,
}

#[derive(Debug)]
struct UnderWay {
    of: Writing,
    /// What it was let write, and what it has written.
    may: u64,
    written: u64,
}

#[derive(Debug, Default)]
struct State {
    kept: HashMap<Uuid, Kept>,
    under_way: HashMap<u64, UnderWay>,
    last: u64,
}

impl State {
    fn parts(&self) -> impl Iterator<Item = &UnderWay> {
        self.under_way.values().filter(|w| w.of.part.is_some())
    }

    /// The parts of `image` together once all that are under way are there, of two that are the same
    /// part the larger.
    fn whole(&self, image: Uuid) -> u64 {
        let mut coming = BTreeMap::new();
        for w in self.parts().filter(|w| w.of.image == image) {
            let (replaces, may) = coming.entry(w.of.part).or_insert((0, 0));
            *replaces = w.of.replaces;
            *may = w.may.max(*may);
        }
        let replaced: u64 = coming.values().map(|(replaces, _)| replaces).sum();
        let kept = self.kept.get(&image).map_or(0, |k| k.parts);
        kept.saturating_sub(replaced) + coming.values().map(|(_, may)| may).sum::<u64>()
    }

    /// Whether what is under way may be written, `id` among it.
    fn check(&self, id: u64, disk: Option<Disk>) -> Result<(), UploadError> {
        let Some(UnderWay { of, .. }) = self.under_way.get(&id) else {
            return Ok(());
        };
        if of.part.is_some() && self.whole(of.image) > of.max {
            return Err(UploadError::TooLarge(of.max));
        }
        let Some(disk) = disk else { return Ok(()) };
        let to_come = self.under_way.values();
        let to_come: u64 = to_come.map(|w| w.may.saturating_sub(w.written)).sum();
        let Some(left) = disk.above().checked_sub(to_come) else {
            return Err(UploadError::DiskFull(disk));
        };
        // Its parts put together stand beside them for a while, then in their place.
        let (Some(org), Some(_)) = (&of.org, of.part) else {
            return Ok(());
        };
        let kept = self.kept.values().filter(|k| k.org.as_ref() == Some(org));
        let coming = self.parts().filter(|w| w.of.org.as_ref() == Some(org));
        let own = kept.map(|k| k.counts).sum::<u64>() + coming.map(|w| counted(w.may)).sum::<u64>();
        if own > left {
            return Err(UploadError::ShareFull);
        }
        Ok(())
    }
}

/// The count of one directory's uploads, shared by the clones of its
/// [`Uploads`](crate::Uploads).
#[derive(Default)]
pub(crate) struct Space {
    /// `None`: no floor and no share, as in tests.
    disk: Option<Read>,
    /// Held while files get or lose their names, so that what is counted is what is there; whether
    /// the directory was measured.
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

    /// Lets `of` begin, with `len` bytes to come if that is known, or refuses it before a byte is
    /// read.
    pub fn begin(
        self: &Arc<Self>,
        root: &Path,
        of: Writing,
        len: u64,
    ) -> Result<Under, UploadError> {
        let mut st = self.lock();
        if of.part.is_none() {
            let same = |w: &UnderWay| w.of.part.is_none() && w.of.image == of.image;
            if st.under_way.values().any(same) {
                return Err(UploadError::Joining);
            }
        } else {
            let own = |w: &&UnderWay| of.org.is_some() && w.of.org == of.org;
            if st.parts().filter(own).count() >= PARTS_AT_ONCE_OF_ONE {
                return Err(UploadError::ShareBusy);
            }
            if st.parts().count() >= PARTS_AT_ONCE {
                return Err(UploadError::Busy);
            }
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

/// Something that is being written, until it is dropped.
#[derive(Debug)]
pub(crate) struct Under {
    space: Arc<Space>,
    id: u64,
}

impl Under {
    /// Lets it write `len` bytes in all, or refuses that. What it was let write before stands.
    pub fn may_write(&self, root: &Path, len: u64) -> Result<(), UploadError> {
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
        let disk = self.space.disk.as_ref().map(|read| read(root)).transpose();
        let checked = disk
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
        let old = replaced.unwrap_or(0);
        kept.parts = kept.parts.saturating_sub(old) + len;
        kept.counts = kept.counts.saturating_sub(replaced.map_or(0, counted)) + counted(len);
        let same = |w: &&mut UnderWay| w.of.image == of.image && w.of.part == of.part;
        for w in st.under_way.values_mut().filter(same) {
            w.of.replaces = len;
        }
    }
}

impl Drop for Under {
    fn drop(&mut self) {
        self.space.lock().under_way.remove(&self.id);
    }
}

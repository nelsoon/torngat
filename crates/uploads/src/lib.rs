//! Image uploads, on the controller's disk.
//!
//! An upload comes in numbered parts (any order; a part sent again replaces it), then is put
//! together and checked against the image's checksum. The image's node then reads it. Each image
//! has a directory named by its uid under the root; nothing in it is named by the tenant.
//!
//! This is the one place that knows where uploads are kept: shared or object storage replaces it
//! when there are several controllers.

#![forbid(unsafe_code)]

mod space;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::OwnedMutexGuard;
use torngat_api::Name;
use torngat_api::image::Checksum;
use uuid::Uuid;

pub use space::{Disk, PARTS_AT_ONCE, PARTS_AT_ONCE_OF_ONE};
use space::{Kept, Space, Writing};

/// Largest part.
pub const MAX_PART_BYTES: u64 = 64 << 20;
/// Parts are numbered 1 to this.
pub const MAX_PARTS: u32 = 10_000;
const FILE: &str = "file";

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("parts are numbered 1 to {MAX_PARTS}")]
    PartNumber,
    #[error("a part is at most {MAX_PART_BYTES} bytes")]
    PartTooLarge,
    #[error("no parts were uploaded")]
    Empty,
    #[error("part {0} is missing")]
    Missing(u32),
    #[error("the upload is larger than {0} bytes")]
    TooLarge(u64),
    #[error("the checksum does not match")]
    Checksum,
    #[error("the upload was put together already")]
    Finished,
    #[error("the upload is not complete")]
    NotFinished,
    /// What is at a finished upload's place is not a file this program made.
    #[error("the upload is not a regular file of this program's own")]
    NotOurs,
    /// As many parts are written at once as may be ([`PARTS_AT_ONCE`]).
    #[error("too many parts are being uploaded at once")]
    Busy,
    /// The same of its organization ([`PARTS_AT_ONCE_OF_ONE`]).
    #[error("the organization uploads too many parts at once")]
    ShareBusy,
    /// It would leave less of the disk free than uploads may ([`Disk::floor`]).
    #[error("uploads leave the rest of the disk free")]
    DiskFull(Disk),
    /// The organization's uploads would take more than what is then left for others.
    #[error("the uploads of the organization take their whole share of the disk")]
    ShareFull,
    #[error("the upload is being put together already")]
    Joining,
    #[error("upload storage: {0}")]
    Io(#[from] std::io::Error),
}

/// The checksum of bytes as they pass, of the kind an image's record names.
#[derive(Debug, Clone)]
pub enum Digest {
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
}

impl Digest {
    /// Of nothing yet, of the kind of `checksum`.
    pub fn new(checksum: &Checksum) -> Self {
        match checksum {
            Checksum::Sha256(_) => Self::Sha256(sha2::Sha256::new()),
            Checksum::Sha512(_) => Self::Sha512(sha2::Sha512::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }

    /// Whether what passed has the checksum `checksum`.
    pub fn is(self, checksum: &Checksum) -> bool {
        match (self, checksum) {
            (Self::Sha256(h), Checksum::Sha256(w)) => torngat_pki::hex(&h.finalize()) == *w,
            (Self::Sha512(h), Checksum::Sha512(w)) => torngat_pki::hex(&h.finalize()) == *w,
            _ => false,
        }
    }
}

/// Uploads under one directory. Clones share the count of what they take ([`space`]).
#[derive(Debug, Clone)]
pub struct Uploads {
    root: PathBuf,
    space: Arc<Space>,
}

/// What a part is sent to.
#[derive(Debug, Clone)]
pub struct Target {
    pub image: Uuid,
    /// The organization that its bytes and parts count for; `None`: of the platform, which has no
    /// share.
    pub org: Option<Name>,
    /// The most bytes that its parts may be together.
    pub max: u64,
}

/// Removes a temporary file unless kept: also when the request that writes it is dropped.
struct Tmp(Option<PathBuf>);

impl Tmp {
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }

    fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// What the store says of the image of an upload, read after the uploads were listed
/// ([`Uploads::listing`], [`Uploads::sweep`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The image takes no upload ever again: it is gone, being deleted, ready, failed, or
    /// downloaded from its URL. Its upload goes.
    Done,
    /// The image takes the upload or imports it: its upload stays, unless it was never finished
    /// and nothing in it changed for the stale bound.
    InProgress,
    /// The same of an image that nobody may upload to for now: its upload stays, and the stale bound
    /// is counted from the last time that a sweep was told so.
    Held,
    /// The image's record cannot be read: its upload stays.
    Unknown,
}

/// What [`Uploads::sweep`] or [`Uploads::remove_temporary`] did.
#[derive(Debug, Default)]
pub struct Swept {
    pub removed: usize,
    /// What could not be looked at or removed, by the upload's image (tried again at the next
    /// pass).
    pub failed: Vec<(Uuid, UploadError)>,
}

fn part_name(n: u32) -> String {
    format!("part-{n:05}")
}

/// The name of `image`'s upload directory: its uid, lowercase and hyphenated.
fn dir_name(image: Uuid) -> String {
    image.hyphenated().to_string()
}

/// The image of an upload's directory named `name`: only a uid in the form [`dir_name`] gives
/// (not braced, URN, uppercase or without hyphens), so that one directory is never taken for
/// another's.
fn upload_uid(name: &str) -> Option<Uuid> {
    Uuid::parse_str(name)
        .ok()
        .filter(|uid| dir_name(*uid) == name)
}

fn part_number(name: &str) -> Option<u32> {
    name.strip_prefix("part-")?.parse().ok()
}

impl Uploads {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            space: Arc::default(),
        }
    }

    fn dir(&self, image: Uuid) -> PathBuf {
        self.root.join(dir_name(image))
    }

    /// These uploads, on a disk whose last fifth they leave free ([`Disk::floor`]), each organization
    /// taking its share of the rest. How every program that serves an API keeps its uploads; without
    /// it, as in tests, only the parts at once and the size of an image are bounded.
    #[must_use]
    pub fn keeping_free(self) -> Self {
        self.keeping_free_of(Disk::of)
    }

    /// For tests: [`Uploads::keeping_free`], the disk being what `read` says.
    #[doc(hidden)]
    #[must_use]
    pub fn keeping_free_of(
        self,
        read: impl Fn(&Path) -> std::io::Result<Disk> + Send + Sync + 'static,
    ) -> Self {
        Self {
            space: Arc::new(Space::on(read)),
            ..self
        }
    }

    /// Whether they leave a part of the disk free ([`Uploads::keeping_free`]).
    pub fn keeps_free(&self) -> bool {
        self.space.keeps_free()
    }

    /// The turn to give files their names or take them away, once what is there was measured.
    async fn files(&self) -> Result<OwnedMutexGuard<bool>, UploadError> {
        let mut turn = self.space.files.clone().lock_owned().await;
        if !*turn {
            let (space, root) = (self.space.clone(), self.root.clone());
            turn = blocking(move || {
                std::fs::create_dir_all(&root)?;
                space.measure(&root)?;
                *turn = true;
                Ok(turn)
            })
            .await?;
        }
        Ok(turn)
    }

    /// For tests: [`Uploads::receive`] of an image without an organization or a largest size.
    #[doc(hidden)]
    pub async fn put_part(
        &self,
        image: Uuid,
        n: u32,
        body: impl AsyncRead + Unpin,
    ) -> Result<u64, UploadError> {
        let to = Target {
            image,
            org: None,
            max: u64::MAX,
        };
        self.receive(to, n, None, body).await
    }

    /// Writes part `n` of the upload of `to` from `body`, of `len` bytes if that is known. The part
    /// replaces one of the same number only once it is all there. What is too much (for the image,
    /// the organization, the disk, or at once) is refused before the byte that would be: before the
    /// first, with `len`.
    pub async fn receive(
        &self,
        to: Target,
        n: u32,
        len: Option<u64>,
        mut body: impl AsyncRead + Unpin,
    ) -> Result<u64, UploadError> {
        if !(1..=MAX_PARTS).contains(&n) {
            return Err(UploadError::PartNumber);
        }
        if len.is_some_and(|len| len > MAX_PART_BYTES) {
            return Err(UploadError::PartTooLarge);
        }
        let (dir, part) = (self.dir(to.image), self.dir(to.image).join(part_name(n)));
        let turn = self.files().await?;
        if tokio::fs::try_exists(dir.join(FILE)).await? {
            return Err(UploadError::Finished);
        }
        let writing = Writing {
            image: to.image,
            org: to.org.clone(),
            part: Some(n),
            replaces: len_of(&part)?.unwrap_or(0),
            max: to.max,
        };
        // Dropped after the temporary file is gone.
        let under = self.space.begin(&self.root, writing, len.unwrap_or(0))?;
        tokio::fs::create_dir_all(&dir).await?;
        if to.org.is_some() && self.space.org(to.image) != to.org {
            let (space, dir) = (self.space.clone(), dir.clone());
            blocking(move || {
                if let Some(org) = &to.org {
                    space::name_org(&dir, org)?;
                }
                space.set(to.image, Kept::read(&dir)?);
                Ok(())
            })
            .await?;
        }
        drop(turn);
        let tmp = Tmp(Some(dir.join(format!(
            "{}.{}.tmp",
            part_name(n),
            Uuid::now_v7()
        ))));
        let mut f = tokio::fs::File::create(tmp.path()).await?;
        let mut buf = vec![0u8; 1 << 20];
        let mut total: u64 = 0;
        loop {
            let got = body.read(&mut buf).await?;
            if got == 0 {
                break;
            }
            total += got as u64;
            if total > MAX_PART_BYTES {
                return Err(UploadError::PartTooLarge);
            }
            under.may_write(&self.root, total)?;
            f.write_all(&buf[..got]).await?;
            under.wrote(got as u64);
        }
        f.sync_all().await?;
        let turn = self.files().await?;
        // In one piece that ends even if the request is dropped: a file is never there uncounted.
        blocking(move || {
            let _turn = turn;
            // Put together meanwhile.
            if dir.join(FILE).try_exists()? {
                return Err(UploadError::Finished);
            }
            let replaced = len_of(&part)?;
            // Code scanning flags this path as built from user input (alert 11, dismissed as a
            // false positive): it is the image's uid (made by the server, not the name in the URL)
            // and the part's number, a u32 checked above to be 1 to MAX_PARTS. No text of the
            // tenant's is in it, so it cannot leave the image's directory.
            std::fs::rename(tmp.path(), &part)?;
            tmp.keep();
            under.landed(total, replaced);
            Ok(total)
        })
        .await
    }

    /// The parts received, with their sizes, in order.
    pub async fn parts(&self, image: Uuid) -> Result<Vec<(u32, u64)>, UploadError> {
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(self.dir(image)).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        while let Some(e) = rd.next_entry().await? {
            let name = e.file_name();
            if let Some(n) = name.to_str().and_then(part_number) {
                out.push((n, e.metadata().await?.len()));
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Puts parts 1 to the last together, if none is missing, the whole is at most `max` bytes
    /// and matches `checksum`. Returns its length. The parts are removed then. Once done, it
    /// answers the same again (the caller may not have recorded it).
    pub async fn finish(
        &self,
        image: Uuid,
        checksum: &Checksum,
        max: u64,
    ) -> Result<u64, UploadError> {
        let dir = self.dir(image);
        let turn = self.files().await?;
        match tokio::fs::metadata(dir.join(FILE)).await {
            Ok(m) => return Ok(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let parts = self.parts(image).await?;
        if parts.is_empty() {
            return Err(UploadError::Empty);
        }
        for (i, (n, _)) in parts.iter().enumerate() {
            let want = u32::try_from(i + 1).unwrap_or(u32::MAX);
            if *n != want {
                return Err(UploadError::Missing(want));
            }
        }
        let listed: u64 = parts.iter().map(|(_, s)| s).sum();
        if listed > max {
            return Err(UploadError::TooLarge(max));
        }
        // The whole stands beside its parts for a while: it needs its size again.
        let writing = Writing {
            image,
            org: None,
            part: None,
            replaces: 0,
            max,
        };
        let under = self.space.begin(&self.root, writing, listed)?;
        drop(turn);
        let tmp = Tmp(Some(dir.join(format!("{FILE}.{}.tmp", Uuid::now_v7()))));
        let joined = async {
            let mut out = tokio::fs::File::create(tmp.path()).await?;
            let mut copied: u64 = 0;
            let mut digest = Digest::new(checksum);
            let mut buf = vec![0u8; 1 << 20];
            for (n, _) in &parts {
                let mut f = tokio::fs::File::open(dir.join(part_name(*n))).await?;
                loop {
                    let got = f.read(&mut buf).await?;
                    if got == 0 {
                        break;
                    }
                    digest.update(&buf[..got]);
                    copied += got as u64;
                    if copied > max {
                        return Err(UploadError::TooLarge(max));
                    }
                    // More than was listed, if a part was sent again meanwhile.
                    under.may_write(&self.root, copied)?;
                    out.write_all(&buf[..got]).await?;
                    under.wrote(got as u64);
                }
            }
            out.sync_all().await?;
            if digest.is(checksum) {
                Ok(copied)
            } else {
                Err(UploadError::Checksum)
            }
        }
        .await;
        let copied = joined?;
        let turn = self.files().await?;
        let space = self.space.clone();
        blocking(move || {
            let _held = (turn, under);
            std::fs::rename(tmp.path(), dir.join(FILE))?;
            tmp.keep();
            for (n, _) in parts {
                let _ = std::fs::remove_file(dir.join(part_name(n)));
            }
            space.set(image, Kept::read(&dir)?);
            Ok(copied)
        })
        .await
    }

    /// The finished upload of `image`, positioned at `offset`.
    pub async fn open(&self, image: Uuid, offset: u64) -> Result<tokio::fs::File, UploadError> {
        use tokio::io::AsyncSeekExt;
        let mut f = match tokio::fs::File::open(self.dir(image).join(FILE)).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(UploadError::NotFinished);
            }
            Err(e) => return Err(e.into()),
        };
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        Ok(f)
    }

    /// The finished upload of `image` as another program is given it (#571 AS-4), and its size:
    /// opened without following a link in any part of its path below the root, nor one at the
    /// root itself, and only if it is a regular file of this process's own user with one name.
    pub async fn finished(&self, image: Uuid) -> Result<(tokio::fs::File, u64), UploadError> {
        let (root, path) = (self.root.clone(), Path::new(&dir_name(image)).join(FILE));
        let opened = tokio::task::spawn_blocking(move || open_unlinked(&root, &path));
        let (file, size) = opened.await.map_err(std::io::Error::other)??;
        Ok((tokio::fs::File::from_std(file), size))
    }

    /// Removes everything of `image`'s upload.
    pub async fn remove(&self, image: Uuid) -> Result<(), UploadError> {
        // Not measured first: that is for who writes.
        let turn = self.space.files.clone().lock_owned().await;
        let (space, dir) = (self.space.clone(), self.dir(image));
        blocking(move || {
            let _turn = turn;
            match std::fs::remove_dir_all(&dir) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    space.set(image, Kept::read(&dir)?);
                    Err(e.into())
                }
                _ => {
                    space.forget(image);
                    Ok(())
                }
            }
        })
        .await
    }

    /// The images whose uploads are here: the directories under the root named by a uid as uploads
    /// are named. Anything else is not an upload and is never touched; one entry that cannot be
    /// looked at is skipped (logged), not the whole listing.
    pub async fn listing(&self) -> Result<Vec<Uuid>, UploadError> {
        let mut rd = match tokio::fs::read_dir(&self.root).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        while let Some(e) = rd.next_entry().await? {
            let Some(uid) = e.file_name().to_str().and_then(upload_uid) else {
                continue;
            };
            match e.file_type().await {
                Ok(t) if t.is_dir() => out.push(uid),
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(image = %uid, error = %err,
                        "an upload's entry cannot be looked at: skipped");
                }
            }
        }
        Ok(out)
    }

    /// Removes, of the uploads `listed`, those whose image's `verdict` is [`Verdict::Done`], and
    /// those [`Verdict::InProgress`] never finished and untouched for `stale`. One that is
    /// [`Verdict::Held`] stays, and counts as touched now. Only those listed: an upload made since
    /// the listing (one the caller's read may not know of) is not looked at. One that cannot be
    /// looked at or removed does not hold back the others.
    pub async fn sweep(
        &self,
        listed: &[Uuid],
        verdict: impl Fn(Uuid) -> Verdict,
        stale: Duration,
    ) -> Swept {
        let mut swept = Swept::default();
        for &uid in listed {
            let gone = async {
                let goes = match verdict(uid) {
                    Verdict::Done => true,
                    Verdict::Unknown => false,
                    Verdict::Held => {
                        touch(self.dir(uid)).await?;
                        false
                    }
                    Verdict::InProgress => {
                        let dir = self.dir(uid);
                        !tokio::fs::try_exists(dir.join(FILE)).await?
                            && untouched_for(&dir).await? > stale
                    }
                };
                if goes {
                    self.remove(uid).await?;
                }
                Ok::<_, UploadError>(goes)
            }
            .await;
            match gone {
                Ok(true) => swept.removed += 1,
                Ok(false) => {}
                Err(e) => swept.failed.push((uid, e)),
            }
        }
        swept
    }

    /// Removes the temporary files of every upload (`*.tmp`, which a request writes until it
    /// renames them): those left by a program that ended in the middle of a request. Only while no
    /// request is under way (at the start, before any is taken). One that cannot be removed does
    /// not hold back the others; only a root that cannot be listed fails the whole.
    pub async fn remove_temporary(&self) -> Result<Swept, UploadError> {
        let mut swept = Swept::default();
        for uid in self.listing().await? {
            let read = async {
                let mut rd = tokio::fs::read_dir(self.dir(uid)).await?;
                while let Some(e) = rd.next_entry().await? {
                    if e.file_name().to_str().is_some_and(|n| n.ends_with(".tmp")) {
                        match tokio::fs::remove_file(e.path()).await {
                            Ok(()) => swept.removed += 1,
                            Err(err) => swept.failed.push((uid, err.into())),
                        }
                    }
                }
                Ok::<_, UploadError>(())
            }
            .await;
            if let Err(e) = read {
                swept.failed.push((uid, e));
            }
        }
        Ok(swept)
    }
}

/// Runs `work` on files where it may wait, to its end even if nobody waits for it any more.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, UploadError> + Send + 'static,
) -> Result<T, UploadError> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(std::io::Error::other)?
}

/// The size of the file at `path`; `None`: there is none.
fn len_of(path: &Path) -> std::io::Result<Option<u64>> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(Some(m.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Opens `path` below `root` for reading, no part of it a link ([`Uploads::finished`]), and its
/// size. Never waits: a FIFO there is opened, seen not to be a file, and refused.
fn open_unlinked(root: &Path, path: &Path) -> Result<(std::fs::File, u64), UploadError> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::MetadataExt;
    let refused = |e: Errno| match e {
        Errno::NOENT => UploadError::NotFinished,
        // A link, or a part of the path that is no directory.
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => UploadError::NotOurs,
        e => UploadError::Io(e.into()),
    };
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let root = rustix::fs::open(root, flags | OFlags::DIRECTORY, Mode::empty()).map_err(refused)?;
    let file = rustix::fs::openat2(
        &root,
        path,
        flags | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )
    .map_err(refused)?;
    let file = std::fs::File::from(file);
    let m = file.metadata()?;
    let me = rustix::process::geteuid().as_raw();
    if ours(m.is_file(), m.uid(), m.nlink(), me) {
        Ok((file, m.len()))
    } else {
        Err(UploadError::NotOurs)
    }
}

/// Whether what was opened is a file as [`Uploads::finish`] makes them: regular, of the user
/// `me`, with one name.
fn ours(regular: bool, owner: u32, names: u64, me: u32) -> bool {
    regular && owner == me && names == 1
}

/// Makes `dir` look changed now, for [`untouched_for`].
async fn touch(dir: PathBuf) -> Result<(), UploadError> {
    let dir = tokio::fs::File::open(dir).await?.into_std().await;
    let set = tokio::task::spawn_blocking(move || dir.set_modified(SystemTime::now()));
    set.await.map_err(std::io::Error::other)??;
    Ok(())
}

/// How long nothing in `dir` changed.
async fn untouched_for(dir: &Path) -> Result<Duration, UploadError> {
    let mut newest = tokio::fs::metadata(dir).await?.modified()?;
    let mut rd = tokio::fs::read_dir(dir).await?;
    while let Some(e) = rd.next_entry().await? {
        newest = newest.max(e.metadata().await?.modified()?);
    }
    Ok(SystemTime::now()
        .duration_since(newest)
        .unwrap_or(Duration::ZERO))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Makes `dir` and what is in it look two hours old.
    fn age(dir: &Path) {
        let old = SystemTime::now() - Duration::from_secs(7200);
        for e in std::fs::read_dir(dir).unwrap() {
            let f = std::fs::File::options()
                .write(true)
                .open(e.unwrap().path())
                .unwrap();
            f.set_modified(old).unwrap();
        }
        std::fs::File::open(dir).unwrap().set_modified(old).unwrap();
    }

    /// Lists, then sweeps: the images `keep` wants are in progress, the others done.
    async fn sweep(u: &Uploads, keep: impl Fn(Uuid) -> bool, stale: Duration) -> usize {
        let listed = u.listing().await.unwrap();
        let verdict = |i| {
            if keep(i) {
                Verdict::InProgress
            } else {
                Verdict::Done
            }
        };
        let swept = u.sweep(&listed, verdict, stale).await;
        assert!(swept.failed.is_empty(), "{:?}", swept.failed);
        swept.removed
    }

    /// #443 (U1, the uploads' half of the table): an upload goes when its image is done, and when
    /// its image is in progress only if it was never finished and is untouched for the stale
    /// bound; one whose image's record cannot be read stays, however old.
    #[tokio::test]
    async fn what_a_sweep_removes() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let [done, old, finished, unknown, fresh] = [(); 5].map(|()| Uuid::now_v7());
        for uid in [done, old, finished, unknown, fresh] {
            u.put_part(uid, 1, &b"a"[..]).await.unwrap();
        }
        let sha = Checksum::Sha256(torngat_pki::hex_sha256(b"a"));
        u.finish(finished, &sha, 1 << 30).await.unwrap();
        for uid in [done, old, finished, unknown] {
            age(&dir.path().join(uid.to_string()));
        }
        let verdict = |uid| match uid {
            uid if uid == done => Verdict::Done,
            uid if uid == unknown => Verdict::Unknown,
            _ => Verdict::InProgress,
        };
        let listed = u.listing().await.unwrap();
        let hour = Duration::from_secs(3600);
        let swept = u.sweep(&listed, verdict, hour).await;
        assert!(swept.failed.is_empty(), "{:?}", swept.failed);
        assert_eq!(swept.removed, 2);
        let mut left = u.listing().await.unwrap();
        left.sort_unstable();
        let mut kept = vec![finished, unknown, fresh];
        kept.sort_unstable();
        assert_eq!(left, kept);
        assert!(u.open(finished, 0).await.is_ok());
    }

    /// #552: an upload that is held stays, however old, and once it is not held any more it has the
    /// whole stale bound again.
    #[tokio::test]
    async fn a_held_upload_s_time_begins_again() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let uid = Uuid::now_v7();
        u.put_part(uid, 1, &b"a"[..]).await.unwrap();
        let hour = Duration::from_secs(3600);
        for (verdict, aged, removed) in [
            (Verdict::Held, true, 0),
            (Verdict::InProgress, false, 0),
            (Verdict::InProgress, true, 1),
        ] {
            if aged {
                age(&dir.path().join(uid.to_string()));
            }
            let swept = u.sweep(&[uid], |_| verdict, hour).await;
            assert!(swept.failed.is_empty(), "{:?}", swept.failed);
            assert_eq!(swept.removed, removed, "{verdict:?}, aged: {aged}");
        }
    }

    /// #443 (U2): a sweep decides only the uploads it is given, listed before its caller read the
    /// images: one made since stays, whatever the verdict says of it. Entries that are not an
    /// upload's directory are not listed.
    #[tokio::test]
    async fn an_upload_made_after_the_listing_is_not_looked_at() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let (listed_one, later) = (Uuid::now_v7(), Uuid::now_v7());
        u.put_part(listed_one, 1, &b"a"[..]).await.unwrap();
        std::fs::write(dir.path().join("notes"), b"an operator's").unwrap();
        std::fs::write(dir.path().join(Uuid::now_v7().to_string()), b"a file").unwrap();
        let listed = u.listing().await.unwrap();
        assert_eq!(listed, vec![listed_one]);
        u.put_part(later, 1, &b"b"[..]).await.unwrap();
        let swept = u.sweep(&listed, |_| Verdict::Done, Duration::ZERO).await;
        assert_eq!((swept.removed, swept.failed.len()), (1, 0));
        assert!(u.parts(listed_one).await.unwrap().is_empty());
        assert_eq!(u.parts(later).await.unwrap(), vec![(1, 1)]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    /// #443 (L1): only a directory named by a uid in the form uploads are made with (lowercase,
    /// hyphenated) is an upload; the other forms a uid can be written in are not, and are never
    /// touched.
    #[tokio::test]
    async fn only_a_uid_in_its_own_form_is_an_upload() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let ours = Uuid::now_v7();
        u.put_part(ours, 1, &b"a"[..]).await.unwrap();
        let other = Uuid::now_v7();
        for name in [
            format!("{{{other}}}"),
            format!("urn:uuid:{other}"),
            other.hyphenated().to_string().to_uppercase(),
            other.simple().to_string(),
        ] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        assert_eq!(u.listing().await.unwrap(), vec![ours]);
    }

    /// #443 (L2): a temporary file that cannot be removed does not hold back the others.
    #[tokio::test]
    async fn temporary_files_go_past_one_that_cannot_be_removed() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let (good, bad) = (Uuid::now_v7(), Uuid::now_v7());
        for uid in [good, bad] {
            u.put_part(uid, 1, &b"a"[..]).await.unwrap();
        }
        let tmp = dir
            .path()
            .join(good.to_string())
            .join(format!("file.{}.tmp", Uuid::now_v7()));
        std::fs::write(&tmp, b"cut").unwrap();
        // A directory where a temporary file is expected: removing it as a file fails.
        let odd = dir
            .path()
            .join(bad.to_string())
            .join(format!("part-00002.{}.tmp", Uuid::now_v7()));
        std::fs::create_dir(&odd).unwrap();
        let r = u.remove_temporary().await;
        assert!(r.is_ok(), "{r:?}");
        let swept = r.unwrap();
        assert_eq!(swept.removed, 1);
        assert_eq!(swept.failed.len(), 1);
        assert_eq!(swept.failed[0].0, bad);
        assert!(!tmp.exists());
        assert!(odd.exists());
    }

    /// #443 (U4, owner's decision Q378 a): the temporary files of every upload go at the start;
    /// parts, finished files and what is not an upload stay.
    #[tokio::test]
    async fn temporary_files_go_at_the_start() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let (parts, finished) = (Uuid::now_v7(), Uuid::now_v7());
        u.put_part(parts, 1, &b"a"[..]).await.unwrap();
        u.put_part(finished, 1, &b"a"[..]).await.unwrap();
        let sha = Checksum::Sha256(torngat_pki::hex_sha256(b"a"));
        u.finish(finished, &sha, 1 << 30).await.unwrap();
        let tmp = |uid: Uuid, name: &str| {
            dir.path()
                .join(uid.to_string())
                .join(format!("{name}.{}.tmp", Uuid::now_v7()))
        };
        std::fs::write(tmp(parts, &part_name(2)), b"cut").unwrap();
        std::fs::write(tmp(finished, FILE), b"cut").unwrap();
        std::fs::create_dir(dir.path().join("other")).unwrap();
        std::fs::write(dir.path().join("other").join("x.tmp"), b"not ours").unwrap();
        assert_eq!(u.remove_temporary().await.unwrap().removed, 2);
        assert_eq!(u.parts(parts).await.unwrap(), vec![(1, 1)]);
        assert!(u.open(finished, 0).await.is_ok());
        assert_eq!(
            std::fs::read_dir(dir.path().join(finished.to_string()))
                .unwrap()
                .count(),
            1
        );
        assert!(dir.path().join("other").join("x.tmp").exists());
        assert_eq!(u.remove_temporary().await.unwrap().removed, 0);
    }

    #[tokio::test]
    async fn parts_put_together() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let img = Uuid::now_v7();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let sha = Checksum::Sha256(torngat_pki::hex_sha256(&data));
        // Out of order, one sent again.
        u.put_part(img, 2, &data[100_000..200_000]).await.unwrap();
        u.put_part(img, 1, &b"wrong"[..]).await.unwrap();
        u.put_part(img, 1, &data[..100_000]).await.unwrap();
        assert!(matches!(
            u.finish(img, &sha, 1 << 30).await,
            Err(UploadError::Checksum)
        ));
        assert!(matches!(
            u.put_part(img, 0, &b""[..]).await,
            Err(UploadError::PartNumber)
        ));
        u.put_part(img, 4, &b"x"[..]).await.unwrap();
        assert!(matches!(
            u.finish(img, &sha, 1 << 30).await,
            Err(UploadError::Missing(3))
        ));
        std::fs::remove_file(dir.path().join(img.to_string()).join(part_name(4))).unwrap();
        u.put_part(img, 3, &data[200_000..]).await.unwrap();
        assert_eq!(
            u.parts(img).await.unwrap(),
            vec![(1, 100_000), (2, 100_000), (3, 100_000)]
        );
        assert!(matches!(
            u.finish(img, &sha, 1000).await,
            Err(UploadError::TooLarge(1000))
        ));
        assert_eq!(u.finish(img, &sha, 1 << 30).await.unwrap(), 300_000);
        assert!(u.parts(img).await.unwrap().is_empty());
        assert!(matches!(
            u.put_part(img, 1, &b""[..]).await,
            Err(UploadError::Finished)
        ));
        // Finished again: the same answer.
        assert_eq!(u.finish(img, &sha, 1 << 30).await.unwrap(), 300_000);
        let mut f = u.open(img, 299_990).await.unwrap();
        let mut tail = Vec::new();
        f.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, &data[299_990..]);

        // Swept once its image is gone.
        let other = Uuid::now_v7();
        u.put_part(other, 1, &b"a"[..]).await.unwrap();
        let hour = Duration::from_secs(3600);
        // At once: no grace (#443, owner's decision Q374 a).
        assert_eq!(sweep(&u, |i| i == img, hour).await, 1);
        assert!(u.open(img, 0).await.is_ok());
        // An unfinished one left alone too long.
        u.put_part(other, 1, &b"a"[..]).await.unwrap();
        assert_eq!(sweep(&u, |_| true, Duration::ZERO).await, 1);
        assert!(u.parts(other).await.unwrap().is_empty());
        u.remove(img).await.unwrap();
        assert!(matches!(
            u.open(img, 0).await,
            Err(UploadError::NotFinished)
        ));
    }

    /// #571 AS-4 (E15): a finished upload is given to another program only as a regular file of
    /// this user's, no part of its path a link; an unfinished one is not there.
    #[tokio::test]
    async fn a_finished_upload_that_is_a_link_is_not_served() {
        let root = tempfile::TempDir::new().unwrap();
        let kept = root.path().join("uploads");
        let u = Uploads::new(&kept);
        let img = Uuid::now_v7();
        assert!(matches!(
            u.finished(img).await,
            Err(UploadError::NotFinished)
        ));
        u.put_part(img, 1, &b"abc"[..]).await.unwrap();
        assert!(matches!(
            u.finished(img).await,
            Err(UploadError::NotFinished)
        ));
        let sha = Checksum::Sha256(torngat_pki::hex_sha256(b"abc"));
        u.finish(img, &sha, 1 << 30).await.unwrap();
        let (mut f, size) = u.finished(img).await.unwrap();
        let mut read = Vec::new();
        f.read_to_end(&mut read).await.unwrap();
        assert_eq!((read.as_slice(), size), (&b"abc"[..], 3));

        // Everything else that can be at its place.
        let secret = root.path().join("api.key");
        std::fs::write(&secret, b"a key").unwrap();
        let dir = kept.join(img.to_string());
        let file = dir.join(FILE);
        let refused = async |what: &str| {
            let r = u.finished(img).await;
            assert!(matches!(r, Err(UploadError::NotOurs)), "{what}: {r:?}");
        };
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&secret, &file).unwrap();
        refused("a link").await;
        std::fs::remove_file(&file).unwrap();
        std::fs::hard_link(&secret, &file).unwrap();
        refused("a second name of another file").await;
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        refused("a directory").await;
        std::fs::remove_dir(&file).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &file,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR,
            0,
        )
        .unwrap();
        refused("a FIFO").await;
        std::fs::remove_dir_all(&dir).unwrap();
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(FILE), b"abc").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        refused("a directory that is a link").await;
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(&elsewhere, &dir).unwrap();
        assert!(u.finished(img).await.is_ok());
        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&kept, &linked).unwrap();
        let r = Uploads::new(&linked).finished(img).await;
        assert!(matches!(r, Err(UploadError::NotOurs)), "the root: {r:?}");
    }

    /// #571 AS-4: another user's file is not this program's (a test cannot make one).
    #[test]
    fn only_a_regular_file_of_this_user_with_one_name_is_ours() {
        assert!(ours(true, 7, 1, 7));
        assert!(!ours(false, 7, 1, 7));
        assert!(!ours(true, 8, 1, 7));
        assert!(!ours(true, 7, 2, 7));
    }

    #[tokio::test]
    async fn parts_have_a_limit() {
        let dir = tempfile::TempDir::new().unwrap();
        let u = Uploads::new(dir.path());
        let img = Uuid::now_v7();
        let big = tokio::io::repeat(0).take(MAX_PART_BYTES + 1);
        assert!(matches!(
            u.put_part(img, 1, big).await,
            Err(UploadError::PartTooLarge)
        ));
        assert!(u.parts(img).await.unwrap().is_empty());
    }
}

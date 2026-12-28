//! A finished upload: its parts as they came, and beside them the list that says they are all of it.
//!
//! The list is what "finished" means. It is written once the parts, read in their order, had the
//! image's checksum ([`Uploads::finish`](crate::Uploads::finish)). Nothing is copied, so finishing
//! takes no room.

use std::io::{Error, ErrorKind, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::task::JoinHandle;
use torngat_api::image::Checksum;

use crate::{FILE, MAX_PART_BYTES, MAX_PARTS, UploadError, open_unlinked, part_name};

/// The version of [`List`] that this release writes, and the only one that it reads.
const VERSION: u32 = 1;
/// The largest list read: [`MAX_PARTS`] sizes are far less.
const MAX_LIST: u64 = 1 << 20;

/// The file [`FILE`] of an upload.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct List {
    version: u32,
    pub checksum: Checksum,
    /// The size of each part, from the first on.
    sizes: Vec<u64>,
}

impl List {
    pub fn new(checksum: Checksum, sizes: Vec<u64>) -> Self {
        Self {
            version: VERSION,
            checksum,
            sizes,
        }
    }

    /// The list in the upload's directory `dir`, a path below `root`.
    pub fn read(root: &Path, dir: &Path) -> Result<Self, UploadError> {
        let (file, _) = open_unlinked(root, &dir.join(FILE))?;
        let mut text = Vec::new();
        file.take(MAX_LIST).read_to_end(&mut text)?;
        let list: Self = serde_json::from_slice(&text).map_err(damaged)?;
        if list.version != VERSION {
            let other = format!(
                "the list of a finished upload is of version {}",
                list.version
            );
            return Err(damaged(other).into());
        }
        if list.sizes.len() > MAX_PARTS as usize || list.sizes.iter().any(|s| *s > MAX_PART_BYTES) {
            return Err(damaged("the list of a finished upload has more than parts can be").into());
        }
        Ok(list)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, UploadError> {
        Ok(serde_json::to_vec(self).map_err(Error::from)?)
    }

    /// The bytes of all parts.
    pub fn len(&self) -> u64 {
        self.sizes.iter().sum()
    }
}

/// The bytes of a finished upload, from part to part. Each part is opened when it is reached, as
/// [`Uploads::finished`](crate::Uploads::finished) says; one that is not there or has not its listed
/// size is an error, of the kind `InvalidData`.
#[derive(Debug)]
pub struct Finished {
    root: PathBuf,
    /// The upload's directory, below `root`.
    dir: PathBuf,
    sizes: Vec<u64>,
    /// Which of `sizes` is opened next, and where it is begun.
    next: usize,
    skip: u64,
    now: Now,
}

#[derive(Debug)]
enum Now {
    Between,
    Opening(JoinHandle<Result<Part, UploadError>>),
    Reading(Part),
    /// Nothing is read after an error: what comes next would not follow what came.
    Broken,
}

#[derive(Debug)]
struct Part {
    file: tokio::fs::File,
    left: u64,
}

impl Part {
    fn open(root: &Path, path: &Path, listed: u64, skip: u64) -> Result<Self, UploadError> {
        let (mut file, size) = open_unlinked(root, path)?;
        if size != listed {
            return Err(changed().into());
        }
        file.seek(SeekFrom::Start(skip))?;
        Ok(Self {
            file: tokio::fs::File::from_std(file),
            left: size - skip,
        })
    }
}

/// What is there is not a finished upload, and will not be when it is read again.
fn damaged(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, e)
}

fn changed() -> Error {
    damaged("a part of a finished upload has not its listed size")
}

impl Finished {
    pub(crate) fn new(root: PathBuf, dir: PathBuf, list: List) -> Self {
        Self {
            root,
            dir,
            sizes: list.sizes,
            next: 0,
            skip: 0,
            now: Now::Between,
        }
    }

    /// The same from `offset` on; from its end or past it there is nothing to read.
    #[must_use]
    pub fn at(mut self, offset: u64) -> Self {
        (self.next, self.skip, self.now) = (0, offset, Now::Between);
        while self.sizes.get(self.next).is_some_and(|s| *s <= self.skip) {
            self.skip -= self.sizes[self.next];
            self.next += 1;
        }
        self
    }
}

impl AsyncRead for Finished {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let read = ready!(self.read_on(cx, buf));
        if read.is_err() {
            self.now = Now::Broken;
        }
        Poll::Ready(read)
    }
}

impl Finished {
    fn read_on(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            match &mut self.now {
                Now::Between => {
                    let Some(&listed) = self.sizes.get(self.next) else {
                        return Poll::Ready(Ok(()));
                    };
                    self.next += 1;
                    let number = u32::try_from(self.next).map_err(Error::other)?;
                    let (root, path) = (self.root.clone(), self.dir.join(part_name(number)));
                    let skip = std::mem::take(&mut self.skip);
                    self.now = Now::Opening(tokio::task::spawn_blocking(move || {
                        Part::open(&root, &path, listed, skip)
                    }));
                }
                Now::Opening(opened) => {
                    let opened = ready!(Pin::new(opened).poll(cx)).map_err(Error::other)?;
                    self.now = Now::Reading(opened.map_err(|e| match e {
                        UploadError::Io(e) => e,
                        e => damaged(e),
                    })?);
                }
                Now::Reading(Part { left: 0, .. }) => self.now = Now::Between,
                Now::Reading(Part { file, left }) => {
                    let before = buf.filled().len();
                    ready!(Pin::new(file).poll_read(cx, buf))?;
                    let got = (buf.filled().len() - before) as u64;
                    // Cut or longer since it was opened.
                    if got == 0 || got > *left {
                        return Poll::Ready(Err(changed()));
                    }
                    *left -= got;
                    return Poll::Ready(Ok(()));
                }
                Now::Broken => return Poll::Ready(Err(changed())),
            }
        }
    }
}

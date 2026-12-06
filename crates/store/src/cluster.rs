//! The cluster uid: 16 random bytes that name one cluster for its whole life, kept in the file
//! `cluster` of each replica's store directory.
//!
//! A new cluster (`torngatd init`, `torngatd restore`) gets a new uid before its store is
//! initialized, and nothing makes one later: an initialized store without the file is refused
//! when it is opened (by the caller, see `torngatd`). The file is created once and never
//! rewritten: it appears whole or not at all (written to a temporary file, then linked into
//! place), and a file that is there, even a torn or empty one, is never replaced. It is checked
//! when the store is opened: a file that is not in the format below stops the store from
//! opening. The peer transport refuses a message of another
//! cluster, and `torngatd run` refuses a store whose uid is not the one of `node.json`'s member
//! section. A non-voting member's store gets the file, with its cluster's uid, when the member is
//! made, before its first data.
//!
//! File format, version 1: one line, `torngat-cluster 1 <uid>\n`, the uid as 32 lowercase hex
//! digits.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;

/// Name of the file in the store directory.
pub const FILE: &str = "cluster";
const PREFIX: &str = "torngat-cluster ";
const VERSION: &str = "1";
/// Where the file is written before it is linked into place. A fixed name: a store directory has
/// one opener at a time (the store's own lock), so a leftover of a crash is the only file this
/// can meet, and `create` removes it first.
const TMP: &str = "cluster.tmp";
/// Larger than any valid file; a larger one is refused without being read whole.
const MAX_LEN: u64 = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClusterUid([u8; 16]);

impl ClusterUid {
    /// `bytes` must be random (the caller's generator: the store crate has none).
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes, as the peer transport carries them in every message between members.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The uid in the store directory `dir`; `None` if it has no file. A file that is not a
    /// regular file, or whose content is not valid, is `InvalidData`; any other I/O error keeps
    /// its own kind and text.
    pub fn read(dir: &Path) -> io::Result<Option<Self>> {
        let path = dir.join(FILE);
        // Before opening: opening a FIFO for reading would block.
        match std::fs::metadata(&path) {
            Ok(m) if !m.is_file() => return Err(bad()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        let text = read_text(std::fs::File::open(path)?)?;
        Self::parse(&text).map(Some)
    }

    /// Creates the file in `dir`, whole or not at all (0600, synced, the directory synced);
    /// refuses to replace one (`AlreadyExists`).
    ///
    /// The caller must hold the store in `dir` open (its lock): the temporary file has a fixed
    /// name, so two concurrent calls on one directory would use the same one.
    pub fn create(&self, dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let (tmp, file) = (dir.join(TMP), dir.join(FILE));
        // A leftover of a crash before the link.
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let linked = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(self.file_text().as_bytes())?;
            f.sync_all()?;
            // Fails if `file` exists, however it got there.
            std::fs::hard_link(&tmp, &file)
        })();
        // The link has its own name now; a failed removal leaves a file the next call removes.
        let _ = std::fs::remove_file(&tmp);
        linked?;
        std::fs::File::open(dir)?.sync_all()
    }

    fn file_text(&self) -> String {
        format!("{PREFIX}{VERSION} {}\n", self)
    }

    fn parse(text: &str) -> io::Result<Self> {
        let rest = text.strip_prefix(PREFIX).ok_or_else(bad)?;
        let (version, rest) = rest.split_once(' ').ok_or_else(bad)?;
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cluster file version {version:?} is unknown to this release (it reads {VERSION})"
                ),
            ));
        }
        let hex = rest.strip_suffix('\n').ok_or_else(bad)?;
        if hex.len() != 32 {
            return Err(bad());
        }
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(bad()),
        };
        let mut uid = [0u8; 16];
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        for (byte, [hi, lo]) in uid.iter_mut().zip(pairs) {
            *byte = digit(*hi)? << 4 | digit(*lo)?;
        }
        Ok(Self(uid))
    }
}

/// At most [`MAX_LEN`] bytes of `file` as text. Only text that is not UTF-8 is `InvalidData`
/// (reported as a file that is not a uid file); any other error is passed on as it is.
fn read_text(file: impl Read) -> io::Result<String> {
    let mut text = String::new();
    match file.take(MAX_LEN).read_to_string(&mut text) {
        Ok(_) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(bad()),
        Err(e) => Err(e),
    }
}

fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "not a cluster uid file (expected one line: {PREFIX}{VERSION} <32 lowercase hex digits>)"
        ),
    )
}

impl fmt::Display for ClusterUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for ClusterUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClusterUid({})", self)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    /// Version 1 of [`UID`]. Known-answer vector; never edit it.
    const FILE_1: &str = "torngat-cluster 1 00112233445566778899aabbccddeeff\n";

    #[test]
    fn version_1_known_answer() {
        assert_eq!(ClusterUid::from_bytes(UID).file_text(), FILE_1);
        assert_eq!(
            ClusterUid::parse(FILE_1).unwrap(),
            ClusterUid::from_bytes(UID)
        );
    }

    #[test]
    fn created_once_read_back_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(ClusterUid::read(dir.path()).unwrap(), None);
        let uid = ClusterUid::from_bytes(UID);
        uid.create(dir.path()).unwrap();
        assert_eq!(ClusterUid::read(dir.path()).unwrap(), Some(uid));
        let other = ClusterUid::from_bytes([7; 16]);
        let e = other.create(dir.path()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(ClusterUid::read(dir.path()).unwrap(), Some(uid));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn malformed_files_are_refused() {
        for text in [
            "",
            "torngat-cluster 1 00112233445566778899aabbccddeeff",
            "torngat-cluster 1 00112233445566778899AABBCCDDEEFF\n",
            "torngat-cluster 1 00112233445566778899aabbccddee\n",
            "torngat-cluster 1 00112233445566778899aabbccddeeff00\n",
            "torngat-cluster 1 00112233445566778899aabbccddeeff\n\n",
            "torngat-cluster 1 +0112233445566778899aabbccddeeff\n",
            "torngat-cluster  00112233445566778899aabbccddeeff\n",
            "00112233445566778899aabbccddeeff\n",
        ] {
            let e = ClusterUid::parse(text).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{text:?}");
        }
        let e =
            ClusterUid::parse("torngat-cluster 2 00112233445566778899aabbccddeeff\n").unwrap_err();
        assert!(e.to_string().contains("version \"2\""), "{e}");
        // A long file is refused without being read whole.
        let dir = tempfile::tempdir().unwrap();
        let mut long = FILE_1.trim_end().to_owned();
        long.push_str(&"0".repeat(1 << 20));
        long.push('\n');
        std::fs::write(dir.path().join(FILE), long).unwrap();
        assert!(ClusterUid::read(dir.path()).is_err());
    }

    /// A file cut short by a crash (empty, or a prefix of a valid one) is refused by `read` and
    /// is not replaced by `create`: it needs an operator.
    #[test]
    fn a_torn_file_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        for len in [0, 1, PREFIX.len(), FILE_1.len() - 10, FILE_1.len() - 1] {
            std::fs::write(dir.path().join(FILE), &FILE_1[..len]).unwrap();
            let e = ClusterUid::read(dir.path()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{len}");
            let e = ClusterUid::from_bytes(UID).create(dir.path()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{len}");
            assert_eq!(
                std::fs::read_to_string(dir.path().join(FILE)).unwrap(),
                FILE_1[..len]
            );
        }
    }

    /// The temporary file of a crashed `create` is no obstacle, and is gone afterwards.
    #[test]
    fn a_leftover_temporary_file_does_not_prevent_creation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(TMP), "torngat-cluster 1 0011").unwrap();
        let uid = ClusterUid::from_bytes(UID);
        uid.create(dir.path()).unwrap();
        assert_eq!(ClusterUid::read(dir.path()).unwrap(), Some(uid));
        assert!(!dir.path().join(TMP).exists());
        // And a refused creation leaves none either.
        ClusterUid::from_bytes([1; 16])
            .create(dir.path())
            .unwrap_err();
        assert!(!dir.path().join(TMP).exists());
    }

    #[test]
    fn a_file_that_is_not_regular_is_refused_without_being_opened() {
        let dir = tempfile::tempdir().unwrap();
        // A directory, whose read would fail with another kind of error.
        std::fs::create_dir(dir.path().join(FILE)).unwrap();
        let e = ClusterUid::read(dir.path()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("not a cluster uid file"), "{e}");
        // A FIFO: opening it for reading would block for ever.
        let other = tempfile::tempdir().unwrap();
        let fifo = other.path().join(FILE);
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let e = ClusterUid::read(other.path()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn io_errors_keep_their_kind_and_only_bad_text_is_not_a_uid_file() {
        struct Fails(io::ErrorKind);
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "device trouble"))
            }
        }
        let e = read_text(Fails(io::ErrorKind::TimedOut)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains("device trouble"), "{e}");
        // Not UTF-8.
        let e = read_text(&[0xff, 0xfe][..]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("not a cluster uid file"), "{e}");
        assert_eq!(read_text(&b"ok\n"[..]).unwrap(), "ok\n");
    }
}

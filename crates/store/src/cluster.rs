//! The cluster uid: 16 random bytes that name one cluster for its whole life, kept in the file
//! `cluster` of each replica's store directory.
//!
//! A new cluster (`torngatd init`, `torngatd restore`) gets a new uid before its store is
//! initialized; a store made before cluster uids gets one the first time it is opened. The file
//! is created once and never rewritten. It is checked when the store is opened: a file that is
//! not in the format below stops the store from opening. Nothing compares it with another
//! replica's yet: the peer transport will refuse a peer of another cluster, and `run` will refuse
//! a store whose uid is not the one in `node.json`.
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
/// Larger than any valid file; a larger one is refused without being read whole.
const MAX_LEN: u64 = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClusterUid([u8; 16]);

impl ClusterUid {
    /// `bytes` must be random (the caller's generator: the store crate has none).
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The uid in the store directory `dir`; `None` if it has no file.
    pub fn read(dir: &Path) -> io::Result<Option<Self>> {
        let file = match std::fs::File::open(dir.join(FILE)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut text = String::new();
        file.take(MAX_LEN)
            .read_to_string(&mut text)
            .map_err(|_| bad())?;
        Self::parse(&text).map(Some)
    }

    /// Creates the file in `dir` (0600, synced, and the directory synced); refuses to replace one.
    pub fn create(&self, dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(FILE))?;
        f.write_all(self.file_text().as_bytes())?;
        f.sync_all()?;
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
        if hex.len() != 32 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad());
        }
        let mut uid = [0u8; 16];
        for (i, b) in uid.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        Ok(Self(uid))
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
}

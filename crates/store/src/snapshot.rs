//! Format of snapshot data: what a replica stores as its snapshot and what a leader sends to a
//! follower that is too far behind.
//!
//! Format 1: the six bytes `TGSNAP`, one version byte (`1`), then a MessagePack map (named
//! fields) from every key to its [`Versioned`] value, in key order, and nothing after it.
//!
//! Before format 1 the data was that map alone, without a version. Such data starts with a
//! MessagePack map marker (`0x80`-`0x8f`, `0xde` or `0xdf`), never with `T` (`0x54`), so it can
//! never be taken for format 1, nor format 1 for it. It is refused when installed
//! ([`FormatError::Unversioned`]), like an unknown version: a replica never reads data it does
//! not know how to read. A replica's own stored snapshot in an older or unknown format is not
//! served at all; it is rebuilt from the state machine (see `StateMachine::get_current_snapshot`).

use std::collections::BTreeMap;
use std::io;

use crate::types::Versioned;

/// First bytes of format 1 and later.
pub const MAGIC: &[u8; 6] = b"TGSNAP";
/// The format this release writes, and the only one it reads.
pub const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 1;

/// Why snapshot data was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error(
        "snapshot data has no format version (written by a release before snapshot versions); refused"
    )]
    Unversioned,
    #[error("snapshot format {0} is unknown to this release; refused")]
    UnknownVersion(u8),
    #[error("not torngat snapshot data; refused")]
    NotASnapshot,
    #[error("snapshot data is malformed; refused")]
    Malformed,
}

impl From<FormatError> for io::Error {
    fn from(e: FormatError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

/// Checks the header and returns the body, without decoding it.
pub(crate) fn body(data: &[u8]) -> Result<&[u8], FormatError> {
    match data.strip_prefix(MAGIC) {
        Some([VERSION, body @ ..]) => Ok(body),
        Some([v, ..]) => Err(FormatError::UnknownVersion(*v)),
        Some([]) => Err(FormatError::Malformed),
        None if matches!(data.first(), Some(0x80..=0x8f | 0xde | 0xdf)) => {
            Err(FormatError::Unversioned)
        }
        None => Err(FormatError::NotASnapshot),
    }
}

/// Encodes every key and value in format [`VERSION`].
pub(crate) fn encode(kvs: &BTreeMap<String, Versioned>) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    rmp_serde::encode::write_named(&mut out, kvs)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(out)
}

/// Decodes format [`VERSION`]; refuses anything else, including bytes after the map.
pub(crate) fn decode(data: &[u8]) -> io::Result<BTreeMap<String, Versioned>> {
    let mut rd = body(data)?;
    let kvs = rmp_serde::decode::from_read(&mut rd).map_err(|_| FormatError::Malformed)?;
    if !rd.is_empty() {
        return Err(FormatError::Malformed.into());
    }
    Ok(kvs)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn kvs() -> BTreeMap<String, Versioned> {
        BTreeMap::from([
            (
                "compute/orgs/beta".to_owned(),
                Versioned {
                    revision: 300,
                    value: vec![],
                },
            ),
            (
                "compute/orgs/acme".to_owned(),
                Versioned {
                    revision: 7,
                    value: vec![1, 2, 3],
                },
            ),
        ])
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The map of [`kvs`] without a header: what releases before format 1 wrote. Known-answer
    /// vector; never edit it.
    const UNVERSIONED: &str = "
        82
        b1 636f6d707574652f6f7267732f61636d65
           82 a8 7265766973696f6e 07 a5 76616c7565 93 01 02 03
        b1 636f6d707574652f6f7267732f62657461
           82 a8 7265766973696f6e cd 012c a5 76616c7565 90";

    /// Format 1 of [`kvs`]. Known-answer vector; never edit it (add one for a new format).
    const FORMAT_1: &str = "
        5447534e4150 01
        82
        b1 636f6d707574652f6f7267732f61636d65
           82 a8 7265766973696f6e 07 a5 76616c7565 93 01 02 03
        b1 636f6d707574652f6f7267732f62657461
           82 a8 7265766973696f6e cd 012c a5 76616c7565 90";

    #[test]
    fn format_1_known_answer() {
        assert_eq!(encode(&kvs()).unwrap(), hex(FORMAT_1));
        assert_eq!(decode(&hex(FORMAT_1)).unwrap(), kvs());
    }

    #[test]
    fn unversioned_data_is_refused_not_misread() {
        let old = hex(UNVERSIONED);
        // It is what the code before format 1 wrote (`rmp_serde::to_vec_named` of the map).
        assert_eq!(rmp_serde::to_vec_named(&kvs()).unwrap(), old);
        assert_eq!(body(&old), Err(FormatError::Unversioned));
        let e = decode(&old).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("no format version"), "{e}");
        // Every map marker, including an empty map and the 16- and 32-bit forms.
        for first in [0x80, 0x8f, 0xde, 0xdf] {
            assert_eq!(body(&[first]), Err(FormatError::Unversioned));
        }
    }

    #[test]
    fn other_data_is_refused() {
        let mut v2 = hex(FORMAT_1);
        v2[MAGIC.len()] = 2;
        assert_eq!(body(&v2), Err(FormatError::UnknownVersion(2)));
        assert!(decode(&v2).unwrap_err().to_string().contains("format 2"));
        assert_eq!(body(b""), Err(FormatError::NotASnapshot));
        assert_eq!(body(b"TGSNA"), Err(FormatError::NotASnapshot));
        assert_eq!(body(MAGIC), Err(FormatError::Malformed));
        // A truncated body, and bytes after a complete one.
        let full = hex(FORMAT_1);
        assert!(decode(&full[..full.len() - 1]).is_err());
        let mut longer = full.clone();
        longer.push(0xc0);
        assert!(decode(&longer).is_err());
    }
}

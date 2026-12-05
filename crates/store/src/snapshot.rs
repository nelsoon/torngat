//! Format of snapshot data: what a replica stores as its snapshot and what a leader sends to a
//! follower that is too far behind.
//!
//! Format 1: the six bytes `TGSNAP`, one version byte (`1`), then a MessagePack map (named
//! fields) from every key to its [`Versioned`] value, in strictly increasing key order (a key
//! twice, or out of order, is refused), and nothing after it. MessagePack has more than one way
//! to write a number or a byte string, so several byte strings can still decode to one state;
//! only the encoder's output is unique.
//!
//! Before format 1 the data was that map alone, without a version. Such data starts with a
//! MessagePack map marker (`0x80`-`0x8f`, `0xde` or `0xdf`), never with `T` (`0x54`), so it can
//! never be taken for format 1, nor format 1 for it. It is refused when installed
//! ([`FormatError::Unversioned`]), like an unknown version: a replica never reads data it does
//! not know how to read. A replica's own stored snapshot in an older or unknown format stops the
//! replica from starting, with the same error (see `StateMachine::get_current_snapshot`).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::io;

use serde::de::{self, DeserializeSeed, MapAccess, Visitor};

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
    #[error("snapshot data has a key twice or keys out of order; refused")]
    KeysNotInOrder,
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

/// Whether `data` starts as snapshot data of the format this release reads ([`VERSION`]),
/// without decoding the rest. For the peer transport, which refuses another format before it
/// hands the data to Raft: a snapshot the state machine refuses stops this replica's Raft core.
pub fn check_header(data: &[u8]) -> Result<(), FormatError> {
    body(data).map(|_| ())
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
///
/// The error carries no text from the decoder: what it prints can quote the data (an unexpected
/// string, an unknown field name), and snapshot data holds tenants' objects.
pub(crate) fn decode(data: &[u8]) -> io::Result<BTreeMap<String, Versioned>> {
    let mut rd = body(data)?;
    let unordered = Cell::new(false);
    let decoded = Ordered(&unordered).deserialize(&mut rmp_serde::Deserializer::new(&mut rd));
    match decoded {
        Ok(_) if !rd.is_empty() => Err(FormatError::Malformed.into()),
        Ok(kvs) => Ok(kvs),
        Err(_) if unordered.get() => Err(FormatError::KeysNotInOrder.into()),
        Err(_) => Err(FormatError::Malformed.into()),
    }
}

/// Reads the map, refusing a key that is not greater than the one before it. Sets the flag when
/// that is why it fails.
struct Ordered<'a>(&'a Cell<bool>);

impl<'de> DeserializeSeed<'de> for Ordered<'_> {
    type Value = BTreeMap<String, Versioned>;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Ordered<'_> {
    type Value = BTreeMap<String, Versioned>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of keys in increasing order")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some((k, v)) = map.next_entry::<String, Versioned>()? {
            if out.last_key_value().is_some_and(|(last, _)| *last >= k) {
                self.0.set(true);
                return Err(de::Error::custom("keys not in increasing order"));
            }
            out.insert(k, v);
        }
        Ok(out)
    }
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

    /// [`FORMAT_1`] with its two entries swapped, and with the first one twice. Known-answer
    /// vectors for refusals; never edit them.
    const OUT_OF_ORDER: &str = "
        5447534e4150 01
        82
        b1 636f6d707574652f6f7267732f62657461
           82 a8 7265766973696f6e cd 012c a5 76616c7565 90
        b1 636f6d707574652f6f7267732f61636d65
           82 a8 7265766973696f6e 07 a5 76616c7565 93 01 02 03";
    const DUPLICATE_KEY: &str = "
        5447534e4150 01
        82
        b1 636f6d707574652f6f7267732f61636d65
           82 a8 7265766973696f6e 07 a5 76616c7565 93 01 02 03
        b1 636f6d707574652f6f7267732f61636d65
           82 a8 7265766973696f6e cd 012c a5 76616c7565 90";

    #[test]
    fn repeated_and_unordered_keys_are_refused() {
        for data in [OUT_OF_ORDER, DUPLICATE_KEY] {
            let e = decode(&hex(data)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert!(e.to_string().contains("twice or keys out of order"), "{e}");
        }
        // Other malformed data is still just malformed.
        let full = hex(FORMAT_1);
        let e = decode(&full[..full.len() - 1]).unwrap_err();
        assert!(e.to_string().contains("malformed"), "{e}");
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

    /// The transport's check before Raft sees the data: the header only, the body unread.
    #[test]
    fn the_header_check_takes_only_this_format() {
        let full = hex(FORMAT_1);
        assert_eq!(check_header(&full), Ok(()));
        // A body the decoder would refuse still has the right header: the store checks it.
        assert_eq!(
            check_header(&[MAGIC.as_slice(), &[VERSION, 0xc1]].concat()),
            Ok(())
        );
        let mut v2 = full.clone();
        v2[MAGIC.len()] = 2;
        assert_eq!(check_header(&v2), Err(FormatError::UnknownVersion(2)));
        assert_eq!(
            check_header(&hex(UNVERSIONED)),
            Err(FormatError::Unversioned)
        );
        assert_eq!(check_header(b"junk"), Err(FormatError::NotASnapshot));
        assert_eq!(check_header(MAGIC), Err(FormatError::Malformed));
    }
}

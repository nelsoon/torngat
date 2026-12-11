//! Revision tokens: how a position in the store is given to clients (#144, owner's decisions Q88 a
//! and Q96 a).
//!
//! A client never sees a store revision (a Raft log index) itself, only a token that carries it
//! with a format version and the cluster's uid. Clients treat the token as opaque and never decode
//! it; only this module makes or reads one. An etag is a token in quotes ([`etag`],
//! [`etag_position`]); a later read parameter (`min_revision`, #144 8d) takes the same token.
//!
//! The cluster uid is in it so that a token of another cluster is refused: a restore makes a new
//! cluster with a new uid (`torngat_store::cluster`), and its store's revisions start again, so a
//! token from before a restore never names a position of the restored store. The uid is an
//! identifier, not a credential (docs/SECURITY-NOTES.md, **store**), so it is carried as it is.
//!
//! Format version 1: base64url without padding (RFC 4648 §5) of 25 bytes: the version (1), the
//! cluster uid (16 bytes), the store revision (8 bytes, big-endian). Every text has one reading
//! and one only: padding, the standard alphabet, and unused bits set in the last character are
//! refused. Known answers: `the_revision_token_version_1_known_answers` (only ever added to). A
//! change of the store's revisions, or of the store, gets a new version; the old ones stay
//! readable, or are refused explicitly.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use torngat_api::Etag;
use torngat_store::{ClusterUid, Versioned};

use crate::ApiError;

/// The format version this release writes.
pub const VERSION: u8 = 1;
/// Length of a version 1 token, decoded: the version, the uid, the position.
const V1_LEN: usize = 1 + 16 + 8;
/// Longer texts are refused before they are decoded: far more than any version needs.
const MAX_TEXT: usize = 256;

/// A position in the store of one cluster, as a client is given it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionToken {
    pub cluster: ClusterUid,
    /// The store's revision, as the store keeps it.
    pub position: u64,
}

/// A token that does not decode: not base64url text of a known version and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed revision token")]
pub struct Malformed;

impl RevisionToken {
    /// The token's text, in the current format version.
    pub fn encode(&self) -> String {
        let mut bytes = [0u8; V1_LEN];
        bytes[0] = VERSION;
        bytes[1..17].copy_from_slice(self.cluster.as_bytes());
        bytes[17..].copy_from_slice(&self.position.to_be_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Reads a token of any version this release knows.
    pub fn decode(text: &str) -> Result<Self, Malformed> {
        if text.len() > MAX_TEXT {
            return Err(Malformed);
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| Malformed)?;
        match bytes.split_first() {
            // The uid's 16 bytes, then exactly the position's 8.
            Some((1, rest)) => {
                let (uid, position) = rest.split_first_chunk::<16>().ok_or(Malformed)?;
                Ok(Self {
                    cluster: ClusterUid::from_bytes(*uid),
                    position: u64::from_be_bytes(position.try_into().map_err(|_| Malformed)?),
                })
            }
            _ => Err(Malformed),
        }
    }
}

/// The etag of what the store of `cluster` holds at revision `position`: its token, in quotes.
pub fn etag(cluster: ClusterUid, position: u64) -> Etag {
    Etag(format!(
        "\"{}\"",
        RevisionToken { cluster, position }.encode()
    ))
}

/// The store revision an etag names in `cluster`. Refused: an etag that is not a token in quotes,
/// or a token that does not decode (`400`, "malformed etag"); one of another cluster, and the
/// plain number in quotes that etags were before format version 1 (`409`, as a stale etag is, so
/// that a client re-reads and retries).
pub(crate) fn etag_position(cluster: ClusterUid, e: &Etag) -> Result<u64, ApiError> {
    let malformed = || ApiError::InvalidArgument("malformed etag".into());
    let inner =
        e.0.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(malformed)?;
    // A version 1 token starts with `A` (its first byte is 1), so never reads as a number.
    if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
        return Err(mismatch());
    }
    let token = RevisionToken::decode(inner).map_err(|_| malformed())?;
    if token.cluster != cluster {
        return Err(mismatch());
    }
    Ok(token.position)
}

/// `409`: the etag names another write than the one stored now.
fn mismatch() -> ApiError {
    ApiError::Aborted("etag mismatch; re-read and retry".into())
}

/// Refuses `sent`, if there is one, unless it names `cur` as stored now in `cluster`.
pub(crate) fn check_etag(
    cluster: ClusterUid,
    sent: Option<&Etag>,
    cur: &Versioned,
) -> Result<(), ApiError> {
    match sent {
        Some(e) if etag_position(cluster, e)? != cur.revision => Err(mismatch()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn uid(b: [u8; 16]) -> ClusterUid {
        ClusterUid::from_bytes(b)
    }

    fn status(e: ApiError) -> (&'static str, String) {
        match e {
            ApiError::InvalidArgument(m) => ("invalid", m),
            ApiError::Aborted(m) => ("aborted", m),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Format version 1, as it is written and read. Computed apart from this code (Python's
    /// `base64.urlsafe_b64encode` of the 25 bytes, `=` removed). Never edited or deleted, only
    /// added to: a token a client holds must keep its meaning, or be refused explicitly.
    #[test]
    fn the_revision_token_version_1_known_answers() {
        let mixed: [u8; 16] = [
            0x8f, 0x3a, 0x0c, 0x5e, 0x71, 0xd2, 0x4b, 0x96, 0xa0, 0xe1, 0xf2, 0xc3, 0xd4, 0xb5,
            0xa6, 0x97,
        ];
        let counting: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        for (cluster, position, text) in [
            ([0x11; 16], 0, "AREREREREREREREREREREREAAAAAAAAAAA"),
            ([0x11; 16], 7, "AREREREREREREREREREREREAAAAAAAAABw"),
            (counting, u64::MAX, "AQABAgMEBQYHCAkKCwwNDg___________w"),
            (mixed, 123_456_789, "AY86DF5x0kuWoOHyw9S1ppcAAAAAB1vNFQ"),
        ] {
            let token = RevisionToken {
                cluster: uid(cluster),
                position,
            };
            assert_eq!(token.encode(), text);
            assert_eq!(RevisionToken::decode(text), Ok(token));
            assert_eq!(etag(uid(cluster), position).0, format!("\"{text}\""));
            assert_eq!(
                etag_position(uid(cluster), &Etag(format!("\"{text}\""))).unwrap(),
                position
            );
        }
        // Refused as malformed: every other text.
        for bad in [
            "",
            // Version 2, otherwise the second answer above.
            "AhEREREREREREREREREREREAAAAAAAAABw",
            // Version 0.
            "ABEREREREREREREREREREREAAAAAAAAABw",
            // One byte short, one byte over.
            "AREREREREREREREREREREREAAAAAAAAA",
            "AREREREREREREREREREREREAAAAAAAAABwA",
            // Unused bits set in the last character.
            "AREREREREREREREREREREREAAAAAAAAABx",
            // Padding; the standard alphabet; a character of neither.
            "AREREREREREREREREREREREAAAAAAAAABw==",
            "AQABAgMEBQYHCAkKCwwNDg+++++++++++w",
            "AQABAgMEBQYHCAkKCwwNDg///////////w",
            "AREREREREREREREREREREREAAAAAAAAAB.",
            "AREREREREREREREREREREREAAAAAAAAAB w",
        ] {
            assert_eq!(RevisionToken::decode(bad), Err(Malformed), "{bad:?}");
            let e = etag_position(uid([0x11; 16]), &Etag(format!("\"{bad}\""))).unwrap_err();
            assert_eq!(status(e), ("invalid", "malformed etag".into()), "{bad:?}");
        }
        assert_eq!(
            RevisionToken::decode(&"A".repeat(MAX_TEXT + 1)),
            Err(Malformed)
        );
    }

    /// The etag's quotes, a token of another cluster, and the plain numbers etags were before.
    #[test]
    fn an_etag_is_refused_unless_it_is_this_cluster_s_token_in_quotes() {
        let here = uid([0x11; 16]);
        let text = "AREREREREREREREREREREREAAAAAAAAABw";
        // No quotes, one only, doubled.
        for bad in [
            text.to_owned(),
            format!("\"{text}"),
            format!("{text}\""),
            format!("\"\"{text}\"\""),
            "\"\"".to_owned(),
            "\"+7\"".to_owned(),
        ] {
            let e = etag_position(here, &Etag(bad.clone())).unwrap_err();
            assert_eq!(status(e), ("invalid", "malformed etag".into()), "{bad:?}");
        }
        // Another cluster's (a restored one's): the same position, refused as stale.
        let e = etag_position(uid([0x12; 16]), &Etag(format!("\"{text}\""))).unwrap_err();
        assert_eq!(
            status(e),
            ("aborted", "etag mismatch; re-read and retry".into())
        );
        // The etags of the release before: refused once as stale, so that the client re-reads.
        for old in ["\"0\"", "\"7\"", "\"18446744073709551616\""] {
            let e = etag_position(here, &Etag(old.into())).unwrap_err();
            assert_eq!(
                status(e),
                ("aborted", "etag mismatch; re-read and retry".into()),
                "{old}"
            );
        }
    }

    #[test]
    fn check_etag_takes_only_the_position_stored_now() {
        let here = uid([0x11; 16]);
        let cur = Versioned {
            value: Vec::new(),
            revision: 7,
        };
        assert!(check_etag(here, None, &cur).is_ok());
        assert!(check_etag(here, Some(&etag(here, 7)), &cur).is_ok());
        for other in [etag(here, 6), etag(here, 8), etag(uid([0x12; 16]), 7)] {
            let e = check_etag(here, Some(&other), &cur).unwrap_err();
            assert_eq!(
                status(e),
                ("aborted", "etag mismatch; re-read and retry".into())
            );
        }
    }

    /// No store revision becomes an etag outside this module: an `Etag` is built (`Etag(`) only
    /// here, in the code of every crate of the workspace (each file's own tests aside). Every
    /// other etag a server gives is made by [`etag`], from a token.
    #[test]
    fn etags_are_made_only_by_the_codec() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let this = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/revision.rs");
        let mut dirs = vec![root.join("api/src")];
        for entry in std::fs::read_dir(root.join("crates")).unwrap() {
            dirs.push(entry.unwrap().path().join("src"));
        }
        let mut found = Vec::new();
        let mut files = 0;
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files += 1;
                    if path.canonicalize().unwrap() == this.canonicalize().unwrap() {
                        continue;
                    }
                    let text = std::fs::read_to_string(&path).unwrap();
                    let code = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
                    for (i, line) in code.lines().enumerate() {
                        // The type's own definition.
                        if line.contains("Etag(") && !line.contains("pub struct Etag(") {
                            found.push(format!("{}:{}: {line}", path.display(), i + 1));
                        }
                    }
                }
            }
        }
        assert!(files > 100, "the workspace's sources were not found");
        assert!(
            found.is_empty(),
            "an etag made outside the codec: {found:#?}"
        );
    }
}

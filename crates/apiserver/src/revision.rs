//! Revision tokens: how a position in the store is given to clients (#144, owner's decisions Q88 a
//! and Q96 a).
//!
//! No raw store revision (a Raft log index) is part of the API contract: a client is given a token
//! that carries it with a format version and the cluster's uid. The token is opaque by contract,
//! not hidden: anyone can decode it and read the position and the uid, and anyone can forge one.
//! A token carries no authority: the server only compares it with what it stores now, and a
//! forged one can do no more than a stale one or none. Clients treat it as opaque and never
//! decode it, so that its format can change; only this module makes or reads one on the server.
//! An etag is a token in quotes ([`etag`], [`etag_position`]); a later read parameter
//! (`min_revision`, #144 8d) takes the same token.
//!
//! The cluster uid is in it so that a token of another cluster is refused: a restore makes a new
//! cluster with a new uid (`torngat_store::cluster`), and its store's revisions start again, so a
//! token from before a restore never names a position of the restored store. The uid is an
//! identifier, not a credential (docs/SECURITY-NOTES.md, **store**), so it is carried as it is,
//! and every client, tenants included, sees it. `torngatd recover-store` keeps the uid: see
//! SECURITY-NOTES, **restore**, for the etags of writes a recovery loses.
//!
//! The module is public for the tests of this crate and of `torngatd`, which decode the etags the
//! API gives; it belongs to the server (AGPL), not to the `api` crate clients build on.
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

/// Format version 1.
const V1: u8 = 1;
/// The format version this release writes.
pub const VERSION: u8 = V1;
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
            Some((&V1, rest)) => {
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

/// The position a read's `min_revision` names (#144 8d): its token decoded, of `cluster`. A
/// token that does not decode, or of another cluster (a restore into a new cluster, another
/// cluster's API), is `400`: the client reads again without it.
pub(crate) fn min_position(cluster: ClusterUid, text: &str) -> Result<u64, ApiError> {
    let token = RevisionToken::decode(text)
        .map_err(|_| ApiError::InvalidArgument("malformed min_revision".into()))?;
    if token.cluster != cluster {
        return Err(ApiError::InvalidArgument(
            "min_revision is not a revision of this cluster: read again without it".into(),
        ));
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

    /// Which bytes of `b` are code: not in a comment, a string (raw ones included) or a character
    /// literal.
    fn code_mask(b: &[u8]) -> Vec<bool> {
        let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let mut code = vec![true; b.len()];
        let mut i = 0;
        while i < b.len() {
            let next = b.get(i + 1).copied();
            let end = match b[i] {
                b'/' if next == Some(b'/') => b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |p| i + p),
                b'/' if next == Some(b'*') => {
                    let (mut j, mut depth) = (i + 2, 1);
                    while j < b.len() && depth > 0 {
                        match (b[j], b.get(j + 1).copied()) {
                            (b'/', Some(b'*')) => (depth, j) = (depth + 1, j + 2),
                            (b'*', Some(b'/')) => (depth, j) = (depth - 1, j + 2),
                            _ => j += 1,
                        }
                    }
                    j
                }
                b'r' | b'b' if i == 0 || !ident(b[i - 1]) => {
                    let k = if b[i] == b'b' && next == Some(b'r') {
                        i + 2
                    } else {
                        i + 1
                    };
                    let hashes = b[k.min(b.len())..]
                        .iter()
                        .take_while(|&&c| c == b'#')
                        .count();
                    if (b[i] == b'r' || k == i + 2) && b.get(k + hashes) == Some(&b'"') {
                        let mut close = vec![b'"'];
                        close.extend(std::iter::repeat_n(b'#', hashes));
                        let from = k + hashes + 1;
                        b[from..]
                            .windows(close.len())
                            .position(|w| w == close.as_slice())
                            .map_or(b.len(), |p| from + p + close.len())
                    } else {
                        i + 1
                    }
                }
                b'"' => {
                    let mut j = i + 1;
                    while j < b.len() && b[j] != b'"' {
                        j += if b[j] == b'\\' { 2 } else { 1 };
                    }
                    j + 1
                }
                b'\'' => {
                    // A character literal, or a lifetime (left as code).
                    let len = match next {
                        // The escaped character itself may be a quote (`'\''`).
                        Some(b'\\') => b
                            .get(i + 3..)
                            .and_then(|r| r.iter().position(|&c| c == b'\''))
                            .map(|p| p + 4),
                        Some(c) => {
                            let n = match c {
                                0..0x80 => 1,
                                0xe0..0xf0 => 3,
                                0xf0.. => 4,
                                _ => 2,
                            };
                            (b.get(i + 1 + n) == Some(&b'\'')).then_some(n + 2)
                        }
                        None => None,
                    };
                    len.map_or(i + 1, |l| i + l)
                }
                _ => i + 1,
            };
            let end = end.min(b.len());
            // Only a comment, string or character literal spans more than its first byte.
            if end > i + 1 {
                code[i..end].iter_mut().for_each(|c| *c = false);
            }
            i = end;
        }
        code
    }

    /// `text` with every `#[cfg(test)] mod` blanked (spaces, its lines kept, so line numbers stay
    /// true), and the names of the test modules kept in files of their own (`#[cfg(test)] mod x;`).
    fn without_test_mods(text: &str) -> (String, Vec<String>) {
        const ATTR: &[u8] = b"#[cfg(test)]";
        let mut b = text.as_bytes().to_vec();
        let code = code_mask(&b);
        let at_code = |i: usize, pat: &[u8], b: &[u8]| code[i] && b[i..].starts_with(pat);
        let skip_ws = |mut i: usize, b: &[u8]| {
            while i < b.len() && (b[i].is_ascii_whitespace() || !code[i]) {
                i += 1;
            }
            i
        };
        let mut files = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if !at_code(i, ATTR, &b) {
                i += 1;
                continue;
            }
            let start = i;
            let mut j = skip_ws(i + ATTR.len(), &b);
            // Other attributes, then a visibility.
            while at_code(j, b"#[", &b) {
                j = j + b[j..].iter().position(|&c| c == b']').unwrap() + 1;
                j = skip_ws(j, &b);
            }
            if at_code(j, b"pub", &b) {
                j += 3;
                if b[j] == b'(' {
                    j += b[j..].iter().position(|&c| c == b')').unwrap() + 1;
                }
                j = skip_ws(j, &b);
            }
            if !at_code(j, b"mod ", &b) {
                // Another item under the attribute: scanned.
                i = j.max(i + 1);
                continue;
            }
            j = skip_ws(j + 4, &b);
            let name_len = b[j..]
                .iter()
                .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_')
                .count();
            let name = String::from_utf8(b[j..j + name_len].to_vec()).unwrap();
            j = skip_ws(j + name_len, &b);
            let end = match b[j] {
                b';' => {
                    files.push(name);
                    j + 1
                }
                b'{' => {
                    let mut depth = 0usize;
                    let mut k = j;
                    loop {
                        if code[k] {
                            match b[k] {
                                b'{' => depth += 1,
                                b'}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        k += 1;
                    }
                    k + 1
                }
                other => panic!("unexpected {:?} after a test mod", char::from(other)),
            };
            for c in &mut b[start..end] {
                if *c != b'\n' {
                    *c = b' ';
                }
            }
            i = end;
        }
        (String::from_utf8(b).unwrap(), files)
    }

    #[test]
    fn test_mods_are_blanked_and_the_rest_kept() {
        let text = "fn a() {}\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n    fn b() { let c = '{'; \
                    let q = ['\\'','{']; \
                    let s = \"}}\"; let r = r#\"}\"#; /* } */ }\n    // }\n}\nfn after() {}\n\
                    #[cfg(test)]\npub(crate) mod other;\n#[cfg(test)]\nfn helper() {}\n";
        let (kept, files) = without_test_mods(text);
        assert_eq!(kept.lines().count(), text.lines().count());
        assert!(kept.contains("fn a() {}") && kept.contains("fn after() {}"));
        assert!(kept.contains("fn helper() {}"), "only mods are cut");
        assert!(!kept.contains("fn b()") && !kept.contains("mod other"));
        assert_eq!(files, ["other"]);
    }

    /// No store revision becomes an etag outside this module, and no etag is read outside it: in
    /// the code of every crate of the workspace (its `#[cfg(test)] mod`s aside, inline or in files
    /// of their own), an `Etag` is built (`Etag(`, `Etag::from`, `Etag {`) or its text parsed
    /// (`.0.parse`) only here. Every other etag a server gives is made by [`etag`], from a token.
    /// Wrapping a client's text unread, `.map(Etag)`, is allowed: it builds nothing from a
    /// revision, and the codec reads it. The check guards against honest drift, not a determined
    /// author: other forms (`.0.as_str().parse`, `Etag::default`, `try_from`, an etag written as
    /// JSON text) are not matched.
    #[test]
    fn etags_are_made_only_by_the_codec() {
        const FORBIDDEN: [&str; 4] = ["Etag(", "Etag::from", "Etag {", ".0.parse"];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let this = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/revision.rs");
        let mut dirs = vec![root.join("api/src")];
        for entry in std::fs::read_dir(root.join("crates")).unwrap() {
            dirs.push(entry.unwrap().path().join("src"));
        }
        let mut paths = Vec::new();
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    paths.push(path.canonicalize().unwrap());
                }
            }
        }
        // Test modules in files of their own, named by their parent; then every other file.
        let mut kept = std::collections::BTreeMap::new();
        let mut test_files = std::collections::BTreeSet::new();
        for path in &paths {
            let (code, mods) = without_test_mods(&std::fs::read_to_string(path).unwrap());
            let dir = path.parent().unwrap();
            let stem = path.file_stem().unwrap();
            let own = if ["mod", "lib", "main"].iter().any(|s| *s == stem) {
                dir.to_owned()
            } else {
                dir.join(stem)
            };
            for m in mods {
                test_files.insert(own.join(format!("{m}.rs")));
                test_files.insert(own.join(&m).join("mod.rs"));
            }
            kept.insert(path.clone(), code);
        }
        let this = this.canonicalize().unwrap();
        let mut found = Vec::new();
        let mut lines = 0;
        for (path, code) in &kept {
            if *path == this || test_files.contains(path) {
                continue;
            }
            for (i, line) in code.lines().enumerate() {
                lines += 1;
                // The type's own definition.
                if FORBIDDEN.iter().any(|p| line.contains(p)) && !line.contains("pub struct Etag(")
                {
                    found.push(format!("{}:{}: {line}", path.display(), i + 1));
                }
            }
        }
        assert!(
            paths.len() > 100 && lines > 100_000,
            "the workspace's sources were not found"
        );
        assert!(!test_files.is_empty(), "no test module file was found");
        assert!(
            found.is_empty(),
            "an etag made or read outside the codec: {found:#?}"
        );
    }
}

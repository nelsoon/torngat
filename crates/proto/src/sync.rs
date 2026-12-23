//! What both sides of the `Sync` protocol must agree on, shared so they cannot drift apart: the
//! bounds on what a node holds, how a kind is read from the wire, and the digest leaf.
//!
//! The digest is the XOR of [`leaf`] over the `(kind, id, revision)` of every object the
//! controller wants on a node. Both sides keep it incrementally; the encoding is pinned by
//! known-answer tests and never changes.

use sha2::{Digest, Sha256};

use crate::v1::Kind;

/// Most objects per kind a node may hold, whatever their standing. To set from measurements.
pub const MAX_OBJECTS_PER_KIND: usize = 20_000;

/// Longest id, in bytes.
pub const MAX_ID_BYTES: usize = 256;

/// Most bytes of JSON a node holds in all, whatever the standing of the objects. To set from
/// measurements.
pub const MAX_TOTAL_BYTES: usize = 256 << 20;

/// Largest object (its JSON), in bytes: the store's value limit, which every object that the
/// controller sends has passed through. To set from measurements.
pub const MAX_OBJECT_BYTES: usize = 1 << 20;

/// Every kind this code knows, in order. A node declares them in `SyncUp.kinds`.
pub const KNOWN_KINDS: [Kind; 11] = [
    Kind::Instance,
    Kind::Pool,
    Kind::Volume,
    Kind::VolumeType,
    Kind::Image,
    Kind::ImageSettings,
    Kind::Networks,
    Kind::Member,
    Kind::Controllers,
    Kind::Roles,
    Kind::Holds,
];

/// Longest history identifier, in bytes.
pub const MAX_HISTORY_BYTES: usize = 32;

/// Most `Held` entries in one inventory page (`SyncUp`).
pub const INVENTORY_PAGE: usize = 1_000;

/// The kind, if it is one this code knows (the unspecified one is not a kind).
pub fn known_kind(kind: i32) -> Option<Kind> {
    Kind::try_from(kind)
        .ok()
        .filter(|k| *k != Kind::Unspecified)
}

/// Kinds of which a node has one object, with the id "". Every other kind needs an id.
pub fn is_single_object(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::ImageSettings
            | Kind::Networks
            | Kind::Member
            | Kind::Controllers
            | Kind::Roles
            | Kind::Holds
    )
}

/// First 16 bytes of SHA-256 over `(kind, id, revision)`: the kind as 4 bytes and the revision as
/// 8, big-endian, and the id after its length as 8, so two triples never share an encoding.
pub fn leaf(kind: Kind, id: &str, revision: u64) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update((kind as i32).to_be_bytes());
    h.update((id.len() as u64).to_be_bytes());
    h.update(id.as_bytes());
    h.update(revision.to_be_bytes());
    let full = h.finalize();
    let mut out = [0; 16];
    for (o, b) in out.iter_mut().zip(full.iter()) {
        *o = *b;
    }
    out
}

/// `into ^= with`: adds a leaf to a digest, or takes it out again.
pub fn xor(into: &mut [u8; 16], with: &[u8; 16]) {
    for (a, b) in into.iter_mut().zip(with) {
        *a ^= b;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Known answers: only ever added to. A change here is a change of the wire contract.
    #[test]
    fn leaf_known_answers() {
        assert_eq!(
            hex(&leaf(Kind::Instance, "a", 1)),
            "8b5701958d4c7f577e9f6e814b179505"
        );
        assert_eq!(
            hex(&leaf(Kind::Networks, "", 42)),
            "f7fec53588a66e9236760736b2f9e6c8"
        );
        assert_eq!(
            hex(&leaf(Kind::Volume, "vol-0123", u64::MAX - 1)),
            "0c5dfb83f0aa991bfbf5c38bb500709d"
        );
        assert_eq!(
            hex(&leaf(Kind::Member, "", 7)),
            "3f2512a8e9f733fa3c41610732382dd8"
        );
        assert_eq!(
            hex(&leaf(Kind::Controllers, "", 7)),
            "16db88243ccd8fd75cddddf273fb5d3f"
        );
        assert_eq!(
            hex(&leaf(Kind::Roles, "", 7)),
            "0ddd37ebadb33307cea49542ac9a0be7"
        );
        assert_eq!(
            hex(&leaf(Kind::Holds, "", 7)),
            "2e0a2b666391a8b25b8cbf7a22fb49b6"
        );
    }

    #[test]
    fn xor_adds_and_removes() {
        let (a, b) = (leaf(Kind::Pool, "p", 3), leaf(Kind::Image, "i", 4));
        let mut d = [0; 16];
        xor(&mut d, &a);
        xor(&mut d, &b);
        xor(&mut d, &a);
        assert_eq!(d, b);
    }

    #[test]
    fn kinds_and_single_objects() {
        assert_eq!(known_kind(1), Some(Kind::Instance));
        assert_eq!(known_kind(0), None);
        assert_eq!(known_kind(99), None);
        assert!(is_single_object(Kind::Networks) && is_single_object(Kind::ImageSettings));
        assert!(is_single_object(Kind::Member));
        assert_eq!(known_kind(8), Some(Kind::Member));
        assert!(is_single_object(Kind::Controllers));
        assert_eq!(known_kind(9), Some(Kind::Controllers));
        assert!(is_single_object(Kind::Roles));
        assert_eq!(known_kind(10), Some(Kind::Roles));
        assert!(is_single_object(Kind::Holds));
        assert_eq!(known_kind(11), Some(Kind::Holds));
        assert!(!is_single_object(Kind::Instance));
    }
}

//! The peer key pinned for each member (#144 step 1, S1-3): `platform/raft/peerkeys/<id>`, the
//! SHA-256 of the public key that member `<id>` presents on the peer transport (its member key,
//! made by the member itself and never its node key).
//!
//! A small JSON value with a format version, `{"version":1,"spki_sha256":"<64 hex>"}`; a value of
//! another version or shape is refused, never read as something else.
//!
//! The rules:
//!
//! 1. **Written once** ([`pin`]): with "absent" as the precondition, by the confirmed leader at a
//!    member's first peer certificate, or by `torngatd init` and `restore` for the controller they
//!    make, with its record. A later [`pin`] for that id succeeds only for the same key; nothing
//!    here changes or deletes a pin.
//! 2. **What reads it:** the peer transport's gate and dialer (the key a member must present), the
//!    issuance of a member's peer certificate (a certificate is signed only for the pinned key),
//!    the bootstrap leader a joining member is told of, the meeting rule and the probe of
//!    `recover-store`. The member record's own `spki_sha256` stays the node's identity key, which
//!    the control connection checks.
//! 3. A pin of a removed record stays (ids are never reused) and serves nothing: every reader
//!    checks the record first.

use serde::{Deserialize, Serialize};
use torngat_store::{Key, KeyError, NodeId, Precondition, Prefix, Store, StoreError};

use crate::{ATTEMPTS, FormatError, MemberError, format_error, sha256_hex};

/// The format version of a pin.
pub const PIN_VERSION: u32 = 1;

/// Every pin: `platform/raft/peerkeys`.
pub fn pins_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft", "peerkeys"])
}

/// The pin of member `id`: `platform/raft/peerkeys/<id>`.
pub fn pin_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "peerkeys", &id.to_string()])
}

/// The Raft id in a pin's key, if `key` is one.
pub fn pin_id_of(key: &Key) -> Option<NodeId> {
    crate::decimal_id(key.as_str().strip_prefix("platform/raft/peerkeys/")?)
}

/// The stored form of a pin.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinValue {
    version: u32,
    spki_sha256: String,
}

/// The stored form of a pin of the key whose SHA-256 (lowercase hex) is `spki_sha256`.
pub fn encode_pin(spki_sha256: &str) -> Result<Vec<u8>, FormatError> {
    if !sha256_hex(spki_sha256) {
        return Err(FormatError);
    }
    serde_json::to_vec(&PinValue {
        version: PIN_VERSION,
        spki_sha256: spki_sha256.to_owned(),
    })
    .map_err(|_| FormatError)
}

/// The SHA-256 (lowercase hex) a stored pin holds.
pub fn decode_pin(value: &[u8]) -> Result<String, FormatError> {
    let v: PinValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    (v.version == PIN_VERSION && sha256_hex(&v.spki_sha256))
        .then_some(v.spki_sha256)
        .ok_or(FormatError)
}

/// Pins the key whose SHA-256 is `spki_sha256` for member `id`, unless a pin is there: then
/// accepted only if it is that key ([`MemberError::OtherKey`] otherwise). By compare-and-swap with
/// "absent" as the precondition, so two writers at once cannot pin two keys: the one that loses
/// reads the winner's. The caller writes it as the confirmed leader (or offline, `init` and
/// `restore`), and only for a member whose record it has checked.
pub async fn pin(store: &Store, id: NodeId, spki_sha256: &str) -> Result<(), MemberError> {
    let key = pin_key(id)?;
    let value = encode_pin(spki_sha256).map_err(format_error(key.as_str()))?;
    for _ in 0..ATTEMPTS {
        if let Some(v) = store.get(&key).await? {
            let pinned = decode_pin(&v.value).map_err(format_error(key.as_str()))?;
            return if torngat_pki::digest_eq(&pinned, spki_sha256) {
                Ok(())
            } else {
                Err(MemberError::OtherKey(id))
            };
        }
        match store
            .put(key.clone(), value.clone(), Precondition::Absent)
            .await
        {
            Ok(_) => return Ok(()),
            // Another writer was first: its pin is read at the next attempt.
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

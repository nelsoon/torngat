//! What the `Sync` protocol keeps in the store: the identifier of the store's history
//! (`platform/synchistory`), a small JSON value that carries a format version; a value of another
//! version or shape is refused (never read as something else).
//!
//! The history is 16 random bytes that name one history of the store. Made by `torngatd init`;
//! for a store that has none (made before histories existed, or whose making was lost), by the
//! node index, whenever a replica starts serving without one and whenever a stream finds none.
//! Replaced by `torngatd restore`. Never changed otherwise. Every `Sync` stream starts with it
//! (`Start.history`): a node that sees another one knows that the revisions it holds belong to a
//! replaced history, and takes the restored store's lower revisions at that comparison.

use serde::{Deserialize, Serialize};
use torngat_store::{Precondition, Store, StoreError};

use crate::keys;

/// The format version of the value.
const VERSION: u32 = 1;

/// Length of a history identifier made here.
pub const HISTORY_BYTES: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryValue {
    version: u32,
    /// Lowercase hex.
    history: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// A new history identifier: random bytes from the system (as for uids).
pub fn new_history() -> Vec<u8> {
    uuid::Uuid::new_v4().as_bytes().to_vec()
}

/// The stored form of a history identifier.
pub fn encode_history(history: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&HistoryValue {
        version: VERSION,
        history: hex(history),
    })
}

/// A stored history identifier: exactly [`HISTORY_BYTES`] bytes in format 1, or `None`.
pub fn decode_history(value: &[u8]) -> Option<Vec<u8>> {
    let v: HistoryValue = serde_json::from_slice(value).ok()?;
    let h = unhex(&v.history)?;
    (v.version == VERSION && h.len() == HISTORY_BYTES).then_some(h)
}

/// Writes a new history if the store has none (`init`, and the node index for a store that has
/// none); `true` if it wrote one. A restore uses [`replace_history`].
pub async fn ensure_history(store: &Store) -> Result<bool, StoreError> {
    let value = encode_history(&new_history()).map_err(|e| StoreError::Raft(e.to_string()))?;
    let key = keys::sync_history().map_err(|e| StoreError::Raft(e.to_string()))?;
    match store.put(key, value, Precondition::Absent).await {
        Ok(_) => Ok(true),
        Err(StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Writes a new history whatever is there: a restore, whose store holds another history's
/// revisions.
pub async fn replace_history(store: &Store) -> Result<(), StoreError> {
    let value = encode_history(&new_history()).map_err(|e| StoreError::Raft(e.to_string()))?;
    let key = keys::sync_history().map_err(|e| StoreError::Raft(e.to_string()))?;
    store.put(key, value, Precondition::None).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Known answers: only ever added to. A change here is a change of an at-rest format.
    #[test]
    fn stored_forms_known_answers() {
        let h = [0xab; HISTORY_BYTES];
        assert_eq!(
            String::from_utf8(encode_history(&h).unwrap()).unwrap(),
            r#"{"version":1,"history":"abababababababababababababababab"}"#
        );
        assert_eq!(
            decode_history(br#"{"version":1,"history":"000102030405060708090a0b0c0d0e0f"}"#),
            Some((0..16).collect())
        );
    }

    #[test]
    fn other_versions_and_shapes_are_refused() {
        let h = hex(&[0xab; HISTORY_BYTES]);
        for bad in [
            format!(r#"{{"version":2,"history":"{h}"}}"#),
            r#"{"version":1,"history":"0102"}"#.into(),
            format!(r#"{{"version":1,"history":"{}"}}"#, h.to_uppercase()),
            format!(r#"{{"version":1,"history":"{h}","more":1}}"#),
            format!(r#"{{"history":"{h}"}}"#),
            "{}".into(),
        ] {
            assert_eq!(decode_history(bad.as_bytes()), None, "{bad}");
        }
    }
    #[test]
    fn histories_are_random_and_of_their_length() {
        let (a, b) = (new_history(), new_history());
        assert_eq!(a.len(), HISTORY_BYTES);
        assert_ne!(a, b);
        assert_eq!(decode_history(&encode_history(&a).unwrap()), Some(a));
    }
}

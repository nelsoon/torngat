//! What the `Sync` protocol keeps in the store: the identifier of the store's history and the
//! removal records. Both are small JSON values that carry a format version; a value of another
//! version or shape is refused (never read as something else).
//!
//! - **The history** (`platform/synchistory`): 16 random bytes that name one history of the
//!   store. Made by `torngatd init`; for a store that has none (made before histories existed,
//!   or whose making was lost), by the node index's writer, whenever a replica starts serving
//!   without one and whenever a stream finds none. Replaced by `torngatd restore`, which also leaves out every removal record of the backup. Never
//!   changed otherwise. Every `Sync` stream starts with it (`Start.history`): a node that sees
//!   another one knows that the revisions it holds belong to a replaced history.
//! - **A removal record** (`platform/removals/<node>/<kind>/<id>`, format 2 written, 1 and 2
//!   read; it names the uid of the node record it was written for, so that a record written
//!   after that node was removed is not taken for a later node of the same name: only for a record
//!   that carries a uid. One written while the node had no readable record has `node: null`, and a
//!   format 1 record has none: either can be used for a later node of the same name, which then
//!   gets a `Remove` for an object it never held, answers that it is gone, and the record is
//!   pruned. A node record that does not decode makes the uid-bearing records look foreign: they
//!   are deleted): the object
//!   left that node
//!   (deleted, or moved to another node) at the record's own store revision, which is what the
//!   `Remove` carries. Written by the node index when it sees the object leave the node (written
//!   again, so replaced, at each later departure: no older record for the same object stays), and
//!   deleted when the node no longer holds the object (`crate::sync_plan::may_prune`), when the
//!   object is wanted on that node again, or when the node's record is removed. A record names
//!   the history it was written in; one of another history is not used, and is deleted.

use serde::{Deserialize, Serialize};
use torngat_proto::v1::Kind;
use torngat_proto::v1::remove::Reason;
use torngat_store::{Precondition, Store, StoreError};

use crate::keys;

/// The format version of both values.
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordValue {
    version: u32,
    /// `deleted` or `moved`.
    reason: String,
    /// The history it was written in, lowercase hex.
    history: String,
}

/// A removal record of format 2: format 1 and the uid of the node record it was written for (none
/// when the node had no record).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordValueV2 {
    version: u32,
    reason: String,
    history: String,
    /// Required, `null` included: a format 2 record without it is not one.
    node: NodeUid,
}

/// A node uid or `null`, as a field that must be there.
#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
struct NodeUid(Option<uuid::Uuid>);

/// The removal record format written now.
const RECORD_VERSION: u32 = 2;

/// A removal record as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub reason: Reason,
    /// The history it was written in.
    pub history: Vec<u8>,
    /// The uid of the node record it was written for (format 2; none in format 1, or when the
    /// node had no record).
    pub node: Option<uuid::Uuid>,
}

fn reason_text(reason: Reason) -> Option<&'static str> {
    match reason {
        Reason::Deleted => Some("deleted"),
        Reason::Moved => Some("moved"),
        // Written only by an operator's command (not yet), and never with no reason.
        Reason::Operator => Some("operator"),
        Reason::Unspecified => None,
    }
}

fn text_reason(text: &str) -> Option<Reason> {
    match text {
        "deleted" => Some(Reason::Deleted),
        "moved" => Some(Reason::Moved),
        "operator" => Some(Reason::Operator),
        _ => None,
    }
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

/// The key segment of a kind that has removal records; `None` for the kinds that are never
/// removed (one object per node) and for the unspecified kind.
pub fn kind_segment(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Instance => Some("instance"),
        Kind::Pool => Some("pool"),
        Kind::Volume => Some("volume"),
        Kind::VolumeType => Some("volume-type"),
        Kind::Image => Some("image"),
        Kind::ImageSettings | Kind::Networks | Kind::Unspecified => None,
    }
}

/// The kind of a key segment written by [`kind_segment`].
pub fn segment_kind(segment: &str) -> Option<Kind> {
    torngat_proto::sync::KNOWN_KINDS
        .into_iter()
        .find(|k| kind_segment(*k) == Some(segment))
}

/// A removal record in format 1 (no node uid): no longer written, kept for its known answers.
pub fn encode_record(reason: Reason, history: &[u8]) -> Option<Vec<u8>> {
    serde_json::to_vec(&RecordValue {
        version: VERSION,
        reason: reason_text(reason)?.into(),
        history: hex(history),
    })
    .ok()
}

/// A removal record as written now (format 2), for the node record of uid `node` (none when the
/// node has no record).
pub fn encode_record_for(
    reason: Reason,
    history: &[u8],
    node: Option<uuid::Uuid>,
) -> Option<Vec<u8>> {
    serde_json::to_vec(&RecordValueV2 {
        version: RECORD_VERSION,
        reason: reason_text(reason)?.into(),
        history: hex(history),
        node: NodeUid(node),
    })
    .ok()
}

/// A stored removal record of format 1 or 2, or `None` for a value that is not one (another
/// version, another shape: never read as something else).
pub fn decode(value: &[u8]) -> Option<Record> {
    // By its version first: serde would take a missing `node` for `null`, and a format 1
    // record for a format 2 one without it.
    let v: serde_json::Value = serde_json::from_slice(value).ok()?;
    let (reason, history, node) = match v.get("version")?.as_u64()? {
        1 => {
            let r: RecordValue = serde_json::from_value(v).ok()?;
            (r.reason, r.history, None)
        }
        2 if v.as_object()?.contains_key("node") => {
            let r: RecordValueV2 = serde_json::from_value(v).ok()?;
            (r.reason, r.history, r.node.0)
        }
        _ => return None,
    };
    Some(Record {
        reason: text_reason(&reason)?,
        history: unhex(&history)?,
        node,
    })
}

/// A stored removal record's reason and history (format 1 or 2), or `None` for a value that is
/// not one.
pub fn decode_record(value: &[u8]) -> Option<(Reason, Vec<u8>)> {
    decode(value).map(|r| (r.reason, r.history))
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
            String::from_utf8(encode_record(Reason::Moved, &h).unwrap()).unwrap(),
            r#"{"version":1,"reason":"moved","history":"abababababababababababababababab"}"#
        );
        assert_eq!(
            decode_history(br#"{"version":1,"history":"000102030405060708090a0b0c0d0e0f"}"#),
            Some((0..16).collect())
        );
        assert_eq!(
            decode_record(br#"{"version":1,"reason":"deleted","history":"00ff"}"#),
            Some((Reason::Deleted, vec![0, 0xff]))
        );
        assert_eq!(
            String::from_utf8(encode_record(Reason::Operator, &h).unwrap()).unwrap(),
            r#"{"version":1,"reason":"operator","history":"abababababababababababababababab"}"#
        );
        assert_eq!(
            decode_record(br#"{"version":1,"reason":"operator","history":"0a"}"#),
            Some((Reason::Operator, vec![0x0a]))
        );
        let node = uuid::Uuid::from_u128(0x0102);
        assert_eq!(
            String::from_utf8(encode_record_for(Reason::Deleted, &h, Some(node)).unwrap()).unwrap(),
            r#"{"version":2,"reason":"deleted","history":"abababababababababababababababab","node":"00000000-0000-0000-0000-000000000102"}"#
        );
        assert_eq!(
            String::from_utf8(encode_record_for(Reason::Moved, &h, None).unwrap()).unwrap(),
            r#"{"version":2,"reason":"moved","history":"abababababababababababababababab","node":null}"#
        );
        assert_eq!(
            decode(br#"{"version":2,"reason":"operator","history":"0a","node":"00000000-0000-0000-0000-000000000102"}"#),
            Some(Record {
                reason: Reason::Operator,
                history: vec![0x0a],
                node: Some(node),
            })
        );
        assert_eq!(
            decode(br#"{"version":1,"reason":"deleted","history":"00ff"}"#),
            Some(Record {
                reason: Reason::Deleted,
                history: vec![0, 0xff],
                node: None,
            })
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
        for bad in [
            r#"{"version":3,"reason":"deleted","history":"00","node":null}"#,
            r#"{"version":1,"reason":"deleted","history":"00","node":null}"#,
            r#"{"version":2,"reason":"deleted","history":"00","node":"x"}"#,
            r#"{"version":2,"reason":"deleted","history":"00"}"#,
            r#"{"version":1,"reason":"gone","history":"00"}"#,
            r#"{"version":1,"reason":"deleted","history":"0"}"#,
        ] {
            assert_eq!(decode_record(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(encode_record(Reason::Unspecified, &[1]), None);
    }

    #[test]
    fn histories_are_random_and_of_their_length() {
        let (a, b) = (new_history(), new_history());
        assert_eq!(a.len(), HISTORY_BYTES);
        assert_ne!(a, b);
        assert_eq!(decode_history(&encode_history(&a).unwrap()), Some(a));
    }

    #[test]
    fn only_kinds_that_leave_a_node_have_a_segment() {
        for k in torngat_proto::sync::KNOWN_KINDS {
            match kind_segment(k) {
                Some(s) => {
                    assert_eq!(segment_kind(s), Some(k));
                    assert!(torngat_store::Key::new("platform", ["removals", "n", s, "x"]).is_ok());
                }
                None => assert!(torngat_proto::sync::is_single_object(k)),
            }
        }
        assert_eq!(segment_kind("networks"), None);
    }
}

//! The cleared mark of a member record (role removal, RR-1): `platform/raft/cleared/<id>`, which
//! says that the cluster stopped waiting for member `<id>`'s node to finish removing that
//! membership, how and when.
//!
//! A small JSON value with a format version, `{"version":1,"how":"reported","time":"<rfc3339>"}`;
//! a value of another version or shape (an unknown field, an unknown `how`) is refused, never read
//! as something else.
//!
//! The rules:
//!
//! 1. **Written once** ([`mark`]): with "absent" as the precondition. A second write for an id
//!    reads the first mark and changes nothing; nothing here changes or deletes a mark.
//! 2. **A mark that cannot be read decides nothing** ([`crate::Members::cleared`] gives an error
//!    for it): a reader takes it neither as a mark nor as its absence.
//! 3. **It says nothing about keys.** It records that the cluster stopped waiting, not what the
//!    node holds: a mark `forced` or `forgotten` is written while the node may still hold its
//!    copy of the store and, for a controller, the cluster CA's key and the platform key.
//!
//! Nothing writes or reads a mark yet but this crate (the readers and the writers come with the
//! next steps of role removal). Which record a mark may be written for (removed, or `removing` at
//! a restore) is its writer's check: the record is read before, and a removed record never
//! changes again.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_store::{Key, KeyError, NodeId, Precondition, Prefix, Store, StoreError};

use crate::{ATTEMPTS, FormatError, MemberError, format_error};

/// The format version of a mark.
pub const MARK_VERSION: u32 = 1;

/// Every mark: `platform/raft/cleared`.
pub fn marks_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft", "cleared"])
}

/// The mark of member `id`: `platform/raft/cleared/<id>`.
pub fn mark_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "cleared", &id.to_string()])
}

/// The Raft id in a mark's key, if `key` is one.
pub fn mark_id_of(key: &Key) -> Option<NodeId> {
    crate::decimal_id(key.as_str().strip_prefix("platform/raft/cleared/")?)
}

/// What ended the wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// The node reported that it cleared that membership.
    Reported,
    /// The record never got a peer key pinned and the node reports holding nothing.
    NeverJoined,
    /// An administrator's `torngat member forget`.
    Forgotten,
    /// An administrator's forced removal.
    Forced,
    /// `torngatd restore`: the restored cluster has a new uid, so no node can report the old ids.
    Restore,
}

/// A cleared mark: how the wait ended, and when (the writer's clock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub how: How,
    pub time: OffsetDateTime,
}

/// The stored form of a [`Mark`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkValue {
    version: u32,
    how: How,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
}

/// The stored form of `m`.
pub fn encode_mark(m: &Mark) -> Result<Vec<u8>, FormatError> {
    serde_json::to_vec(&MarkValue {
        version: MARK_VERSION,
        how: m.how,
        time: m.time,
    })
    .map_err(|_| FormatError)
}

/// The mark a stored value holds.
pub fn decode_mark(value: &[u8]) -> Result<Mark, FormatError> {
    let v: MarkValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    (v.version == MARK_VERSION)
        .then_some(Mark {
            how: v.how,
            time: v.time,
        })
        .ok_or(FormatError)
}

/// Writes `m` as member `id`'s mark, unless a mark is there: then that one is kept, unchanged, and
/// returned (whoever wrote it, however it says the wait ended). By compare-and-swap with "absent"
/// as the precondition, so two writers at once leave one mark: the one that loses reads the
/// winner's. A mark there that cannot be read is an error, and nothing is written over it. The
/// mark stored.
pub async fn mark(store: &Store, id: NodeId, m: &Mark) -> Result<Mark, MemberError> {
    let key = mark_key(id)?;
    let value = encode_mark(m).map_err(format_error(key.as_str()))?;
    for _ in 0..ATTEMPTS {
        if let Some(v) = store.get(&key).await? {
            return decode_mark(&v.value).map_err(format_error(key.as_str()));
        }
        match store
            .put(key.clone(), value.clone(), Precondition::Absent)
            .await
        {
            Ok(_) => return Ok(m.clone()),
            // Another writer was first: its mark is read at the next attempt.
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

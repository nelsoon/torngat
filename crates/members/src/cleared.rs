//! The cleared mark of a member record (role removal, RR-1): `platform/raft/cleared/<id>`, which
//! says that the cluster stopped waiting for member `<id>`'s node to finish removing that
//! membership, how and when.
//!
//! A small JSON value with a format version, `{"version":1,"how":"reported","time":"<rfc3339>"}`,
//! and for an administrator's act (`forced`, `forgotten`) optionally `"by"`: the fingerprint of the
//! administrator's key, as the API writes it (`torngatk1-sha256:<64 lowercase hex>`,
//! [`AdminFingerprint`], #141). A value of another version or shape (an unknown field, an unknown
//! `how`, a `by` that is empty, of another form, or on a mark no administrator made) is refused,
//! never read as something else.
//!
//! The rules:
//!
//! 1. **Only for a member record that ended** ([`mark`]): the record is read first, and a mark is
//!    written only for one `removed`, or one `removing` when a restore writes it (`restore`). A
//!    removed record never changes again, and one `removing` only becomes `removed`, so what was
//!    read still holds when the mark is written.
//! 2. **Written once**: with "absent" as the precondition. A second write for an id reads the
//!    first mark and changes nothing; nothing here changes or deletes a mark.
//! 3. **A mark that cannot be read decides nothing** ([`crate::Members::cleared`] gives an error
//!    for it): a reader takes it neither as a mark nor as its absence.
//! 4. **It says nothing about keys.** It records that the cluster stopped waiting, not what the
//!    node holds: a mark `forced` or `forgotten` is written while the node may still hold its
//!    copy of the store and, for a controller, the cluster CA's key and the platform key.
//!
//! Who writes one (role removal, RR-3): the leader's removal pass (`torngat_controller::removals`,
//! `reported` and `never_joined`, from the stored facts and the node's own report) and `restore`
//! (`restore`, for each record of the backup that has none). Who reads one: the member gate
//! ([`crate::admit::gate`], [`crate::create`]), which makes no new member for a node while a
//! removed record of it has none, and what the API shows of a removal
//! ([`crate::removal::shown`]).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::node::MemberState;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, KeyError, NodeId, Precondition, Store, StoreError};

use crate::{ATTEMPTS, FormatError, MemberError, bad_form, decode, format_error, record_key};

/// The format version of a mark.
pub const MARK_VERSION: u32 = 1;

/// What a mark is called in an error.
pub(crate) const WHAT: &str = "cleared mark";

/// The mark of member `id`: `platform/raft/cleared/<id>`.
pub fn mark_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "cleared", &id.to_string()])
}

/// The Raft id in a mark's key, if `key` is one.
pub fn mark_id_of(key: &Key) -> Option<NodeId> {
    crate::decimal_id(key.as_str().strip_prefix("platform/raft/cleared/")?)
}

/// What ended the wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// A cleared mark: how the wait ended, when (the writer's clock), and for an administrator's act
/// whose key, if known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub how: How,
    pub time: OffsetDateTime,
    /// The administrator's key that forced or forgot it; `None` for any other mark.
    pub by: Option<AdminFingerprint>,
}

impl Mark {
    /// A mark without an administrator's key.
    pub fn new(how: How, time: OffsetDateTime) -> Self {
        Mark {
            how,
            time,
            by: None,
        }
    }

    fn well_formed(&self) -> bool {
        // Only an administrator's act names one.
        self.by.is_none() || matches!(self.how, How::Forgotten | How::Forced)
    }
}

/// The stored form of a [`Mark`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkValue {
    version: u32,
    how: How,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<String>,
}

/// The stored form of `m`; an error for a mark that names an administrator for an act that is not
/// one.
pub fn encode_mark(m: &Mark) -> Result<Vec<u8>, FormatError> {
    if !m.well_formed() {
        return Err(FormatError);
    }
    serde_json::to_vec(&MarkValue {
        version: MARK_VERSION,
        how: m.how,
        time: m.time,
        by: m.by.map(|f| f.to_string()),
    })
    .map_err(|_| FormatError)
}

/// The mark a stored value holds.
pub fn decode_mark(value: &[u8]) -> Result<Mark, FormatError> {
    let v: MarkValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    let by = crate::admin_fingerprint(v.by)?;
    let m = Mark {
        how: v.how,
        time: v.time,
        by,
    };
    (v.version == MARK_VERSION && m.well_formed())
        .then_some(m)
        .ok_or(FormatError)
}

/// Writes `m` as member `id`'s mark, once member `id`'s record has ended: refused, writing
/// nothing, without a record ([`MemberError::NoRecord`]), for one that cannot be read, and for one
/// not `removed` ([`MemberError::NotEnded`]; one `removing` is taken only for a mark `restore`).
/// Unless a mark is there: then that one is kept, unchanged, and returned (whoever wrote it,
/// however it says the wait ended). By compare-and-swap with "absent" as the precondition, so two
/// writers at once leave one mark: the one that loses reads the winner's. A mark there that cannot
/// be read is an error, and nothing is written over it. Returns the mark stored, and whether this
/// call wrote it.
pub async fn mark(store: &Store, id: NodeId, m: &Mark) -> Result<(Mark, bool), MemberError> {
    let key = mark_key(id)?;
    let value = encode_mark(m).map_err(bad_form(WHAT, key.as_str()))?;
    let rkey = record_key(id)?;
    let record = store.get(&rkey).await?.ok_or(MemberError::NoRecord(id))?;
    let state = decode(&record.value)
        .map_err(format_error(rkey.as_str()))?
        .state;
    let ended =
        state == MemberState::Removed || (state == MemberState::Removing && m.how == How::Restore);
    if !ended {
        return Err(MemberError::NotEnded { id, state });
    }
    for _ in 0..ATTEMPTS {
        if let Some(v) = store.get(&key).await? {
            let stored = decode_mark(&v.value).map_err(bad_form(WHAT, key.as_str()))?;
            return Ok((stored, false));
        }
        match store
            .put(key.clone(), value.clone(), Precondition::Absent)
            .await
        {
            Ok(_) => return Ok((m.clone(), true)),
            // Another writer was first: its mark is read at the next attempt.
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

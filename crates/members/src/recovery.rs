//! The members' part of `torngatd recover-store` (#234): a controller whose cluster lost its
//! majority goes on as the only voter of a copy of its own store, under the same cluster uid and
//! the same Raft id.
//!
//! - [`recover`] ends every other membership, keeps the recovered controller's own record (a
//!   voter, under its id), names it the first controller and raises the counter [`ID_GAP`] past
//!   every id it knows: the lost side may have given ids this copy never saw.
//! - The recovery record, `platform/raft/recovery` ([`Recovery`]): which recovery this is (a
//!   generation, 1 then one more per recovery), when, the forced log entry, the recovered
//!   controller, the vote its copy held before, and each old voter with what the peer transport
//!   knows it by. A small JSON value with a format version, no secret. Written first, by the
//!   recovery itself; what reads it comes with the meeting rule (#234, 10c).
//!
//! [`crate::Members::from_rows`] does not take the recovery record (it is not a member record, the
//! counter or the first controller's id).

use std::collections::BTreeSet;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_store::{Key, KeyError, LogPosition, NodeId, Precondition, Store, StoredVote};

use crate::{
    MemberError, Members, RestoredController, RestoredStandby, encode_next_id, format_error,
    next_id_key, read, set_first, set_state,
};

/// How far past every id it knows a recovery raises the counter: ids the lost side may have given
/// after this copy's last entry are not given again (a node reset by hand refuses a join at or
/// below the id it cleared). Not enforced: a lost side that gave more ids than this.
pub const ID_GAP: NodeId = 1_000;

/// The format version of [`Recovery`].
pub const RECOVERY_VERSION: u32 = 1;

/// The recovery record: `platform/raft/recovery`.
pub fn recovery_key() -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "recovery"])
}

/// What the recovery record says of one old voter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OldVoterState {
    /// Not heard of since the recovery.
    Waiting,
    /// It ended its membership (the meeting rule, 10c).
    Left,
}

/// The state of the recovery record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    /// The recovered controller goes on alone.
    Active,
    /// An old voter whose leader led since before the recovery refused it
    /// ([`Recovery::refused_by`]): the recovered controller and every controller of its store
    /// stand down for good (the meeting rule, 10c).
    Void,
}

/// The member that refused a recovery: the leader of the old membership (an old voter, or a
/// leader an old voter followed that the recovered copy does not hold).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedBy {
    pub id: NodeId,
    pub node: Name,
    /// Its peer address, as the call that it refused reached it (10c round 1; absent in a void
    /// record written before: the old voter's address then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
}

/// One old voter: a voter of the memberships the recovery replaced, other than the recovered
/// controller, as its record held it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldVoter {
    pub id: NodeId,
    pub node: Name,
    /// Its peer address, if its record had one.
    pub address: Option<SocketAddr>,
    /// SHA-256 (lowercase hex) of the peer key pinned for it (`platform/raft/peerkeys/<id>`): the
    /// key its peer listener presents, which the meeting rule dials it for.
    pub spki_sha256: String,
    pub state: OldVoterState,
}

/// The recovery record ([`recovery_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// 1 for the first recovery of a cluster, then one more for each.
    pub generation: u64,
    /// When the recovery was made (the recovered controller's clock).
    pub time: OffsetDateTime,
    /// The recovered controller's Raft id.
    pub id: NodeId,
    /// The forced membership entry.
    pub forced: LogPosition,
    /// The vote its copy held before it was forced: after the copy's one start with no network,
    /// which may have changed it (Raft repairs at a start), so not always the original's.
    pub vote_before: StoredVote,
    pub old_voters: Vec<OldVoter>,
    pub state: RecoveryState,
    /// Who refused it: set exactly when the state is [`RecoveryState::Void`].
    pub refused_by: Option<RefusedBy>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PositionValue {
    term: u64,
    leader: NodeId,
    index: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VoteValue {
    term: u64,
    node: NodeId,
    committed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OldVoterValue {
    id: NodeId,
    node: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<SocketAddr>,
    spki_sha256: String,
    state: OldVoterState,
}

/// The stored form of a [`Recovery`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryValue {
    version: u32,
    generation: u64,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
    id: NodeId,
    forced: PositionValue,
    vote_before: VoteValue,
    old_voters: Vec<OldVoterValue>,
    state: RecoveryState,
    /// Added with the state `void` (10c), in version 1: absent from an active record, which is
    /// byte for byte what 10b wrote. A 10b binary refuses a void record as a format error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refused_by: Option<RefusedBy>,
}

/// Whether the record's state and its refusal agree: void exactly when refused.
fn consistent(state: RecoveryState, refused_by: Option<&RefusedBy>) -> bool {
    (state == RecoveryState::Void) == refused_by.is_some()
}

/// The stored form of `r`.
pub fn encode_recovery(r: &Recovery) -> Result<Vec<u8>, crate::FormatError> {
    if r.generation == 0
        || !consistent(r.state, r.refused_by.as_ref())
        || r.old_voters
            .iter()
            .any(|v| !crate::sha256_hex(&v.spki_sha256))
    {
        return Err(crate::FormatError);
    }
    let p = r.forced;
    let v = r.vote_before;
    serde_json::to_vec(&RecoveryValue {
        version: RECOVERY_VERSION,
        generation: r.generation,
        time: r.time,
        id: r.id,
        forced: PositionValue {
            term: p.term,
            leader: p.leader,
            index: p.index,
        },
        vote_before: VoteValue {
            term: v.term,
            node: v.node,
            committed: v.committed,
        },
        old_voters: r
            .old_voters
            .iter()
            .map(|o| OldVoterValue {
                id: o.id,
                node: o.node.clone(),
                address: o.address,
                spki_sha256: o.spki_sha256.clone(),
                state: o.state,
            })
            .collect(),
        state: r.state,
        refused_by: r.refused_by.clone(),
    })
    .map_err(|_| crate::FormatError)
}

/// A stored recovery record; another version or shape is refused.
pub fn decode_recovery(value: &[u8]) -> Result<Recovery, crate::FormatError> {
    let v: RecoveryValue = serde_json::from_slice(value).map_err(|_| crate::FormatError)?;
    if v.version != RECOVERY_VERSION
        || v.generation == 0
        || !consistent(v.state, v.refused_by.as_ref())
        || v.old_voters
            .iter()
            .any(|o| !crate::sha256_hex(&o.spki_sha256))
    {
        return Err(crate::FormatError);
    }
    Ok(Recovery {
        generation: v.generation,
        time: v.time,
        id: v.id,
        forced: LogPosition {
            term: v.forced.term,
            leader: v.forced.leader,
            index: v.forced.index,
        },
        vote_before: StoredVote {
            term: v.vote_before.term,
            node: v.vote_before.node,
            committed: v.vote_before.committed,
        },
        old_voters: v
            .old_voters
            .into_iter()
            .map(|o| OldVoter {
                id: o.id,
                node: o.node,
                address: o.address,
                spki_sha256: o.spki_sha256,
                state: o.state,
            })
            .collect(),
        state: v.state,
        refused_by: v.refused_by,
    })
}

/// Writes the recovery record `r` with its generation one more than the record the store holds
/// (1 without one), by compare-and-swap on what was read. A stored record that does not decode
/// is refused, with nothing written. The record as written.
pub async fn write_recovery(store: &Store, mut r: Recovery) -> Result<Recovery, MemberError> {
    let key = recovery_key()?;
    let (generation, precondition) = match store.get(&key).await? {
        Some(v) => {
            let held = decode_recovery(&v.value).map_err(format_error(key.as_str()))?;
            (held.generation + 1, Precondition::Revision(v.revision))
        }
        None => (1, Precondition::Absent),
    };
    r.generation = generation;
    let value = encode_recovery(&r).map_err(format_error(key.as_str()))?;
    store.put(key, value, precondition).await?;
    Ok(r)
}

/// The recovery record, if the store holds one, and its revision. One that does not decode is an
/// error.
pub async fn read_recovery(store: &Store) -> Result<Option<(Recovery, u64)>, MemberError> {
    let key = recovery_key()?;
    match store.get(&key).await? {
        None => Ok(None),
        Some(v) => Ok(Some((
            decode_recovery(&v.value).map_err(format_error(key.as_str()))?,
            v.revision,
        ))),
    }
}

/// Changes the recovery record of `generation` with `change`, which says whether it changed it,
/// by compare-and-swap on what was read; nothing is written when it did not, or when the store
/// holds no record or one of another generation (a later recovery). The record as it is now
/// (`None` without one).
pub async fn update_recovery(
    store: &Store,
    generation: u64,
    change: impl FnOnce(&mut Recovery) -> bool,
) -> Result<Option<Recovery>, MemberError> {
    let Some((mut r, revision)) = read_recovery(store).await? else {
        return Ok(None);
    };
    if r.generation != generation || !change(&mut r) {
        return Ok(Some(r));
    }
    let key = recovery_key()?;
    let value = encode_recovery(&r).map_err(format_error(key.as_str()))?;
    store
        .put(key, value, Precondition::Revision(revision))
        .await?;
    Ok(Some(r))
}

/// The recovered controller of [`Members::recoverable`]: its record's node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recoverable {
    pub node: Name,
}

impl Members {
    /// Whether a recovery onto member `id` can take these members ([`recover`]'s rules): the
    /// counter, every record and the first controller's id can be read, no node has two records
    /// that are not removed, `id`'s record is a controller's and a voter's, and every node of
    /// `keep` is one of its standbys (not `id`'s node). Run on the copy's applied rows before the
    /// prompt, and again by [`recover`] on the forced store.
    pub fn recoverable(
        &self,
        id: NodeId,
        keep: &BTreeSet<Name>,
    ) -> Result<Recoverable, MemberError> {
        self.counter()?;
        self.readable()?;
        let refused = |why: String| Err(MemberError::Recover(why));
        let Some((_, r)) = self.records().find(|(i, _)| *i == id) else {
            return refused(format!(
                "this controller (member {id}) has no member record"
            ));
        };
        if r.kind != MemberKind::Controller || r.state != MemberState::Voter {
            return refused(format!(
                "this controller's record (member {id}) is {:?} {:?}, not a controller voter",
                r.kind, r.state
            ));
        }
        let standbys: BTreeSet<Name> = self.standbys().into_iter().map(|(_, r)| r.node).collect();
        if let Some(n) = keep
            .iter()
            .find(|n| !standbys.contains(*n) || **n == r.node)
        {
            return refused(format!(
                "node {n}, named to be kept, is not a standby controller of this store (one \
                 `adding`, `learner` or `ready`; a controller member is never kept)"
            ));
        }
        Ok(Recoverable {
            node: r.node.clone(),
        })
    }
}

/// What [`recover`] did to the members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// The standbys of the copy, in id order: each ended (`removed`).
    pub standbys: Vec<RestoredStandby>,
    /// The controller members of the copy other than the recovered one, in id order: each ended
    /// (`removed`).
    pub controllers: Vec<RestoredController>,
    /// Those that were being removed (`removing`), left as they are (the reconciler ends them).
    pub removing_controllers: Vec<RestoredController>,
    /// The counter as raised.
    pub next: NodeId,
}

/// The members' part of a recovery onto member `id` of the forced store (its only voter now):
///
/// - refused, with nothing written, when [`Members::recoverable`] refuses;
/// - every current record of another node that is not being removed is ended (`removed`, by
///   compare-and-swap), standbys and controllers, voters included: their nodes hold a copy of
///   the store from before the recovery. A record already `removing` is left (the reconciler ends
///   it); removed records stay as they are: no id is taken again, no record deleted;
/// - `id`'s own record is kept as it is (a voter, its address and key);
/// - `id` is named the first controller;
/// - the counter is raised to [`ID_GAP`] past the larger of the counter and the highest record
///   (compare-and-swap on the revision read). The recovered controller's own record is there
///   before the counter changes.
///
/// The roles are the caller's: it takes `standby-controller` away from every node not in `keep`,
/// and `controller` from every node but this one.
pub async fn recover(
    store: &Store,
    id: NodeId,
    keep: &BTreeSet<Name>,
    now: OffsetDateTime,
) -> Result<Recovered, MemberError> {
    let members = read(store).await?;
    let Recoverable { node } = members.recoverable(id, keep)?;
    let others = |r: &crate::Record| r.node != node;
    let mut standbys = Vec::new();
    for (old, r) in members.standbys().into_iter().filter(|(_, r)| others(r)) {
        set_state(store, old, &[r.state], MemberState::Removed, now).await?;
        standbys.push(RestoredStandby {
            kept: keep.contains(&r.node),
            node: r.node,
            old,
        });
    }
    let mut controllers = Vec::new();
    for (old, r) in members.controllers().into_iter().filter(|(_, r)| others(r)) {
        set_state(store, old, &[r.state], MemberState::Removed, now).await?;
        controllers.push(RestoredController { node: r.node, old });
    }
    let removing_controllers = members
        .records()
        .filter(|(_, r)| {
            others(r) && r.kind == MemberKind::Controller && r.state == MemberState::Removing
        })
        .map(|(old, r)| RestoredController {
            node: r.node.clone(),
            old,
        })
        .collect();
    set_first(store, id).await?;
    let (counter, rev) = members.counter()?;
    let next = members
        .highest()
        .map_or(counter, |h| counter.max(h + 1))
        .checked_add(ID_GAP)
        .ok_or_else(|| MemberError::Recover("the Raft id counter would overflow".into()))?;
    let value = encode_next_id(next).map_err(format_error("counter"))?;
    store
        .put(next_id_key()?, value, Precondition::Revision(rev))
        .await?;
    Ok(Recovered {
        standbys,
        controllers,
        removing_controllers,
        next,
    })
}

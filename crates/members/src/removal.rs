//! Removing a role from a node (role removal, RR-1): the removal record of a role without a
//! member record (`compute` in this series), its write rule, the time limits, and the state of a
//! removal, computed from stored facts.
//!
//! The removal record, `platform/roleremovals/<node>/<role>`, is a small JSON value with a format
//! version: `{"version":1,"number":3,"requested":"<rfc3339>"}`, and once forced or ended also
//! `"forced":"<rfc3339>"`, optionally with `"by"` (the fingerprint of the administrator's key that
//! forced it, `torngatk1-sha256:<64 lowercase hex>` as the API writes it, [`AdminFingerprint`],
//! #141), `"ended":"<rfc3339>"` and `"how"` (`done`, `forced` or `cancelled`; `ended` and `how`
//! together or neither). A value of another version or shape is refused, never read as something
//! else: number 0; `by` empty, of another form, or without `forced`; an end `forced` of a removal
//! not forced; an end `cancelled` of one forced.
//!
//! The rules ([`change`], [`follows`]):
//!
//! 1. **Each change is a compare-and-swap** on the revision read ("absent" for the first).
//! 2. **The number only grows** for a node and role while its node record exists: the first
//!    removal is 1, a new one is opened only once the last one ended, and takes its number plus 1.
//!    A removal keeps its number and its `requested` until it ends; `forced` (with its `by`) is set
//!    once; an ended removal never changes (only a new one replaces it). One step may set `forced`
//!    and end the removal `forced` together: the rule allows it, and the leader's pass must not do
//!    it (it ends a forced compute removal only after the node's sweep).
//! 3. Deleted only with the node's record, by node deletion (not here); a node made again under
//!    that name starts at 1.
//! 4. **Only `compute`** has a removal record in this series ([`removal_key`]).
//!
//! A member role (`controller`, `standby-controller`) has no removal record: its removal is its
//! member record and the record's cleared mark ([`crate::cleared`], [`member_state`]).
//!
//! Nothing writes or reads a removal record yet but this crate.

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::node::{MemberState, MembershipReport, Role};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, NodeId, Precondition, Store, StoreError};

use crate::cleared::{How, Mark};
use crate::{ATTEMPTS, FormatError, MemberError, Record, bad_form};

/// What a removal record is called in an error.
const WHAT: &str = "removal record";

/// The format version of a removal record.
pub const REMOVAL_VERSION: u32 = 1;

/// How long a removal of `controller` or `standby-controller` may be in progress before it is
/// shown failed (owner's decision Q26 a): a node that is up clears in about a minute.
pub const MEMBER_LIMIT: Duration = Duration::minutes(10);

/// How long a removal of `compute` may be in progress before it is shown failed (Q26 a): nothing
/// moves instances yet, an operator or a tenant deletes them.
pub const COMPUTE_LIMIT: Duration = Duration::minutes(60);

/// The removal record of `role` on `node`: `platform/roleremovals/<node>/<role>`, the role by its
/// name in the API. Only `compute` has one ([`MemberError::NoRemovalRecord`] for another role: a
/// member role's removal is its member record and its cleared mark).
pub fn removal_key(node: &Name, role: Role) -> Result<Key, MemberError> {
    if role != Role::Compute {
        return Err(MemberError::NoRemovalRecord(role.name().to_owned()));
    }
    Ok(Key::new(
        "platform",
        ["roleremovals", node.as_str(), role.name()],
    )?)
}

/// How a removal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// Its objects are gone, by the controller's own facts and the node's report.
    Done,
    /// Forced, and what force does is over.
    Forced,
    /// The role was given back before the removal was forced.
    Cancelled,
}

/// A removal of a role from a node, as its record holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// Its number, from 1, one more than the last removal of that role on that node.
    pub number: u64,
    /// When the role was taken away: what its time limit counts from.
    pub requested: OffsetDateTime,
    /// When an administrator forced it; `None`: not forced.
    pub forced: Option<OffsetDateTime>,
    /// The administrator's key that forced it, if known; only with `forced`.
    pub by: Option<AdminFingerprint>,
    /// When and how it ended; `None`: not over.
    pub ended: Option<(OffsetDateTime, End)>,
}

impl Removal {
    /// A removal just opened: not forced, not over.
    pub fn open(number: u64, requested: OffsetDateTime) -> Self {
        Removal {
            number,
            requested,
            forced: None,
            by: None,
            ended: None,
        }
    }

    /// Ended.
    pub fn is_over(&self) -> bool {
        self.ended.is_some()
    }

    /// Whether its fields agree: a number from 1, `by` only with `forced`, an end `forced` only for
    /// a forced removal, an end `cancelled` only for one that was not.
    fn well_formed(&self) -> bool {
        self.number >= 1
            && (self.by.is_none() || self.forced.is_some())
            && match self.ended {
                Some((_, End::Forced)) => self.forced.is_some(),
                Some((_, End::Cancelled)) => self.forced.is_none(),
                Some((_, End::Done)) | None => true,
            }
    }
}

/// The stored form of a [`Removal`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovalValue {
    version: u32,
    number: u64,
    #[serde(with = "time::serde::rfc3339")]
    requested: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    forced: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    ended: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    how: Option<End>,
}

/// The stored form of `r`; an error for a removal whose fields do not agree.
pub fn encode_removal(r: &Removal) -> Result<Vec<u8>, FormatError> {
    if !r.well_formed() {
        return Err(FormatError);
    }
    serde_json::to_vec(&RemovalValue {
        version: REMOVAL_VERSION,
        number: r.number,
        requested: r.requested,
        forced: r.forced,
        by: r.by.map(|f| f.to_string()),
        ended: r.ended.map(|(t, _)| t),
        how: r.ended.map(|(_, h)| h),
    })
    .map_err(|_| FormatError)
}

/// The removal a stored value holds.
pub fn decode_removal(value: &[u8]) -> Result<Removal, FormatError> {
    let v: RemovalValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    let ended = match (v.ended, v.how) {
        (Some(t), Some(h)) => Some((t, h)),
        (None, None) => None,
        _ => return Err(FormatError),
    };
    let by = crate::admin_fingerprint(v.by)?;
    let r = Removal {
        number: v.number,
        requested: v.requested,
        forced: v.forced,
        by,
        ended,
    };
    (v.version == REMOVAL_VERSION && r.well_formed())
        .then_some(r)
        .ok_or(FormatError)
}

/// Whether `next` may be written where `last` is (`None`: no record), under the module's rule 2:
/// the first removal is number 1, a new one follows only an ended one with its number plus 1, and
/// both start open; a change of a removal that is not over keeps its number and `requested`, and
/// a `forced` already set with its `by`; nothing follows an ended removal but a new one. Whether
/// `next`'s own fields agree is not looked at here ([`change`] checks it first).
pub fn follows(last: Option<&Removal>, next: &Removal) -> bool {
    let opens = |number| *next == Removal::open(number, next.requested);
    match last {
        None => opens(1),
        Some(l) if l.is_over() => l.number.checked_add(1).is_some_and(opens),
        Some(l) => {
            next.number == l.number
                && next.requested == l.requested
                && (l.forced.is_none() || (next.forced, next.by) == (l.forced, l.by))
        }
    }
}

/// Why a removal record was not changed ([`change`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the removal record {key} cannot change that way: a removal keeps its number until it ends, \
     and a new one takes the last number plus 1"
)]
pub struct NotAStep {
    pub key: String,
}

/// Changes the removal record of `role` on `node`: `step` is given the record there (`None`:
/// none) and gives the record to write, or `None` to write nothing. By compare-and-swap on the
/// revision read ("absent" without a record), read again after a conflict; a record there that
/// cannot be read is an error and nothing is written over it, and a record `step` gives whose
/// fields do not agree, or that does not follow the one there ([`follows`]), is refused
/// ([`MemberError::Removal`]). Only for `compute` ([`removal_key`]). Returns the record there once
/// done.
pub async fn change(
    store: &Store,
    node: &Name,
    role: Role,
    step: impl Fn(Option<&Removal>) -> Option<Removal>,
) -> Result<Option<Removal>, MemberError> {
    let key = removal_key(node, role)?;
    for _ in 0..ATTEMPTS {
        let (last, precondition) = match store.get(&key).await? {
            Some(v) => (
                Some(decode_removal(&v.value).map_err(bad_form(WHAT, key.as_str()))?),
                Precondition::Revision(v.revision),
            ),
            None => (None, Precondition::Absent),
        };
        let Some(next) = step(last.as_ref()) else {
            return Ok(last);
        };
        if last.as_ref() == Some(&next) {
            return Ok(last);
        }
        if !next.well_formed() || !follows(last.as_ref(), &next) {
            return Err(MemberError::Removal(NotAStep {
                key: key.as_str().to_owned(),
            }));
        }
        let value = encode_removal(&next).map_err(bad_form(WHAT, key.as_str()))?;
        match store.put(key.clone(), value, precondition).await {
            Ok(_) => return Ok(Some(next)),
            // Another writer changed it: read again.
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// Where a removal is (spec section 3.1). `Failed` is not an end: it is computed from the clock,
/// never written, and a failed removal still becomes `Done` by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The role was taken away; the controller's part, or the node's taking of it, is not over.
    Requested,
    /// Waits for the role's objects on the node to be gone.
    InProgress,
    /// In progress for longer than the role's time limit, still waiting.
    Failed,
    /// Its objects are gone.
    Done,
    /// An administrator ended the wait (for compute, possibly still pending on the node).
    Forced,
}

/// Whether a removal that waits since `since` is past `limit` at `now` (a time past the end of
/// time is never reached).
fn past(since: OffsetDateTime, limit: Duration, now: OffsetDateTime) -> bool {
    since.checked_add(limit).is_some_and(|end| now > end)
}

/// The state of the removal of a member role from member `record` and its cleared mark (`None`:
/// none, or one that cannot be read, which decides nothing: such a removal is shown undecided, in
/// progress or failed, and the list must say why, RR-2), at `now`; `None` for a record that
/// is not being removed. A mark ends it (`reported`, `never_joined` and `restore` as done,
/// `forced` and `forgotten` as forced, the administrator's); without one a record `removing` is
/// requested (with no time limit: a voter whose removal the reconciler refuses waits there), and a
/// removed one is in progress, failed once [`MEMBER_LIMIT`] past its `since`.
pub fn member_state(record: &Record, mark: Option<&Mark>, now: OffsetDateTime) -> Option<State> {
    let waits = matches!(record.state, MemberState::Removing | MemberState::Removed);
    match mark {
        _ if !waits => None,
        Some(m) => Some(match m.how {
            How::Reported | How::NeverJoined | How::Restore => State::Done,
            How::Forced | How::Forgotten => State::Forced,
        }),
        None if record.state == MemberState::Removing => Some(State::Requested),
        None if past(record.since, MEMBER_LIMIT, now) => Some(State::Failed),
        None => Some(State::InProgress),
    }
}

/// What the API shows of member `id`'s removal (`status.role_removals`, a row of the member list),
/// from its `record`, its cleared mark in `members` and its node's report (`report`; `None`:
/// none), at `now`: `None` for a record that is not being removed, and for a removal that is over
/// (an ended one is not shown in these lists, owner's decision Q53 b). A mark that cannot be read
/// decides nothing: the state is computed without it and the entry says why (`error`, owner's
/// decision Q54 a).
pub fn shown(
    members: &crate::Members,
    id: NodeId,
    record: &Record,
    report: Option<&MembershipReport>,
    now: OffsetDateTime,
) -> Option<torngat_api::node::RoleRemoval> {
    use torngat_api::node::RemovalState;
    let (mark, error) = match members.cleared(id) {
        Ok(mark) => (mark, None),
        Err(e) => (None, Some(format!("{e}: nothing is decided from it"))),
    };
    let state = match member_state(record, mark, now)? {
        State::Requested => RemovalState::Requested,
        State::InProgress => RemovalState::InProgress,
        State::Failed => RemovalState::Failed,
        State::Done | State::Forced => return None,
    };
    Some(torngat_api::node::RoleRemoval {
        node: None,
        role: record.kind.role(),
        state,
        since: record.since,
        // A record still `removing` has no time limit.
        limit: (record.state == MemberState::Removed)
            .then(|| record.since.checked_add(MEMBER_LIMIT))
            .flatten(),
        member: Some(id),
        node_reports: Some(MembershipReport::of_member(report, id)),
        may_hold: record.kind.may_hold(),
        error,
        how: None,
        by: None,
        ended: None,
    })
}

/// What the API shows of member `id`'s removal once it ended (role removal, RR-4: the separate
/// call of owner's decisions Q53 b and Q80 a, and the answer of force and forget), from its
/// `record` and its cleared `mark`: how, by whom for an administrator's act, and when. `report` is
/// what its node reports (`None`: not read, or the node record is gone; `Some(None)`: no report).
/// What the machine may still hold is shown only for a mark an administrator wrote (`forced`,
/// `forgotten`: the node did not clear it), and only until the node reports that membership
/// cleared (at `id` or above; the cluster is not compared, display only). `None` for a record that
/// was never being removed.
pub fn ended(
    id: NodeId,
    record: &Record,
    mark: &Mark,
    report: Option<Option<&MembershipReport>>,
) -> Option<torngat_api::node::RoleRemoval> {
    use torngat_api::node::{NODE_REPORTS_CLEARED, RemovalState};
    let state = match member_state(record, Some(mark), mark.time)? {
        State::Forced => RemovalState::Forced,
        _ => RemovalState::Done,
    };
    let node_reports = report.map(|r| MembershipReport::of_member(r, id));
    let by_admin = matches!(mark.how, How::Forced | How::Forgotten);
    let cleared = node_reports.as_deref() == Some(NODE_REPORTS_CLEARED);
    Some(torngat_api::node::RoleRemoval {
        node: Some(record.node.clone()),
        role: record.kind.role(),
        state,
        since: record.since,
        limit: None,
        member: Some(id),
        node_reports,
        may_hold: if by_admin && !cleared {
            record.kind.may_hold()
        } else {
            Vec::new()
        },
        error: None,
        how: Some(mark.how.token().to_owned()),
        by: mark.by.map(|b| b.to_string()),
        ended: Some(mark.time),
    })
}

/// Whether the leader's removal pass ends the wait for member `id` (its `record`, removed, without
/// a cleared mark), and how: the mark it writes. From the node's report as stored in its own node
/// record (`report`; `None`: none), whether a peer key was ever pinned for `id` (`pinned`; a pin
/// that cannot be read must be passed as pinned, or decide nothing), and the store's cluster uid
/// (`cluster_uid`, 32 lowercase hex digits; `None`: unknown, then only `never_joined` applies).
///
/// - [`How::Reported`]: the report says `cleared` for this cluster at `id` or above (ids only grow
///   and are never given twice, so a report made before member `id` existed cannot name it).
/// - [`How::NeverJoined`] (owner's decision Q23 a): no peer key was ever pinned for `id` (its node
///   never got a peer certificate, so never received anything of the store), and the report is
///   there, holding nothing and clearing nothing.
///
/// Nothing for a record that is not removed, without a report, for a report that holds or is
/// clearing a membership, and for one with a part this release does not know (owner's decision
/// Q66 a: it is neither cleared nor holding nothing, whatever its known parts say).
pub fn clears(
    id: NodeId,
    record: &Record,
    pinned: bool,
    report: Option<&MembershipReport>,
    cluster_uid: Option<&str>,
) -> Option<How> {
    let report = report.filter(|r| !r.has_unknown_parts())?;
    if record.state != MemberState::Removed || report.held.is_some() || report.clearing.is_some() {
        return None;
    }
    let covers = report
        .cleared
        .as_ref()
        .is_some_and(|c| Some(c.cluster_uid.as_str()) == cluster_uid && c.id >= id);
    if covers {
        Some(How::Reported)
    } else if !pinned {
        Some(How::NeverJoined)
    } else {
        None
    }
}

/// The state of compute removal `r`, given the number of the removal the node's report carries
/// (`reported`; `None`: none, or no report), at `now`; `None` for one cancelled (over, and nothing
/// to show). An end is its state; forced and not over is forced (pending on the node); otherwise
/// in progress once the node carries its number, requested before, and failed, either way, once
/// [`COMPUTE_LIMIT`] past `requested` (a node that never answers is shown failed).
pub fn compute_state(r: &Removal, reported: Option<u64>, now: OffsetDateTime) -> Option<State> {
    match (r.ended, r.forced) {
        (Some((_, End::Cancelled)), _) => None,
        (Some((_, End::Done)), _) => Some(State::Done),
        (Some((_, End::Forced)), _) | (None, Some(_)) => Some(State::Forced),
        (None, None) if past(r.requested, COMPUTE_LIMIT, now) => Some(State::Failed),
        (None, None) if reported == Some(r.number) => Some(State::InProgress),
        (None, None) => Some(State::Requested),
    }
}

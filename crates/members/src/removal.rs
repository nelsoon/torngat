//! Removing a role from a node (role removal, RR-1, RR-6): the removal record of a role without
//! a member record (`compute` in this series), its write rule, the time limits, the force's wait,
//! and the state of a removal, computed from stored facts.
//!
//! The removal record, `platform/roleremovals/<node>/<role>`, is a small JSON value with a format
//! version. **Version 2** is written but for the case below (#240 RR-6, owner's decision Q247 b):
//! `{"version":2,"number":3,"requested":"<rfc3339>"}`, and once a force is asked also
//! `"forced":"<rfc3339>"` (when the force was last asked), `"by"` (optional: the fingerprint of
//! the administrator's key that asked it, `torngatk1-sha256:<64 lowercase hex>` as the API writes
//! it, [`torngat_pki::admin::AdminFingerprint`], #141) and `"force_at"` (when it
//! is due: the request's time plus its wait, at most [`FORCE_WAIT_MAX`] after `forced`); once the leader started it,
//! `"force_started"` (not before `force_at`); and once ended, `"ended"` and `"how"` (`done`,
//! `forced` or `cancelled`, together or neither). Refused, never read as something else: number
//! 0; `forced` without `force_at` or the reverse; `by` empty, of another form, or without
//! `forced`; `force_at` before `forced` or more than [`FORCE_WAIT_MAX`] after it;
//! `force_started` without `force_at` or before it; an end `forced` without `force_started`; an
//! end `done` with it; an end `cancelled` with any force.
//!
//! **Version 3** is the same with a `by` that is no key's but a person's ([`Author`], #557), and is
//! written for those alone: a `by` of the other version's form is refused, and a record whose force
//! is withdrawn is version 2 again.
//!
//! **Version 1** is still read, by its own rules, unchanged ([`decode_removal`]): no `force_at`
//! nor `force_started`; `by` only with `forced`; an end `forced` only of a forced removal, an end
//! `cancelled` only of one that was not. It is no longer written: a version 1 record that changes
//! is written back as version 2. One with `forced` (it has no due moment) never starts: its next
//! step is a new force request, which gives it one, or a withdrawal.
//!
//! The rules ([`change`], [`follows`]):
//!
//! 1. **Each change is a compare-and-swap** on the revision read ("absent" for the first), or an
//!    operation of a store transaction conditioned on that revision ([`next_value`] gives the
//!    value and checks the step, with no store call: the API's role change and node deletion).
//! 2. **The number only grows** for a node and role while its node record exists: the first
//!    removal is 1, a new one is opened only once the last one ended, and takes its number plus 1.
//!    A removal keeps its number and its `requested` until it ends. Until the force has started,
//!    `forced`, `by` and `force_at` are set together, replaced together by a new request (a new
//!    `forced`), or cleared together (a withdrawal, owner's decision Q239 c), never in the step
//!    that ends the removal. `force_started` is set alone, once, on the force there; after it the
//!    four never change and only the end follows. An ended removal never changes (only a new one
//!    replaces it).
//! 3. Deleted only with the node's record, by node deletion (in the same write); a node made
//!    again under that name starts at 1.
//! 4. **Only `compute`** has a removal record in this series ([`removal_key`]).
//!
//! A member role (`controller`, `standby-controller`) has no removal record: its removal is its
//! member record and the record's cleared mark ([`crate::cleared`], [`member_state`]).

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::node::{MemberState, MembershipReport, Role};
use torngat_store::{Key, KeyError, Kv, NodeId, Precondition, Prefix, StoreError};

use crate::author::{self, Author};
use crate::cleared::{How, Mark};
use crate::{ATTEMPTS, FormatError, MemberError, Record, bad_form};

/// What a removal record is called in an error.
const WHAT: crate::Form = crate::Form::RemovalRecord;

/// The format version of a removal record, the one written (owner's decision Q247 b) unless a
/// person asked its force.
pub const REMOVAL_VERSION: u32 = 2;

/// The format version of a removal record whose force a person asked.
pub const REMOVAL_VERSION_PERSON: u32 = 3;

/// The earlier format version of a removal record: still read, by its own rules, never written.
pub const REMOVAL_VERSION_1: u32 = 1;

/// How long a removal of `controller` or `standby-controller` may be in progress before it is
/// shown failed (owner's decision Q26 a): a node that is up clears in about a minute.
pub const MEMBER_LIMIT: Duration = Duration::minutes(10);

/// How long a removal of `compute` may be in progress before it is shown failed (Q26 a, Q235): a
/// display only, the removal goes on waiting.
pub const COMPUTE_LIMIT: Duration = Duration::minutes(60);

/// The shortest wait of a force of `compute` (owner's decision Q238 (2) a): due at once.
pub const FORCE_WAIT_MIN: Duration = Duration::ZERO;

/// The longest wait of a force of `compute` (Q238 (2) a): 24 hours after its request.
pub const FORCE_WAIT_MAX: Duration = Duration::hours(24);

/// The wait of a force of `compute` asked with none (Q238 (1) b): 60 minutes after its request.
pub const FORCE_WAIT_DEFAULT: Duration = Duration::minutes(60);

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

/// Every removal record: `platform/roleremovals/`.
pub fn removals_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["roleremovals"])
}

/// The node of a removal record of `compute`, from its key ([`removal_key`]'s form); `None` for
/// another key.
pub fn compute_node_of(key: &Key) -> Option<Name> {
    let rest = key.as_str().strip_prefix("platform/roleremovals/")?;
    let node = rest.strip_suffix("/compute")?;
    Name::new(node).ok().filter(|n| n.as_str() == node)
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
    /// When an administrator last asked to force it; `None`: no force asked (or withdrawn).
    pub forced: Option<OffsetDateTime>,
    /// Who asked the force, if known; only with `forced`.
    pub by: Option<Author>,
    /// When the force is due: the request's time plus its wait; with `forced` (version 2). A
    /// version 1 record with `forced` has none, and never starts.
    pub force_at: Option<OffsetDateTime>,
    /// When the leader started the force (its clock); only with `force_at`, not before it.
    pub force_started: Option<OffsetDateTime>,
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
            force_at: None,
            force_started: None,
            ended: None,
        }
    }

    /// Ended.
    pub fn is_over(&self) -> bool {
        self.ended.is_some()
    }

    /// Open, with a force asked that has not started (it waits for its due moment, or, read from
    /// version 1, has none).
    pub fn force_waits(&self) -> bool {
        !self.is_over() && self.forced.is_some() && self.force_started.is_none()
    }

    /// Open, its force due at `now` and not started: the leader starts it.
    pub fn force_due(&self, now: OffsetDateTime) -> bool {
        self.force_waits() && self.force_at.is_some_and(|at| at <= now)
    }

    /// This removal, its force asked at `now` by `by` with `wait` (a new request, or one that
    /// replaces the waiting one). `None` for a wait out of bounds ([`FORCE_WAIT_MIN`] to
    /// [`FORCE_WAIT_MAX`]).
    pub fn with_force(
        &self,
        now: OffsetDateTime,
        by: Option<Author>,
        wait: Duration,
    ) -> Option<Self> {
        if !(FORCE_WAIT_MIN..=FORCE_WAIT_MAX).contains(&wait) {
            return None;
        }
        Some(Removal {
            forced: Some(now),
            by,
            force_at: Some(now.checked_add(wait)?),
            ..self.clone()
        })
    }

    /// This removal, its waiting force withdrawn: a normal removal again.
    pub fn without_force(&self) -> Self {
        Removal {
            forced: None,
            by: None,
            force_at: None,
            ..self.clone()
        }
    }

    /// The version it is written in.
    fn version(&self) -> u32 {
        if self.by.as_ref().is_some_and(Author::is_person) {
            REMOVAL_VERSION_PERSON
        } else {
            REMOVAL_VERSION
        }
    }

    /// Whether its fields agree under the rules of versions 2 and 3 (see the module's
    /// documentation): what is written, and what a value of either must hold.
    fn well_formed(&self) -> bool {
        let wait = match (self.forced, self.force_at) {
            (Some(f), Some(a)) => (FORCE_WAIT_MIN..=FORCE_WAIT_MAX).contains(&(a - f)),
            (None, None) => true,
            _ => false,
        };
        let started = match (self.force_at, self.force_started) {
            (_, None) => true,
            (Some(a), Some(s)) => s >= a,
            (None, Some(_)) => false,
        };
        self.number >= 1
            && wait
            && started
            && (self.by.is_none() || self.forced.is_some())
            && match self.ended {
                Some((_, End::Forced)) => self.force_started.is_some(),
                Some((_, End::Done)) => self.force_started.is_none(),
                Some((_, End::Cancelled)) => self.forced.is_none(),
                None => true,
            }
    }

    /// Whether its fields agree under version 1's rules, unchanged: a number from 1, no due
    /// moment nor start, `by` only with `forced`, an end `forced` only for a forced removal, an
    /// end `cancelled` only for one that was not.
    fn well_formed_v1(&self) -> bool {
        self.number >= 1
            && self.force_at.is_none()
            && self.force_started.is_none()
            && (self.by.is_none() || self.forced.is_some())
            && self.version() == REMOVAL_VERSION
            && match self.ended {
                Some((_, End::Forced)) => self.forced.is_some(),
                Some((_, End::Cancelled)) => self.forced.is_none(),
                Some((_, End::Done)) | None => true,
            }
    }
}

/// The stored form of a [`Removal`], of any version.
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
    by: Option<author::Stored>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    force_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    force_started: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    ended: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    how: Option<End>,
}

/// The stored form of `r`, version 2, or 3 by its author; an error for a removal whose fields do
/// not agree under their rules (a version 1 force without a due moment among them).
pub fn encode_removal(r: &Removal) -> Result<Vec<u8>, FormatError> {
    if !r.well_formed() {
        return Err(FormatError);
    }
    serde_json::to_vec(&RemovalValue {
        version: r.version(),
        number: r.number,
        requested: r.requested,
        forced: r.forced,
        by: r.by.as_ref().map(Into::into),
        force_at: r.force_at,
        force_started: r.force_started,
        ended: r.ended.map(|(t, _)| t),
        how: r.ended.map(|(_, h)| h),
    })
    .map_err(|_| FormatError)
}

/// The removal a stored value holds: versions 2 and 3 by their rules, version 1 by its own.
pub fn decode_removal(value: &[u8]) -> Result<Removal, FormatError> {
    let v: RemovalValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    let ended = match (v.ended, v.how) {
        (Some(t), Some(h)) => Some((t, h)),
        (None, None) => None,
        _ => return Err(FormatError),
    };
    let r = Removal {
        number: v.number,
        requested: v.requested,
        forced: v.forced,
        by: v.by.map(Author::try_from).transpose()?,
        force_at: v.force_at,
        force_started: v.force_started,
        ended,
    };
    let good = match v.version {
        REMOVAL_VERSION_1 => r.well_formed_v1(),
        version => version == r.version() && r.well_formed(),
    };
    good.then_some(r).ok_or(FormatError)
}

/// Whether `next` may be written where `last` is (`None`: no record), under the module's rule 2:
/// the first removal is number 1, a new one follows only an ended one with its number plus 1, and
/// both start open; a change of a removal that is not over keeps its number and `requested`;
/// until the force has started, `forced`, `by` and `force_at` are kept, replaced by a new
/// request (another `forced`) or cleared, and kept by the step that ends it; `force_started` is
/// set alone (no other change, no end) on the force there, and once set the four are kept and
/// only the end follows; nothing follows an ended removal but a new one. Whether `next`'s own
/// fields agree is not looked at here ([`change`] and [`next_value`] check it first).
pub fn follows(last: Option<&Removal>, next: &Removal) -> bool {
    let opens = |number| *next == Removal::open(number, next.requested);
    match last {
        None => opens(1),
        Some(l) if l.is_over() => l.number.checked_add(1).is_some_and(opens),
        Some(l) => {
            let same_force =
                (next.forced, &next.by, next.force_at) == (l.forced, &l.by, l.force_at);
            next.number == l.number
                && next.requested == l.requested
                && match (l.force_started, next.force_started) {
                    // Started: nothing changes the force; only the end follows.
                    (Some(s), Some(n)) => s == n && same_force,
                    (Some(_), None) => false,
                    // The start: alone, on the force there.
                    (None, Some(_)) => same_force && next.ended.is_none(),
                    // Ended with the force as it is.
                    (None, None) if next.is_over() => same_force,
                    // Kept, replaced by a new request, or withdrawn.
                    (None, None) => same_force || next.forced != l.forced,
                }
        }
    }
}

/// The value to write for `next` where `last` is (`None`: no record) at `key`, as one operation
/// of a write the caller makes (a store transaction conditioned on the revision read): refused as
/// [`change`] refuses it, a removal whose fields do not agree or that does not follow `last`
/// ([`MemberError::Removal`]). No store call.
pub fn next_value(
    key: &Key,
    last: Option<&Removal>,
    next: &Removal,
) -> Result<Vec<u8>, MemberError> {
    if !next.well_formed() || !follows(last, next) {
        return Err(MemberError::Removal(NotAStep {
            key: key.as_str().to_owned(),
        }));
    }
    encode_removal(next).map_err(bad_form(WHAT, key.as_str()))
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
    kv: &impl Kv,
    node: &Name,
    role: Role,
    step: impl Fn(Option<&Removal>) -> Option<Removal>,
) -> Result<Option<Removal>, MemberError> {
    let key = removal_key(node, role)?;
    for _ in 0..ATTEMPTS {
        let (last, precondition) = match kv.get(&key).await? {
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
        let value = next_value(&key, last.as_ref(), &next)?;
        match kv.put(key.clone(), value, precondition).await {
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
        compute: None,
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
    let by_admin = mark.how.by_administrator();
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
        by: mark.by.as_ref().map(ToString::to_string),
        ended: Some(mark.time),
        compute: None,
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

/// What the API shows of compute removal `r` (`status.role_removals`, without the node; the list
/// of removals, with it), given the number of the removal the node's report carries (`reported`)
/// and the instances still assigned to the node (`holders`, shown only while it is not over), at
/// `now`: its state ([`compute_state`]); `limit` only while it waits without a force; how, by
/// whom and when for one that ended; its number and force. `None` for one cancelled.
pub fn compute_shown(
    r: &Removal,
    reported: Option<u64>,
    holders: Vec<torngat_api::node::RemovalHolder>,
    now: OffsetDateTime,
) -> Option<torngat_api::node::RoleRemoval> {
    use torngat_api::node::{ComputeRemoval, HOW_DONE, HOW_FORCED, RemovalState};
    let state = match compute_state(r, reported, now)? {
        State::Requested => RemovalState::Requested,
        State::InProgress => RemovalState::InProgress,
        State::Failed => RemovalState::Failed,
        State::Done => RemovalState::Done,
        State::Forced => RemovalState::Forced,
    };
    let waits = !r.is_over() && r.forced.is_none();
    Some(torngat_api::node::RoleRemoval {
        node: None,
        role: Role::Compute,
        state,
        since: r.requested,
        limit: waits
            .then(|| r.requested.checked_add(COMPUTE_LIMIT))
            .flatten(),
        member: None,
        node_reports: None,
        may_hold: Vec::new(),
        error: None,
        how: r.ended.and_then(|(_, h)| match h {
            End::Done => Some(HOW_DONE.to_owned()),
            End::Forced => Some(HOW_FORCED.to_owned()),
            End::Cancelled => None,
        }),
        by: r.by.as_ref().map(ToString::to_string),
        ended: r.ended.map(|(t, _)| t),
        compute: Some(ComputeRemoval {
            number: r.number,
            force_asked: r.forced,
            force_at: r.force_at,
            force_started: r.force_started,
            holders: if r.is_over() { Vec::new() } else { holders },
        }),
    })
}

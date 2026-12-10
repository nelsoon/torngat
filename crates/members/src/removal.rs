//! Removing a role from a node (role removal, RR-1): the removal record of a role without a
//! member record (`compute` in this series), its write rule, the time limits, and the state of a
//! removal, computed from stored facts.
//!
//! The removal record, `platform/roleremovals/<node>/<role>`, is a small JSON value with a format
//! version: `{"version":1,"number":3,"requested":"<rfc3339>"}`, and once forced or ended also
//! `"forced":"<rfc3339>"`, `"ended":"<rfc3339>"` and `"how"` (`done`, `forced` or `cancelled`;
//! `ended` and `how` together or neither). A value of another version or shape is refused, never
//! read as something else.
//!
//! The rules ([`change`], [`follows`]):
//!
//! 1. **Each change is a compare-and-swap** on the revision read ("absent" for the first).
//! 2. **The number only grows** for a node and role: the first removal is 1, a new one is opened
//!    only once the last one ended, and takes its number plus 1. A removal keeps its number and
//!    its `requested` until it ends; `forced` is set once; an ended removal never changes (only a
//!    new one replaces it).
//! 3. Deleted only with the node's record, by node deletion (not here).
//!
//! A member role (`controller`, `standby-controller`) has no removal record: its removal is its
//! member record and the record's cleared mark ([`crate::cleared`], [`member_state`]).
//!
//! Nothing writes or reads a removal record yet but this crate.

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::node::{MemberState, Role};
use torngat_store::{Key, KeyError, Precondition, Prefix, Store, StoreError};

use crate::cleared::{How, Mark};
use crate::{ATTEMPTS, FormatError, MemberError, Record, format_error};

/// The format version of a removal record.
pub const REMOVAL_VERSION: u32 = 1;

/// How long a removal of `controller` or `standby-controller` may be in progress before it is
/// shown failed (owner's decision Q26 a): a node that is up clears in about a minute.
pub const MEMBER_LIMIT: Duration = Duration::minutes(10);

/// How long a removal of `compute` may be in progress before it is shown failed (Q26 a): nothing
/// moves instances yet, an operator or a tenant deletes them.
pub const COMPUTE_LIMIT: Duration = Duration::minutes(60);

/// The time limit of a removal of `role`; `None` for a role whose removal has nothing to wait for
/// yet (`storage`, `gateway`: nothing of them runs on a node).
pub fn limit(role: Role) -> Option<Duration> {
    match role {
        Role::Controller | Role::StandbyController => Some(MEMBER_LIMIT),
        Role::Compute => Some(COMPUTE_LIMIT),
        Role::Storage | Role::Gateway => None,
    }
}

/// Every removal record: `platform/roleremovals`.
pub fn removals_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["roleremovals"])
}

/// The removal record of `role` on `node`: `platform/roleremovals/<node>/<role>`.
pub fn removal_key(node: &Name, role: Role) -> Result<Key, KeyError> {
    let role = match role {
        Role::Controller => "controller",
        Role::Compute => "compute",
        Role::Storage => "storage",
        Role::Gateway => "gateway",
        Role::StandbyController => "standby-controller",
    };
    Key::new("platform", ["roleremovals", node.as_str(), role])
}

/// How a removal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
            ended: None,
        }
    }

    /// Ended.
    pub fn is_over(&self) -> bool {
        self.ended.is_some()
    }

    /// Whether its fields agree: a number from 1, an end `forced` only for a forced removal, an
    /// end `cancelled` only for one that was not.
    fn well_formed(&self) -> bool {
        self.number >= 1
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
    let r = Removal {
        number: v.number,
        requested: v.requested,
        forced: v.forced,
        ended,
    };
    (v.version == REMOVAL_VERSION && r.well_formed())
        .then_some(r)
        .ok_or(FormatError)
}

/// Whether `next` may be written where `last` is (`None`: no record), under the module's rule 2:
/// the first removal is number 1, a new one follows only an ended one with its number plus 1, and
/// both start open; a change of a removal that is not over keeps its number and `requested`, and
/// a `forced` already set; nothing follows an ended removal but a new one.
pub fn follows(last: Option<&Removal>, next: &Removal) -> bool {
    let opens = |number| *next == Removal::open(number, next.requested);
    match last {
        None => opens(1),
        Some(l) if l.is_over() => l.number.checked_add(1).is_some_and(opens),
        Some(l) => {
            next.number == l.number
                && next.requested == l.requested
                && (l.forced.is_none() || next.forced == l.forced)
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
/// cannot be read is an error and nothing is written over it, and a record `step` gives that does
/// not follow the one there ([`follows`]) is refused ([`MemberError::Removal`]). The record there
/// once done.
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
                Some(decode_removal(&v.value).map_err(format_error(key.as_str()))?),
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
        if !follows(last.as_ref(), &next) {
            return Err(MemberError::Removal(NotAStep {
                key: key.as_str().to_owned(),
            }));
        }
        let value = encode_removal(&next).map_err(format_error(key.as_str()))?;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
/// none, or one that cannot be read, which decides nothing), at `now`; `None` for a record that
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

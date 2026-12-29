//! The seam's types as its socket carries them (#144 S2-5a): each type a call takes or answers,
//! to and from its message of `seam.proto` ([`torngat_proto::seam::v1`]).
//!
//! Every error crosses as the variant and the text it had in one process, so that every code and
//! message a node or an API client gets is the one it got before: the conversions match without a
//! wildcard, and a new variant does not compile until it is given a form. Two exceptions, said
//! where they are: a store error of `Io` comes back as its text in an `Io`, and an
//! [`OpError::Member`] that holds a member error that is no refusal (which no operation gives)
//! comes back as `From<MemberError> for OpError` gives it. A member record's refusal crosses with
//! its fields, and its text is made again from them.
//!
//! A message that does not convert (a key that is not one, a kind this version does not know, a
//! `oneof` or a message field left unset, more prefixes than [`MAX_PREFIXES`]) is refused
//! ([`WireError`]), never taken as a default: the server answers it `INVALID_ARGUMENT`. A refusal
//! names no value: not even the segment of a key that is not one.
//!
//! The server and the client (S2-5b) use these; the operations' arguments and answers and
//! `Backup.Make`'s stream (S2-5c) are in `operations.rs`, the eight of member records, the
//! administrator keys and the level (S2-5d) in `members.rs`.

use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState, Role};
use torngat_members::{Form, MemberError, cleared::How, removal::NotAStep};
use torngat_proto::seam::{MAX_PREFIXES, v1};
use torngat_store::{
    Condition, Event, FailedCondition, Key, KeyError, LeadToken, Operation, Precondition, Prefix,
    QuotaOver, ReadSet, SetBound, SetRead, StoreError, Transaction, Unconfirmed, Versioned,
};

use crate::{Fence, OpError, Run};

mod members;
mod operations;
#[cfg(test)]
mod tests;

pub use operations::{BackupAssembly, BackupFirst, backup_first, backup_parts, node_from_wire};

/// A seam message that does not convert. Its text names no value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a seam message refused: {0}")]
pub struct WireError(String);

pub(crate) fn refused(what: impl Into<String>) -> WireError {
    WireError(what.into())
}

/// A `oneof` left unset: unknown to this version, or not sent.
pub(crate) fn unknown(what: &str) -> WireError {
    refused(format!("{what} of a kind this version does not know"))
}

/// A message field that must be set (one that is not `optional` in `seam.proto`): unset, it is
/// refused, never taken as its default.
pub fn required<T: Wire>(field: Option<T::Message>, what: &str) -> Result<T, WireError> {
    T::from_wire(field.ok_or_else(|| refused(format!("{what} left unset")))?)
}

/// A key or a prefix that is not one, said without its text.
fn not_a_key(what: &str, e: KeyError) -> WireError {
    let why = match e {
        KeyError::Empty => "an empty segment",
        KeyError::BadChar(_) => "a forbidden character",
        KeyError::SegmentTooLong => "a segment too long",
        KeyError::TooLong => "too long",
    };
    refused(format!("not {what}: {why}"))
}

/// A type the seam carries, and its message.
pub trait Wire: Sized {
    type Message;
    fn to_wire(self) -> Self::Message;
    fn from_wire(message: Self::Message) -> Result<Self, WireError>;
}

impl Wire for Key {
    type Message = String;
    fn to_wire(self) -> String {
        self.into()
    }
    fn from_wire(key: String) -> Result<Self, WireError> {
        Key::try_from(key).map_err(|e| not_a_key("a key", e))
    }
}

impl Wire for Prefix {
    type Message = String;
    fn to_wire(self) -> String {
        self.as_str().to_owned()
    }
    fn from_wire(prefix: String) -> Result<Self, WireError> {
        let mut segments = prefix.split('/');
        let first = segments.next().unwrap_or_default();
        Prefix::new(first, segments).map_err(|e| not_a_key("a prefix", e))
    }
}

/// The prefixes of one read or one watch: at most [`MAX_PREFIXES`], each a prefix.
pub fn prefixes(prefixes: Vec<String>) -> Result<Vec<Prefix>, WireError> {
    if prefixes.len() > MAX_PREFIXES {
        return Err(refused(format!("more than {MAX_PREFIXES} prefixes")));
    }
    prefixes.into_iter().map(Prefix::from_wire).collect()
}

/// A Raft id: as it is.
impl Wire for u64 {
    type Message = u64;
    fn to_wire(self) -> u64 {
        self
    }
    fn from_wire(id: u64) -> Result<Self, WireError> {
        Ok(id)
    }
}

impl Wire for uuid::Uuid {
    type Message = Vec<u8>;
    fn to_wire(self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
    fn from_wire(bytes: Vec<u8>) -> Result<Self, WireError> {
        uuid::Uuid::from_slice(&bytes).map_err(|_| refused("an id that is not 16 bytes"))
    }
}

impl Wire for torngat_store::ClusterUid {
    type Message = Vec<u8>;
    fn to_wire(self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
    fn from_wire(bytes: Vec<u8>) -> Result<Self, WireError> {
        <[u8; 16]>::try_from(bytes)
            .map(Self::from_bytes)
            .map_err(|_| refused("a cluster uid that is not 16 bytes"))
    }
}

impl Wire for Versioned {
    type Message = v1::Versioned;
    fn to_wire(self) -> v1::Versioned {
        v1::Versioned {
            revision: self.revision,
            value: self.value,
        }
    }
    fn from_wire(m: v1::Versioned) -> Result<Self, WireError> {
        Ok(Versioned {
            revision: m.revision,
            value: m.value,
        })
    }
}

impl Wire for (Key, Versioned) {
    type Message = v1::Row;
    fn to_wire(self) -> v1::Row {
        v1::Row {
            key: self.0.to_wire(),
            value: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::Row) -> Result<Self, WireError> {
        Ok((Key::from_wire(m.key)?, required(m.value, "a row's value")?))
    }
}

impl Wire for Precondition {
    type Message = v1::Precondition;
    fn to_wire(self) -> v1::Precondition {
        use v1::precondition::Kind;
        let kind = match self {
            Precondition::None => Kind::Always(v1::Unit {}),
            Precondition::Absent => Kind::Absent(v1::Unit {}),
            Precondition::Revision(r) => Kind::Revision(r),
        };
        v1::Precondition { kind: Some(kind) }
    }
    fn from_wire(m: v1::Precondition) -> Result<Self, WireError> {
        use v1::precondition::Kind;
        Ok(match m.kind.ok_or_else(|| unknown("a precondition"))? {
            Kind::Always(_) => Precondition::None,
            Kind::Absent(_) => Precondition::Absent,
            Kind::Revision(r) => Precondition::Revision(r),
        })
    }
}

impl Wire for Condition {
    type Message = v1::Condition;
    fn to_wire(self) -> v1::Condition {
        use v1::condition::Kind;
        let (key, kind) = match self {
            Condition::Exists { key } => (key, Kind::Exists(v1::Unit {})),
            Condition::Absent { key } => (key, Kind::Absent(v1::Unit {})),
            Condition::Revision { key, revision } => (key, Kind::Revision(revision)),
        };
        v1::Condition {
            key: key.to_wire(),
            kind: Some(kind),
        }
    }
    fn from_wire(m: v1::Condition) -> Result<Self, WireError> {
        use v1::condition::Kind;
        let key = Key::from_wire(m.key)?;
        Ok(match m.kind.ok_or_else(|| unknown("a condition"))? {
            Kind::Exists(_) => Condition::Exists { key },
            Kind::Absent(_) => Condition::Absent { key },
            Kind::Revision(revision) => Condition::Revision { key, revision },
        })
    }
}

impl Wire for Operation {
    type Message = v1::Operation;
    fn to_wire(self) -> v1::Operation {
        use v1::operation::Kind;
        let (key, kind) = match self {
            Operation::Put { key, value } => (key, Kind::Put(value)),
            Operation::Delete { key } => (key, Kind::Delete(v1::Unit {})),
        };
        v1::Operation {
            key: key.to_wire(),
            kind: Some(kind),
        }
    }
    fn from_wire(m: v1::Operation) -> Result<Self, WireError> {
        use v1::operation::Kind;
        let key = Key::from_wire(m.key)?;
        Ok(match m.kind.ok_or_else(|| unknown("an operation"))? {
            Kind::Put(value) => Operation::Put { key, value },
            Kind::Delete(_) => Operation::Delete { key },
        })
    }
}

/// As the caller made it, its version too: the store's own check refuses what breaks its rules
/// (a version it does not know, a transaction over its limits), with the error it gives in one
/// process. `from_wire` is a relay: its literal rebuilds the caller's transaction as it came
/// and makes none of its own, so it is not among the places the store's tests allow to make one
/// (`a_transaction_entry_is_made_only_where_allowed`).
impl Wire for Transaction {
    type Message = v1::Transaction;
    fn to_wire(self) -> v1::Transaction {
        v1::Transaction {
            version: self.version,
            conditions: self.conditions.into_iter().map(Wire::to_wire).collect(),
            operations: self.operations.into_iter().map(Wire::to_wire).collect(),
        }
    }
    fn from_wire(m: v1::Transaction) -> Result<Self, WireError> {
        Ok(Transaction {
            version: m.version,
            conditions: m
                .conditions
                .into_iter()
                .map(Wire::from_wire)
                .collect::<Result<_, _>>()?,
            operations: m
                .operations
                .into_iter()
                .map(Wire::from_wire)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// The changes of one log entry, as a watch gives them: one revision, never empty. A list that is
/// not one entry's (empty, or of several revisions; the store's watch gives neither) becomes an
/// empty group, which every receiver refuses: a change is never sent under another's revision.
impl Wire for Vec<Event> {
    type Message = v1::Group;
    fn to_wire(self) -> v1::Group {
        let revision = self.first().map_or(0, |e| e.revision);
        let one_entry = self.iter().all(|e| e.revision == revision);
        v1::Group {
            revision,
            events: if one_entry { self } else { vec![] }
                .into_iter()
                .map(|e| v1::Event {
                    key: e.key.to_wire(),
                    value: e.value.map(Arc::unwrap_or_clone),
                })
                .collect(),
        }
    }
    fn from_wire(m: v1::Group) -> Result<Self, WireError> {
        if m.events.is_empty() {
            return Err(refused("an empty group of changes"));
        }
        m.events
            .into_iter()
            .map(|e| {
                Ok(Event {
                    key: Key::from_wire(e.key)?,
                    revision: m.revision,
                    value: e.value.map(Arc::new),
                })
            })
            .collect()
    }
}

impl Wire for FailedCondition {
    type Message = v1::FailedCondition;
    fn to_wire(self) -> v1::FailedCondition {
        v1::FailedCondition {
            position: self.position as u64,
            current: self.current,
        }
    }
    fn from_wire(m: v1::FailedCondition) -> Result<Self, WireError> {
        Ok(FailedCondition {
            position: usize::try_from(m.position)
                .map_err(|_| refused("a condition's position out of range"))?,
            current: m.current,
        })
    }
}

impl Wire for QuotaOver {
    type Message = v1::QuotaOver;
    fn to_wire(self) -> v1::QuotaOver {
        v1::QuotaOver {
            name: self.name,
            layer: self.layer,
            of: self.of,
            limit: self.limit,
            asked: self.asked,
        }
    }
    fn from_wire(m: v1::QuotaOver) -> Result<Self, WireError> {
        Ok(QuotaOver {
            name: m.name,
            layer: m.layer,
            of: m.of,
            limit: m.limit,
            asked: m.asked,
        })
    }
}

impl Wire for StoreError {
    type Message = v1::StoreFailure;
    fn to_wire(self) -> v1::StoreFailure {
        use v1::store_failure::Kind;
        let unit = v1::Unit {};
        let kind = match self {
            StoreError::ValueTooLarge => Kind::ValueTooLarge(unit),
            StoreError::PreconditionFailed { current } => {
                Kind::PreconditionFailed(v1::PreconditionFailed { current })
            }
            StoreError::ConditionFailed { failed } => Kind::ConditionFailed(v1::ConditionFailed {
                failed: failed.into_iter().map(Wire::to_wire).collect(),
            }),
            StoreError::InvalidTransaction(m) => Kind::InvalidTransaction(m),
            StoreError::TransactionTooLarge => Kind::TransactionTooLarge(unit),
            StoreError::NotLeader { leader } => Kind::NotLeader(v1::NotLeader { leader }),
            StoreError::WatchLagged => Kind::WatchLagged(unit),
            StoreError::Closed => Kind::Closed(unit),
            StoreError::Unavailable => Kind::Unavailable(unit),
            StoreError::Raft(m) => Kind::Raft(m),
            StoreError::Io(e) => Kind::Io(e.to_string()),
            StoreError::Refused(m) => Kind::Refused(m),
            StoreError::SetTooLarge(b) => Kind::SetTooLarge(b.to_wire()),
            StoreError::UidNotIssued => Kind::UidNotIssued(unit),
            StoreError::QuotaExceeded(over) => Kind::QuotaExceeded(v1::QuotaExceeded {
                over: over.into_iter().map(Wire::to_wire).collect(),
            }),
            StoreError::QuotaUnreadable { layer, of } => {
                Kind::QuotaUnreadable(v1::QuotaUnreadable { layer, of })
            }
            StoreError::QuotaBusy => Kind::QuotaBusy(unit),
        };
        v1::StoreFailure { kind: Some(kind) }
    }
    fn from_wire(m: v1::StoreFailure) -> Result<Self, WireError> {
        use v1::store_failure::Kind;
        Ok(match m.kind.ok_or_else(|| unknown("a store error"))? {
            Kind::ValueTooLarge(_) => StoreError::ValueTooLarge,
            Kind::PreconditionFailed(p) => StoreError::PreconditionFailed { current: p.current },
            Kind::ConditionFailed(c) => StoreError::ConditionFailed {
                failed: c
                    .failed
                    .into_iter()
                    .map(Wire::from_wire)
                    .collect::<Result<_, _>>()?,
            },
            Kind::InvalidTransaction(m) => StoreError::InvalidTransaction(m),
            Kind::TransactionTooLarge(_) => StoreError::TransactionTooLarge,
            Kind::NotLeader(n) => StoreError::NotLeader { leader: n.leader },
            Kind::WatchLagged(_) => StoreError::WatchLagged,
            Kind::Closed(_) => StoreError::Closed,
            Kind::Unavailable(_) => StoreError::Unavailable,
            Kind::Raft(m) => StoreError::Raft(m),
            // Its kind does not cross: its text does, and the variant.
            Kind::Io(m) => StoreError::Io(std::io::Error::other(m)),
            Kind::Refused(m) => StoreError::Refused(m),
            Kind::SetTooLarge(b) => StoreError::SetTooLarge(SetBound::from_wire(b)?),
            Kind::UidNotIssued(_) => StoreError::UidNotIssued,
            Kind::QuotaExceeded(q) => {
                let over = q.over.into_iter().map(Wire::from_wire);
                StoreError::QuotaExceeded(over.collect::<Result<_, _>>()?)
            }
            Kind::QuotaUnreadable(v1::QuotaUnreadable { layer, of }) => {
                StoreError::QuotaUnreadable { layer, of }
            }
            Kind::QuotaBusy(_) => StoreError::QuotaBusy,
        })
    }
}

impl Wire for Unconfirmed {
    type Message = v1::UnconfirmedFailure;
    fn to_wire(self) -> v1::UnconfirmedFailure {
        use v1::unconfirmed_failure::Kind;
        let kind = match self {
            Unconfirmed::NotLeader { leader } => Kind::NotLeader(v1::NotLeader { leader }),
            Unconfirmed::Stopped(m) => Kind::Stopped(m),
            Unconfirmed::Closed => Kind::Closed(v1::Unit {}),
            Unconfirmed::QuorumLate => Kind::QuorumLate(v1::Unit {}),
            Unconfirmed::ApplyLate => Kind::ApplyLate(v1::Unit {}),
        };
        v1::UnconfirmedFailure { kind: Some(kind) }
    }
    fn from_wire(m: v1::UnconfirmedFailure) -> Result<Self, WireError> {
        use v1::unconfirmed_failure::Kind;
        Ok(
            match m.kind.ok_or_else(|| unknown("a failed confirmation"))? {
                Kind::NotLeader(n) => Unconfirmed::NotLeader { leader: n.leader },
                Kind::Stopped(m) => Unconfirmed::Stopped(m),
                Kind::Closed(_) => Unconfirmed::Closed,
                Kind::QuorumLate(_) => Unconfirmed::QuorumLate,
                Kind::ApplyLate(_) => Unconfirmed::ApplyLate,
            },
        )
    }
}

impl Wire for OpError {
    type Message = v1::OpFailure;
    fn to_wire(self) -> v1::OpFailure {
        use v1::op_failure::Kind;
        let kind = match self {
            OpError::Refused(m) => Kind::Refused(m),
            OpError::Holds(what) => Kind::Holds(v1::Holds {
                what: what.into_iter().map(str::to_owned).collect(),
            }),
            OpError::Conflict(m) => Kind::Conflict(m),
            OpError::Denied(m) => Kind::Denied(m),
            OpError::Invalid(m) => Kind::Invalid(m),
            OpError::Unavailable(m) => Kind::Unavailable(m),
            OpError::Unimplemented(m) => Kind::Unimplemented(m),
            OpError::Exists(m) => Kind::Exists(m),
            OpError::NotFound(m) => Kind::NotFound(m),
            OpError::Exhausted(m) => Kind::Exhausted(m),
            OpError::Member(e) => member_to_wire(e),
            OpError::Store(e) => Kind::Store(e.to_wire()),
            OpError::Internal(m) => Kind::Internal(m),
            OpError::Lost(m) => Kind::Lost(m),
            OpError::ProofMoved => Kind::ProofMoved(v1::Unit {}),
        };
        v1::OpFailure { kind: Some(kind) }
    }
    fn from_wire(m: v1::OpFailure) -> Result<Self, WireError> {
        use v1::op_failure::Kind;
        Ok(
            match m.kind.ok_or_else(|| unknown("an operation's error"))? {
                Kind::Refused(m) => OpError::Refused(m),
                // Never empty: the operation gives `Holds` only when something keeps the node.
                Kind::Holds(h) if h.what.is_empty() => {
                    return Err(refused("a node kept by nothing"));
                }
                Kind::Holds(h) => OpError::Holds(
                    h.what
                        .iter()
                        .map(|w| {
                            crate::on_node::HOLDS
                                .into_iter()
                                .find(|known| known == w)
                                .ok_or_else(|| refused("a name of what keeps a node not known"))
                        })
                        .collect::<Result<_, _>>()?,
                ),
                Kind::Conflict(m) => OpError::Conflict(m),
                Kind::Denied(m) => OpError::Denied(m),
                Kind::Invalid(m) => OpError::Invalid(m),
                Kind::Unavailable(m) => OpError::Unavailable(m),
                Kind::Unimplemented(m) => OpError::Unimplemented(m),
                Kind::Exists(m) => OpError::Exists(m),
                Kind::NotFound(m) => OpError::NotFound(m),
                Kind::Exhausted(m) => OpError::Exhausted(m),
                Kind::Member(f) => OpError::Member(member_from_wire(f)?),
                Kind::Store(e) => OpError::Store(StoreError::from_wire(e)?),
                Kind::Internal(m) => OpError::Internal(m),
                Kind::Lost(m) => OpError::Lost(m),
                Kind::ProofMoved(_) => OpError::ProofMoved,
            },
        )
    }
}

/// An enumeration and its `seam.proto` enum, value by value (each of the same name): one this
/// version knows, or refused, the unstated value (0) among them (never taken as a default).
macro_rules! wire_enum {
    ($t:ty, $m:ident, $what:literal, $($v:ident),* $(,)?) => {
        impl Wire for $t {
            type Message = i32;
            fn to_wire(self) -> i32 {
                match self {
                    $(<$t>::$v => v1::$m::$v,)*
                }
                .into()
            }
            fn from_wire(value: i32) -> Result<Self, WireError> {
                match v1::$m::try_from(value) {
                    $(Ok(v1::$m::$v) => Ok(<$t>::$v),)*
                    Ok(v1::$m::Unstated) | Err(_) => Err(unknown($what)),
                }
            }
        }
    };
}

wire_enum!(
    torngat_pki::ServerRole,
    ServerRole,
    "a server role",
    Controller,
    Api,
    Platform
);
wire_enum!(
    MemberState,
    MemberState,
    "a member's state",
    Adding,
    Learner,
    Ready,
    Voter,
    Removing,
    Removed,
);
wire_enum!(
    MemberKind,
    MemberKind,
    "a member's kind",
    Controller,
    NonVoting
);
wire_enum!(
    Role,
    NodeRole,
    "a node's role",
    Controller,
    Compute,
    Storage,
    Gateway,
    StandbyController,
);
wire_enum!(
    Form,
    RecordForm,
    "a record's form",
    ClearedMark,
    RemovalRecord,
    NodeRecord
);
wire_enum!(
    crate::Caller,
    Caller,
    "a caller",
    Serving,
    Scheduling,
    Tenant,
    Platform
);
wire_enum!(crate::Mode, Mode, "a mode", Services, NoServices);
wire_enum!(
    crate::relay::RelayFailure,
    LinkFailure,
    "a link's failure",
    NotConnected,
    Busy,
    NoAnswer,
    Failed
);
wire_enum!(
    SetBound,
    SetBound,
    "a set's bound",
    Keys,
    Prefixes,
    Rows,
    Bytes
);
wire_enum!(
    crate::QuotaAsk,
    QuotaAsk,
    "how a quota's use is asked",
    Wait,
    AtOnce,
    Recount
);
wire_enum!(
    How,
    EndedHow,
    "how a wait ended",
    Reported,
    NeverJoined,
    Forgotten,
    Forced,
    Restore,
);

/// A time: the same instant comes back, in UTC (an offset it had is not carried). Every writer of
/// the times the seam carries stamps UTC today.
impl Wire for OffsetDateTime {
    type Message = v1::Time;
    fn to_wire(self) -> v1::Time {
        // The whole seconds before it (also before 1970) and the nanoseconds after them.
        v1::Time {
            unix_seconds: self.unix_timestamp(),
            nanos: self.nanosecond(),
        }
    }
    fn from_wire(t: v1::Time) -> Result<Self, WireError> {
        if i128::from(t.nanos) >= NANOS {
            return Err(refused("a time of more nanoseconds than a second has"));
        }
        OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(t.unix_seconds) * NANOS + i128::from(t.nanos),
        )
        .map_err(|_| refused("a time out of range"))
    }
}

/// Nanoseconds in a second.
const NANOS: i128 = 1_000_000_000;

/// A node's name, or refused (said without its text).
fn name(node: String) -> Result<Name, WireError> {
    Name::new(node).map_err(|_| refused("a node's name that is not one"))
}

/// An [`OpError::Member`]'s form. A refusal crosses with its fields; a member error that is no
/// refusal (no operation gives one) as `From<MemberError> for OpError` gives it: the store's as
/// itself, the rest as [`OpError::Internal`] with its text. No wildcard: a new variant does not
/// compile until it is given a form.
fn member_to_wire(e: MemberError) -> v1::op_failure::Kind {
    use v1::member_failure::Kind as M;
    use v1::op_failure::Kind;
    let node_member = |node: Name, id| v1::NodeMember {
        node: node.as_str().to_owned(),
        id,
    };
    let in_state = |id, state: MemberState| v1::MemberInState {
        id,
        state: state.to_wire(),
    };
    let kind = match e {
        MemberError::AlreadyMember { node, id } => M::AlreadyMember(node_member(node, id)),
        MemberError::NoCounter => M::NoCounter(v1::Unit {}),
        MemberError::NoRecord(id) => M::NoRecord(id),
        MemberError::Removed(id) => M::Removed(id),
        MemberError::State { id, state } => M::State(in_state(id, state)),
        MemberError::Contended => M::Contended(v1::Unit {}),
        MemberError::AddressFixed { id, state } => M::AddressFixed(in_state(id, state)),
        MemberError::BadAddress => M::BadAddress(v1::Unit {}),
        MemberError::NotMember(node) => M::NotMember(node.as_str().to_owned()),
        MemberError::Controller(id) => M::Controller(id),
        MemberError::KeysSent(id) => M::KeysSent(id),
        MemberError::OtherKey(id) => M::OtherKey(id),
        MemberError::Removal(NotAStep { key }) => M::Removal(key),
        MemberError::BadForm { what, key } => M::BadForm(v1::BadForm {
            what: what.to_wire(),
            key,
        }),
        MemberError::NotEnded { id, state } => M::NotEnded(in_state(id, state)),
        MemberError::NotCleared { node, id } => M::NotCleared(node_member(node, id)),
        MemberError::OtherNode { node, id } => M::OtherNode(node_member(node, id)),
        MemberError::OtherRole { id, kind, role } => M::OtherRole(v1::OtherRole {
            id,
            kind: kind.to_wire(),
            role: role.to_wire(),
        }),
        MemberError::StillMember { node, id } => M::StillMember(node_member(node, id)),
        MemberError::ReportAhead {
            node,
            reported,
            now,
        } => M::ReportAhead(v1::ReportAhead {
            node: node.as_str().to_owned(),
            reported: Some(reported.to_wire()),
            now: Some(now.to_wire()),
        }),
        MemberError::AlreadyEnded { id, how, time } => M::AlreadyEnded(v1::AlreadyEnded {
            id,
            how: how.to_wire(),
            time: Some(time.to_wire()),
        }),
        MemberError::NoRemovalRecord(role) => M::NoRemovalRecord(role),
        MemberError::Store(e) => return Kind::Store(e.to_wire()),
        MemberError::ProofMoved => return Kind::ProofMoved(v1::Unit {}),
        e @ (MemberError::Format { .. }
        | MemberError::Duplicate(_)
        | MemberError::NoPeerAddress
        | MemberError::Restore(_)
        | MemberError::Recover(_)
        | MemberError::Key(_)) => return Kind::Internal(e.to_string()),
    };
    Kind::Member(v1::MemberFailure { kind: Some(kind) })
}

/// A member record's refusal, with its fields; one this version does not know, or a field it
/// needs left unset or not one, is refused.
fn member_from_wire(m: v1::MemberFailure) -> Result<MemberError, WireError> {
    use v1::member_failure::Kind as M;
    let in_state =
        |s: v1::MemberInState| Ok::<_, WireError>((s.id, MemberState::from_wire(s.state)?));
    Ok(
        match m.kind.ok_or_else(|| unknown("a member record's refusal"))? {
            M::AlreadyMember(m) => MemberError::AlreadyMember {
                node: name(m.node)?,
                id: m.id,
            },
            M::NoCounter(_) => MemberError::NoCounter,
            M::NoRecord(id) => MemberError::NoRecord(id),
            M::Removed(id) => MemberError::Removed(id),
            M::State(s) => {
                let (id, state) = in_state(s)?;
                MemberError::State { id, state }
            }
            M::Contended(_) => MemberError::Contended,
            M::AddressFixed(s) => {
                let (id, state) = in_state(s)?;
                MemberError::AddressFixed { id, state }
            }
            M::BadAddress(_) => MemberError::BadAddress,
            M::NotMember(node) => MemberError::NotMember(name(node)?),
            M::Controller(id) => MemberError::Controller(id),
            M::KeysSent(id) => MemberError::KeysSent(id),
            M::OtherKey(id) => MemberError::OtherKey(id),
            M::Removal(key) => MemberError::Removal(NotAStep { key }),
            M::BadForm(b) => MemberError::BadForm {
                what: Form::from_wire(b.what)?,
                key: b.key,
            },
            M::NotEnded(s) => {
                let (id, state) = in_state(s)?;
                MemberError::NotEnded { id, state }
            }
            M::NotCleared(m) => MemberError::NotCleared {
                node: name(m.node)?,
                id: m.id,
            },
            M::OtherNode(m) => MemberError::OtherNode {
                node: name(m.node)?,
                id: m.id,
            },
            M::OtherRole(o) => MemberError::OtherRole {
                id: o.id,
                kind: MemberKind::from_wire(o.kind)?,
                role: Role::from_wire(o.role)?,
            },
            M::StillMember(m) => MemberError::StillMember {
                node: name(m.node)?,
                id: m.id,
            },
            M::ReportAhead(r) => MemberError::ReportAhead {
                node: name(r.node)?,
                reported: required(r.reported, "a report's time")?,
                now: required(r.now, "a controller's time")?,
            },
            M::AlreadyEnded(a) => MemberError::AlreadyEnded {
                id: a.id,
                how: How::from_wire(a.how)?,
                time: required(a.time, "a wait's end")?,
            },
            M::NoRemovalRecord(role) => MemberError::NoRemovalRecord(role),
        },
    )
}

// ---- The store's calls (#144 S2-5b) ----

/// `Put`'s arguments from its request: the key, the value and the precondition, which must be set
/// ([`required`]).
pub fn put_from_wire(m: v1::PutRequest) -> Result<(Key, Vec<u8>, Precondition), WireError> {
    Ok((
        Key::from_wire(m.key)?,
        m.value,
        required(m.precondition, "a put's precondition")?,
    ))
}

/// `Delete`'s arguments from its request: the key and the precondition, which must be set
/// ([`required`]).
pub fn delete_from_wire(m: v1::DeleteRequest) -> Result<(Key, Precondition), WireError> {
    Ok((
        Key::from_wire(m.key)?,
        required(m.precondition, "a delete's precondition")?,
    ))
}

/// `Transact`'s argument from its request: the transaction, which must be set ([`required`]).
pub fn transact_from_wire(m: v1::TransactRequest) -> Result<Transaction, WireError> {
    required(m.transaction, "a transaction")
}

/// `ReadSet`'s set from its request's keys and prefixes: refused over the bounds of either.
pub fn read_set(keys: Vec<String>, prefixes: Vec<String>) -> Result<ReadSet, WireError> {
    fn all<T: Wire<Message = String>>(of: Vec<String>) -> Result<Vec<T>, WireError> {
        of.into_iter().map(T::from_wire).collect()
    }
    ReadSet::new(all(keys)?, all(prefixes)?).map_err(|e| refused(e.to_string()))
}

/// One key of a set: absent is said, never left unset.
impl Wire for Option<Versioned> {
    type Message = v1::KeyState;
    fn to_wire(self) -> v1::KeyState {
        use v1::key_state::State;
        v1::KeyState {
            state: Some(match self {
                Some(v) => State::Found(v.to_wire()),
                None => State::Absent(v1::Unit {}),
            }),
        }
    }
    fn from_wire(m: v1::KeyState) -> Result<Self, WireError> {
        use v1::key_state::State;
        Ok(match m.state.ok_or_else(|| unknown("a key's state"))? {
            State::Found(v) => Some(Versioned::from_wire(v)?),
            State::Absent(_) => None,
        })
    }
}

/// What a set found, as `ReadSet` answers it.
pub fn set_read_to_wire(read: SetRead) -> v1::SetRead {
    v1::SetRead {
        index: read.index,
        keys: read.keys.into_iter().map(Wire::to_wire).collect(),
        prefixes: read
            .prefixes
            .into_iter()
            .map(|rows| v1::PrefixRows {
                rows: rows.into_iter().map(Wire::to_wire).collect(),
            })
            .collect(),
    }
}

/// What `asked` found, whole: refused without one part for each key and each prefix of it.
pub fn set_read_from_wire(m: v1::SetRead, asked: &ReadSet) -> Result<SetRead, WireError> {
    if (m.keys.len(), m.prefixes.len()) != (asked.keys().len(), asked.prefixes().len()) {
        return Err(refused("an answer to another set"));
    }
    Ok(SetRead {
        index: m.index,
        keys: m
            .keys
            .into_iter()
            .map(Wire::from_wire)
            .collect::<Result<_, _>>()?,
        prefixes: m
            .prefixes
            .into_iter()
            .map(|p| p.rows.into_iter().map(Wire::from_wire).collect())
            .collect::<Result<_, _>>()?,
    })
}

// ---- The scheduling caller's calls (#144 S2-5d-3) ----

/// A lead, as its two parts: the whole of it ([`LeadToken::parts`]). Any two numbers make one: a
/// lead made up only gets a pinned write refused.
impl Wire for LeadToken {
    type Message = v1::Lead;
    fn to_wire(self) -> v1::Lead {
        let (term, node) = self.parts();
        v1::Lead { term, node }
    }
    fn from_wire(m: v1::Lead) -> Result<Self, WireError> {
        Ok(LeadToken::from_parts(m.term, m.node))
    }
}

/// The fence's pair: the run's 16 bytes and the view's number.
impl Wire for Fence {
    type Message = v1::Fence;
    fn to_wire(self) -> v1::Fence {
        v1::Fence {
            run: self.run.uuid().to_wire(),
            view: self.view,
        }
    }
    fn from_wire(m: v1::Fence) -> Result<Self, WireError> {
        Ok(Fence {
            run: Run::from_uuid(uuid::Uuid::from_wire(m.run)?),
            view: m.view,
        })
    }
}

/// `TransactIn`'s arguments from its request: the lead, the fence and the transaction, each of
/// which must be set ([`required`]).
pub fn transact_in_from_wire(
    m: v1::TransactInRequest,
) -> Result<(LeadToken, Fence, Transaction), WireError> {
    Ok((
        required(m.lead, "a pinned write's lead")?,
        required(m.fence, "a pinned write's fence")?,
        required(m.transaction, "a transaction")?,
    ))
}

/// `rows`, in key order, as the pages of one answer: each page at most
/// [`torngat_proto::seam::MAX_PAGE_BYTES`] of encoded rows (each row with its field's tag and
/// length), the last one marked and carrying `index`. No rows: one last page, empty.
pub fn pages(rows: torngat_store::Rows, index: Option<u64>) -> Vec<v1::RowsPage> {
    let mut done = vec![];
    let mut page = v1::RowsPage::default();
    let mut bytes = 0;
    for row in rows {
        let row = row.to_wire();
        let len = prost::encoding::message::encoded_len(1, &row);
        if bytes + len > torngat_proto::seam::MAX_PAGE_BYTES && !page.rows.is_empty() {
            done.extend([std::mem::take(&mut page)]);
            bytes = 0;
        }
        bytes += len;
        page.rows.extend([row]);
    }
    page.last = true;
    page.index = index;
    done.extend([page]);
    done
}

/// A listing within a bound of bytes, as [`pages`]; the last one says whether more follows.
pub fn listed_pages(listed: torngat_store::Listed) -> Vec<v1::RowsPage> {
    let mut done = pages(listed.rows, None);
    if let Some(last) = done.last_mut() {
        last.more = Some(listed.more);
    }
    done
}

/// A page of a read that failed: the last one, with its failure.
pub fn failed_page(e: StoreError) -> v1::RowsPage {
    v1::RowsPage {
        last: true,
        failed: Some(e.to_wire()),
        ..Default::default()
    }
}

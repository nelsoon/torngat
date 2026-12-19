//! The seam's types as its socket carries them (#144 S2-5a): each type a call takes or answers,
//! to and from its message of `seam.proto` ([`torngat_proto::seam::v1`]).
//!
//! Every error crosses as the variant and the text it had in one process, so that every code and
//! message a node or an API client gets is the one it got before: the conversions match without a
//! wildcard, and a new variant does not compile until it is given a form. Two exceptions, said
//! where they are: a store error of `Io` comes back as its text in an `Io`, and a member record's
//! error other than the store's comes back as an [`OpError::Internal`] of the same text.
//!
//! A message that does not convert (a key that is not one, a kind this version does not know, a
//! `oneof` or a message field left unset, more prefixes than [`MAX_PREFIXES`]) is refused
//! ([`WireError`]), never taken as a default: the server answers it `INVALID_ARGUMENT`. A refusal
//! names no value: not even the segment of a key that is not one.
//!
//! The server and the client (S2-5b), the operations' arguments and answers and `Backup.Make`
//! (S2-5c) use these.

use std::sync::Arc;

use torngat_proto::seam::{MAX_PREFIXES, v1};
use torngat_store::{
    Condition, Event, FailedCondition, Key, KeyError, Operation, Precondition, Prefix, StoreError,
    Transaction, Unconfirmed, Versioned,
};

use crate::OpError;

#[cfg(test)]
mod tests;

/// A seam message that does not convert. Its text names no value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a seam message refused: {0}")]
pub struct WireError(String);

fn refused(what: impl Into<String>) -> WireError {
    WireError(what.into())
}

/// A `oneof` left unset: unknown to this version, or not sent.
fn unknown(what: &str) -> WireError {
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
        use v1::member_failure::Kind as Member;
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
            OpError::Member(torngat_members::MemberError::Store(e)) => {
                Kind::Member(v1::MemberFailure {
                    kind: Some(Member::Store(e.to_wire())),
                })
            }
            OpError::Member(e) => Kind::Member(v1::MemberFailure {
                kind: Some(Member::Other(e.to_string())),
            }),
            OpError::Store(e) => Kind::Store(e.to_wire()),
            OpError::Internal(m) => Kind::Internal(m),
            OpError::Lost(m) => Kind::Lost(m),
        };
        v1::OpFailure { kind: Some(kind) }
    }
    fn from_wire(m: v1::OpFailure) -> Result<Self, WireError> {
        use v1::member_failure::Kind as Member;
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
                Kind::Member(f) => {
                    match f.kind.ok_or_else(|| unknown("a member record's error"))? {
                        Member::Store(e) => OpError::Member(torngat_members::MemberError::Store(
                            StoreError::from_wire(e)?,
                        )),
                        // Not rebuilt: the same text, and the code every caller gives either today
                        // (`INTERNAL`) for the ones the operations on the wire can give (#144).
                        Member::Other(m) => OpError::Internal(m),
                    }
                }
                Kind::Store(e) => OpError::Store(StoreError::from_wire(e)?),
                Kind::Internal(m) => OpError::Internal(m),
                Kind::Lost(m) => OpError::Lost(m),
            },
        )
    }
}

/// A server role: one this version knows, or refused (never taken as a default).
impl Wire for torngat_pki::ServerRole {
    type Message = i32;
    fn to_wire(self) -> i32 {
        match self {
            torngat_pki::ServerRole::Controller => v1::ServerRole::Controller,
            torngat_pki::ServerRole::Api => v1::ServerRole::Api,
        }
        .into()
    }
    fn from_wire(role: i32) -> Result<Self, WireError> {
        match v1::ServerRole::try_from(role) {
            Ok(v1::ServerRole::Controller) => Ok(torngat_pki::ServerRole::Controller),
            Ok(v1::ServerRole::Api) => Ok(torngat_pki::ServerRole::Api),
            Ok(v1::ServerRole::Unstated) | Err(_) => Err(unknown("a server role")),
        }
    }
}

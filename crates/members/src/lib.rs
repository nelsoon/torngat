//! Member records of the store's Raft group: who the members are, by Raft id.
//!
//! Two kinds of values, each a small JSON value that carries a format version (a value of another
//! version or shape is refused, never read as something else):
//!
//! - `platform/raft/nextid`: the next Raft id ([`NextId`]). `torngatd init` takes id 1 and leaves
//!   2. Only ever raised.
//! - `platform/raft/members/<id>`: the member that has Raft id `<id>` ([`Record`]): its node, its
//!   kind, its state, its peer address, the SHA-256 of the public key recorded for it, since when
//!   it is in that state, and, for a controller that does not vote yet, when the keys a leader
//!   needs were given to it ([`mark_keys_sent`]: once per record).
//!
//! The rules every write here keeps, with single-key compare-and-swap writes only (the store has
//! no transaction):
//!
//! 1. **An id is never used twice.** A record is created only with "absent" as its precondition,
//!    and no record is ever deleted (nothing in this crate deletes): a key once written stays.
//! 2. **The counter goes past an id only once that id's record exists.** A creator writes the
//!    record at the counter's value first, then raises the counter from the revision it read; a
//!    creator that finds a record at the counter's value raises the counter past it (the creator
//!    that wrote it may have stopped in between) and tries again.
//! 3. **One record that is not removed per node.** A creator reads the counter and every record in
//!    one linearizable view, and creates only if no record of that node is there but removed ones.
//!    Two creators for one node cannot both succeed: the one with the larger id read the counter
//!    above the other's id, so (rule 2) after the other's record existed, and its view (taken with
//!    that counter value) holds that record.
//! 4. **A removed record never changes again** ([`MemberState::Removed`] is a tombstone): a state
//!    change of a removed record is refused, and one is made only by compare-and-swap on the
//!    revision read.
//!
//! These hold under concurrent writers and through a leader change: each write is one Raft entry
//! applied in log order, and a write whose answer is lost (`Unavailable`, a leader change) is read
//! back at the next attempt (its record is then the node's own, which [`create`]'s caller takes as
//! done).
//!
//! The roles of a node (`standby-controller`) say what the node should be; the records say what
//! the store's Raft group is made of. The API makes a record when an administrator gives the role,
//! and marks it [`MemberState::Removing`] when the role is taken away; Raft's own membership
//! follows them later (the reconciler), and only the reconciler moves a record on from there
//! (apart from `torngatd restore`, offline: [`restore_first`]).

#![forbid(unsafe_code)]

pub mod admit;
pub mod level;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState, MemberStatus};
use torngat_store::{Key, KeyError, NodeId, Precondition, Prefix, Store, StoreError, Versioned};

/// The format version of both values.
pub const VERSION: u32 = 1;

/// The Raft id of the cluster's first member, the controller `torngatd init` makes.
pub const FIRST_ID: NodeId = 1;

/// Attempts of a write that other writers keep from happening (compare-and-swap conflicts).
const ATTEMPTS: usize = 16;

/// The counter: `platform/raft/nextid`.
pub fn next_id_key() -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "nextid"])
}

/// The record of member `id`: `platform/raft/members/<id>`.
pub fn record_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "members", &id.to_string()])
}

/// Every record, removed ones included.
pub fn records_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft", "members"])
}

/// The counter and every record: what one view of the members reads.
pub fn raft_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft"])
}

/// The Raft id in a record's key, if `key` is one.
pub fn id_of(key: &Key) -> Option<NodeId> {
    let rest = key.as_str().strip_prefix("platform/raft/members/")?;
    // Decimal, as `record_key` writes it: no sign, no leading zero, no other text.
    if rest.is_empty() || (rest.len() > 1 && rest.starts_with('0')) {
        return None;
    }
    rest.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| rest.parse().ok())
        .flatten()
}

/// A member of the store's Raft group, as its record holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub node: Name,
    pub kind: MemberKind,
    pub state: MemberState,
    /// Its peer listener. `None` only for a member made without one (`torngatd init` without an
    /// address): such a member takes no part in the peer transport until it has one.
    pub address: Option<SocketAddr>,
    /// SHA-256 (lowercase hex) of the public key recorded for the node when the record was made
    /// (its identity's `spki_sha256`): a member certificate is only ever for that key.
    pub spki_sha256: String,
    /// When it entered `state`.
    pub since: OffsetDateTime,
    /// When the cluster CA's key and the platform key were given to it (a controller member, by
    /// `GetControllerSecrets`), written before they are sent: they are given once per record.
    /// `None`: never.
    pub keys_sent: Option<OffsetDateTime>,
}

impl Record {
    /// Not [`MemberState::Removed`].
    pub fn is_current(&self) -> bool {
        self.state != MemberState::Removed
    }

    /// Whether its peer address may be set now ([`set_address`]): while it is `adding`, or once
    /// on a controller voter that has none (member 1 made without one).
    pub fn address_may_change(&self) -> bool {
        self.state == MemberState::Adding
            || (self.kind == MemberKind::Controller
                && self.address.is_none()
                && self.state == MemberState::Voter)
    }

    /// What node status shows of it.
    pub fn status(&self, id: NodeId) -> MemberStatus {
        MemberStatus {
            id,
            kind: self.kind,
            state: self.state,
            address: self.address,
            since: self.since,
        }
    }
}

/// The stored form of a [`Record`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordValue {
    version: u32,
    node: Name,
    kind: MemberKind,
    state: MemberState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<SocketAddr>,
    spki_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    since: OffsetDateTime,
    /// Absent until the keys were given (a record without it is stored as before).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    keys_sent: Option<OffsetDateTime>,
}

/// The stored form of the counter.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NextIdValue {
    version: u32,
    next: NodeId,
}

/// A value that is not one this version reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a member record or the Raft id counter is not in a form this version reads")]
pub struct FormatError;

/// Whether `s` is a SHA-256 in lowercase hex.
fn sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn encode(r: &Record) -> Result<Vec<u8>, FormatError> {
    if !sha256_hex(&r.spki_sha256) {
        return Err(FormatError);
    }
    serde_json::to_vec(&RecordValue {
        version: VERSION,
        node: r.node.clone(),
        kind: r.kind,
        state: r.state,
        address: r.address,
        spki_sha256: r.spki_sha256.clone(),
        since: r.since,
        keys_sent: r.keys_sent,
    })
    .map_err(|_| FormatError)
}

pub fn decode(value: &[u8]) -> Result<Record, FormatError> {
    let v: RecordValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    if v.version != VERSION || !sha256_hex(&v.spki_sha256) {
        return Err(FormatError);
    }
    Ok(Record {
        node: v.node,
        kind: v.kind,
        state: v.state,
        address: v.address,
        spki_sha256: v.spki_sha256,
        since: v.since,
        keys_sent: v.keys_sent,
    })
}

pub fn encode_next_id(next: NodeId) -> Result<Vec<u8>, FormatError> {
    serde_json::to_vec(&NextIdValue {
        version: VERSION,
        next,
    })
    .map_err(|_| FormatError)
}

pub fn decode_next_id(value: &[u8]) -> Result<NodeId, FormatError> {
    let v: NextIdValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    // Id 0 is never a member's (openraft's ids start at 1 here, `FIRST_ID`).
    (v.version == VERSION && v.next > FIRST_ID)
        .then_some(v.next)
        .ok_or(FormatError)
}

#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    /// The node already has a record that is not removed.
    #[error("node {node} is already member {id}")]
    AlreadyMember { node: Name, id: NodeId },
    /// No counter: the store was made by a version that kept no member records.
    #[error(
        "the store has no Raft id counter (made by a version without member records): no member can be added"
    )]
    NoCounter,
    #[error("member {0} has no record")]
    NoRecord(NodeId),
    /// A removed record never changes again.
    #[error("member {0} is removed")]
    Removed(NodeId),
    /// The record is not in the state the change was made from.
    #[error("member {id} is {state:?}")]
    State { id: NodeId, state: MemberState },
    /// A value this version does not read: nothing is decided from it.
    #[error("member record {key} cannot be read: {error}")]
    Format { key: String, error: FormatError },
    /// More than one record of a node is not removed: rule 3 was broken by something else than
    /// this crate. Nothing is decided for that node.
    #[error("node {0} has more than one member record that is not removed")]
    Duplicate(Name),
    /// Other writers kept changing the records.
    #[error("the member records kept changing: try again")]
    Contended,
    /// The member's peer address cannot change in its state ([`Record::address_may_change`]).
    #[error(
        "the peer address of member {id} cannot change: it is {state:?}, and an address is \
         corrected only while the member is adding (or set once on a controller that has none)"
    )]
    AddressFixed { id: NodeId, state: MemberState },
    /// An address other members cannot reach ([`torngat_api::node::peer_address`]).
    #[error("a peer address must be one that other members can reach")]
    BadAddress,
    /// A restored store whose members are not one controller, member 1, of the restored node.
    #[error("the backup's members cannot be restored by this version: {0}")]
    Restore(String),
    /// The node has no record that is not removed.
    #[error("node {0} is not a member of the store")]
    NotMember(Name),
    /// A controller's membership is not renewed here.
    #[error("member {0} is a controller: only a standby controller's membership is renewed")]
    Controller(NodeId),
    /// The keys were given to this record already ([`mark_keys_sent`]).
    #[error("the keys were given to member {0} already: they are given once per member record")]
    KeysSent(NodeId),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The counter and every record, from one view of the store.
#[derive(Debug, Clone, Default)]
pub struct Members {
    /// The counter's value and its revision (or why it does not decode); `None` if there is none.
    next: Option<Result<(NodeId, u64), FormatError>>,
    /// Each record's id, revision and content (or why it does not decode), in id order.
    records: Vec<(NodeId, u64, Result<Record, FormatError>)>,
}

impl Members {
    /// The members in `rows` (what a read of [`raft_prefix`] gives). Rows of other keys are left
    /// out.
    pub fn from_rows(rows: impl IntoIterator<Item = (Key, Versioned)>) -> Self {
        let mut m = Members::default();
        let Ok(counter) = next_id_key() else {
            return m;
        };
        for (k, v) in rows {
            if k == counter {
                m.next = Some(decode_next_id(&v.value).map(|n| (n, v.revision)));
            } else if let Some(id) = id_of(&k) {
                m.records.push((id, v.revision, decode(&v.value)));
            }
        }
        m.records.sort_by_key(|(id, _, _)| *id);
        m
    }

    /// Every record that decodes, removed ones included, with its id.
    pub fn records(&self) -> impl Iterator<Item = (NodeId, &Record)> {
        self.records
            .iter()
            .filter_map(|(id, _, r)| r.as_ref().ok().map(|r| (*id, r)))
    }

    /// The ids of the records that do not decode.
    pub fn unreadable(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.records
            .iter()
            .filter(|(_, _, r)| r.is_err())
            .map(|(id, _, _)| *id)
    }

    /// The record of `node` that is not removed, with its id and revision; `None` if it has none.
    /// An error when that cannot be told: a record does not decode (it could be that node's), or
    /// the node has more than one.
    pub fn current(&self, node: &Name) -> Result<Option<(NodeId, u64, &Record)>, MemberError> {
        let mut found = None;
        for (id, rev, r) in &self.records {
            match r {
                Err(e) => return Err(format_error(record_key(*id)?.as_str())(*e)),
                Ok(r) if &r.node == node && r.is_current() => {
                    if found.is_some() {
                        return Err(MemberError::Duplicate(node.clone()));
                    }
                    found = Some((*id, *rev, r));
                }
                Ok(_) => {}
            }
        }
        Ok(found)
    }

    /// The counter (the next id) and its revision: an error without one, or when it does not
    /// decode (no member can be made then).
    pub fn counter(&self) -> Result<(NodeId, u64), MemberError> {
        self.next
            .ok_or(MemberError::NoCounter)?
            .map_err(format_error(next_id_key()?.as_str()))
    }

    /// Whether a restore of `node` can take these members ([`restore_first`]'s rules): `None` when
    /// there are none (no counter, no record), else member 1's revision and record. Run on a
    /// backup's rows before a restore writes anything, and again on the restored store.
    pub fn restorable(&self, node: &Name) -> Result<Option<(u64, &Record)>, MemberError> {
        if self.next.is_none() {
            return if self.records.is_empty() {
                Ok(None)
            } else {
                Err(MemberError::Restore(
                    "it has member records but no Raft id counter".into(),
                ))
            };
        }
        self.counter()?;
        if let Some(id) = self.unreadable().next() {
            return Err(format_error(record_key(id)?.as_str())(FormatError));
        }
        let controllers: Vec<_> = self
            .records
            .iter()
            .filter_map(|(id, rev, r)| r.as_ref().ok().map(|r| (*id, *rev, r)))
            .filter(|(_, _, r)| r.is_current() && r.kind == MemberKind::Controller)
            .collect();
        // Controller members that never voted (`adding`, `learner`, `ready`, or being removed)
        // are ended by the restore, as standbys are; a second voter is not restored here.
        let voters: Vec<NodeId> = controllers
            .iter()
            .filter(|(_, _, r)| r.state == MemberState::Voter)
            .map(|(id, _, _)| *id)
            .collect();
        if voters.iter().any(|id| *id != FIRST_ID) {
            return Err(MemberError::Restore(format!(
                "its voting controllers that are not removed are members {voters:?}: a restore of \
                 several voting controllers comes in a later version"
            )));
        }
        let Some(&(FIRST_ID, rev, first)) = controllers.iter().find(|(id, _, _)| *id == FIRST_ID)
        else {
            let ids: Vec<_> = controllers.iter().map(|(id, _, _)| *id).collect();
            return Err(MemberError::Restore(format!(
                "its controllers that are not removed are members {ids:?}, not member {FIRST_ID} \
                 alone"
            )));
        };
        if &first.node != node {
            return Err(MemberError::Restore(format!(
                "member {FIRST_ID} is node {}, not the restored node {node}",
                first.node
            )));
        }
        // Only a voter: one being removed (or not yet added) is not the cluster's controller.
        if first.state != MemberState::Voter {
            return Err(MemberError::Restore(format!(
                "member {FIRST_ID} is {:?}, not a voter",
                first.state
            )));
        }
        // One record that is not removed per node, as every decision here assumes.
        let mut nodes = std::collections::BTreeSet::new();
        for (_, r) in self.records() {
            if r.is_current() && !nodes.insert(&r.node) {
                return Err(MemberError::Duplicate(r.node.clone()));
            }
        }
        Ok(Some((rev, first)))
    }

    /// Whether every node of `keep` is a standby of these members ([`restore_first`]'s rule): a
    /// name that is not is refused, before a restore writes anything.
    pub fn keepable(&self, keep: &BTreeSet<Name>) -> Result<(), MemberError> {
        let standbys: BTreeSet<Name> = self.standbys().into_iter().map(|(_, r)| r.node).collect();
        match keep.iter().find(|n| !standbys.contains(n)) {
            Some(n) => Err(MemberError::Restore(format!(
                "node {n}, named to be kept, is not a standby controller of the backup (one \
                 `adding`, `learner` or `ready`; a controller member is never kept)"
            ))),
            None => Ok(()),
        }
    }

    /// The non-voting records whose node holds the role (`adding`, `learner`, `ready`: not
    /// removed, not being removed), with their id: the standbys of a backup.
    pub fn standbys(&self) -> Vec<(NodeId, Record)> {
        self.never_voted(MemberKind::NonVoting)
    }

    /// The controller records other than member 1 that never voted (`adding`, `learner`,
    /// `ready`), with their id: the controller members of a backup, which a restore ends.
    pub fn controller_members(&self) -> Vec<(NodeId, Record)> {
        self.never_voted(MemberKind::Controller)
            .into_iter()
            .filter(|(id, _)| *id != FIRST_ID)
            .collect()
    }

    /// The records of `kind` that are `adding`, `learner` or `ready`, with their id.
    fn never_voted(&self, kind: MemberKind) -> Vec<(NodeId, Record)> {
        self.records()
            .filter(|(_, r)| {
                r.kind == kind
                    && matches!(
                        r.state,
                        MemberState::Adding | MemberState::Learner | MemberState::Ready
                    )
            })
            .map(|(id, r)| (id, r.clone()))
            .collect()
    }

    /// The highest id that has a record.
    fn highest(&self) -> Option<NodeId> {
        self.records.last().map(|(id, _, _)| *id)
    }
}

/// A [`MemberError::Format`] about `key` (or what is being written).
fn format_error(key: &str) -> impl FnOnce(FormatError) -> MemberError + '_ {
    move |error| MemberError::Format {
        key: key.to_owned(),
        error,
    }
}

/// The counter and every record, by a linearizable read (one view).
pub async fn read(store: &Store) -> Result<Members, MemberError> {
    let (rows, _) = store.read_prefixes(&[raft_prefix()?]).await?;
    Ok(Members::from_rows(rows))
}

/// What a new member is made with.
#[derive(Debug, Clone)]
pub struct NewMember {
    pub node: Name,
    pub kind: MemberKind,
    pub address: Option<SocketAddr>,
    /// The node's recorded key (its identity's `spki_sha256`).
    pub spki_sha256: String,
}

/// Writes the first member's record (id [`FIRST_ID`], a controller voter) and the counter after
/// it, for a store that has neither (`torngatd init`, `restore` of a store made before records
/// existed). The record first: the counter never goes past an id without its record (rule 2).
pub async fn init_first(
    store: &Store,
    first: NewMember,
    now: OffsetDateTime,
) -> Result<(), MemberError> {
    let record = Record {
        node: first.node,
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: first.address,
        spki_sha256: first.spki_sha256,
        since: now,
        keys_sent: None,
    };
    let value = encode(&record).map_err(format_error("new record"))?;
    store
        .put(record_key(FIRST_ID)?, value, Precondition::Absent)
        .await?;
    let next = encode_next_id(FIRST_ID + 1).map_err(format_error("counter"))?;
    store
        .put(next_id_key()?, next, Precondition::Absent)
        .await?;
    Ok(())
}

/// Makes `new` a member in state [`MemberState::Adding`] with a new Raft id, unless its node
/// already has a record that is not removed ([`MemberError::AlreadyMember`], whatever its kind:
/// the caller decides whether that one will do). The id.
pub async fn create(
    store: &Store,
    new: &NewMember,
    now: OffsetDateTime,
) -> Result<NodeId, MemberError> {
    let record = Record {
        node: new.node.clone(),
        kind: new.kind,
        state: MemberState::Adding,
        address: new.address,
        spki_sha256: new.spki_sha256.clone(),
        since: now,
        keys_sent: None,
    };
    let value = encode(&record).map_err(format_error("new record"))?;
    for _ in 0..ATTEMPTS {
        let members = read(store).await?;
        if let Some((id, _, _)) = members.current(&new.node)? {
            return Err(MemberError::AlreadyMember {
                node: new.node.clone(),
                id,
            });
        }
        let (next, rev) = members.counter()?;
        // A record at or past the counter: its creator stopped before raising the counter (or is
        // about to). Raise it past that record, then read again.
        if let Some(high) = members.highest().filter(|h| *h >= next) {
            raise(store, rev, high + 1).await?;
            continue;
        }
        match store
            .put(record_key(next)?, value.clone(), Precondition::Absent)
            .await
        {
            Ok(_) => {
                // Another writer may have raised it already: either way it is past `next` now
                // or will be at the next creator's repair.
                raise(store, rev, next + 1).await?;
                return Ok(next);
            }
            // Another creator took this id first.
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// Raises the counter from the revision read to `to`; a counter changed since is left as it is
/// (whoever changed it raised it).
async fn raise(store: &Store, rev: u64, to: NodeId) -> Result<(), MemberError> {
    let value = encode_next_id(to).map_err(format_error("counter"))?;
    match store
        .put(next_id_key()?, value, Precondition::Revision(rev))
        .await
    {
        Ok(_) | Err(StoreError::PreconditionFailed { .. }) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Moves member `id` from one of `from` to `to`, with a compare-and-swap on the record read. A
/// removed record is never changed ([`MemberError::Removed`]); a record in no state of `from` is
/// left as it is ([`MemberError::State`]). Returns the record as written.
pub async fn set_state(
    store: &Store,
    id: NodeId,
    from: &[MemberState],
    to: MemberState,
    now: OffsetDateTime,
) -> Result<Record, MemberError> {
    change_state(store, id, None, from, to, now).await
}

/// [`set_state`] for a record of `kind` only: one whose kind changed since it was read (a standby
/// made a controller, [`make_controller`]) is left as it is ([`MemberError::State`]), in the same
/// compare-and-swap.
pub async fn set_state_of(
    store: &Store,
    id: NodeId,
    kind: MemberKind,
    from: &[MemberState],
    to: MemberState,
    now: OffsetDateTime,
) -> Result<Record, MemberError> {
    change_state(store, id, Some(kind), from, to, now).await
}

async fn change_state(
    store: &Store,
    id: NodeId,
    kind: Option<MemberKind>,
    from: &[MemberState],
    to: MemberState,
    now: OffsetDateTime,
) -> Result<Record, MemberError> {
    let key = record_key(id)?;
    for _ in 0..ATTEMPTS {
        let v = store.get(&key).await?.ok_or(MemberError::NoRecord(id))?;
        let mut r = decode(&v.value).map_err(format_error(key.as_str()))?;
        if !r.is_current() {
            return Err(MemberError::Removed(id));
        }
        if !from.contains(&r.state) || kind.is_some_and(|k| k != r.kind) {
            return Err(MemberError::State { id, state: r.state });
        }
        r.state = to;
        r.since = now;
        let value = encode(&r).map_err(format_error(key.as_str()))?;
        match store
            .put(key.clone(), value, Precondition::Revision(v.revision))
            .await
        {
            Ok(_) => return Ok(r),
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// Turns standby `id` into a controller member (the role `standby-controller` replaced by
/// `controller`): the same record and Raft id, kind [`MemberKind::Controller`], by compare-and-swap
/// on the record read, only while it is a non-voting `learner` or `ready` (it holds a copy and
/// never voted). Its state becomes `learner`: a controller member is `ready` only once it holds the
/// keys a leader needs, which a standby never had. Refused for a record of another kind or state
/// ([`MemberError::State`]) and for a removed one. The record as written.
pub async fn make_controller(
    store: &Store,
    id: NodeId,
    now: OffsetDateTime,
) -> Result<Record, MemberError> {
    let key = record_key(id)?;
    for _ in 0..ATTEMPTS {
        let v = store.get(&key).await?.ok_or(MemberError::NoRecord(id))?;
        let mut r = decode(&v.value).map_err(format_error(key.as_str()))?;
        if !r.is_current() {
            return Err(MemberError::Removed(id));
        }
        if r.kind != MemberKind::NonVoting
            || !matches!(r.state, MemberState::Learner | MemberState::Ready)
        {
            return Err(MemberError::State { id, state: r.state });
        }
        r.kind = MemberKind::Controller;
        r.state = MemberState::Learner;
        r.since = now;
        let value = encode(&r).map_err(format_error(key.as_str()))?;
        match store
            .put(key.clone(), value, Precondition::Revision(v.revision))
            .await
        {
            Ok(_) => return Ok(r),
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// Marks controller member `id` as given the keys a leader needs (`keys_sent`, `now`), by
/// compare-and-swap on the record read, before they are sent: only a controller's record that is
/// a `learner` and was never given them ([`MemberError::KeysSent`]; another kind or state:
/// [`MemberError::State`]; removed: [`MemberError::Removed`]). So the keys are given at most once
/// per record, also by two leaders at once: of two marks from one revision, one is refused. The
/// record as written.
pub async fn mark_keys_sent(
    store: &Store,
    id: NodeId,
    now: OffsetDateTime,
) -> Result<Record, MemberError> {
    let key = record_key(id)?;
    let v = store.get(&key).await?.ok_or(MemberError::NoRecord(id))?;
    let mut r = decode(&v.value).map_err(format_error(key.as_str()))?;
    if !r.is_current() {
        return Err(MemberError::Removed(id));
    }
    if r.kind != MemberKind::Controller || r.state != MemberState::Learner {
        return Err(MemberError::State { id, state: r.state });
    }
    if r.keys_sent.is_some() {
        return Err(MemberError::KeysSent(id));
    }
    r.keys_sent = Some(now);
    let value = encode(&r).map_err(format_error(key.as_str()))?;
    store
        .put(key, value, Precondition::Revision(v.revision))
        .await?;
    Ok(r)
}

/// What [`restore_first`] made of the backup's members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The address of the restored member 1, if it has one.
    pub address: Option<SocketAddr>,
    /// The backup's standbys, in id order: each was ended (`removed`).
    pub standbys: Vec<RestoredStandby>,
    /// The backup's controller members that never voted, in id order: each was ended (`removed`).
    /// None is kept: its copy of the store and the keys it may hold are of the old cluster.
    pub controllers: Vec<RestoredController>,
    /// The backup's controller members that were being removed (`removing`), left as they are
    /// (the reconciler ends them): their nodes too hold a copy of the old cluster.
    pub removing_controllers: Vec<RestoredController>,
}

/// A controller member of the backup that never voted, ended by a restore ([`restore_first`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredController {
    pub node: Name,
    /// Its id in the backup (its record now `removed`).
    pub old: NodeId,
}

/// A standby of the backup, ended by a restore ([`restore_first`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredStandby {
    pub node: Name,
    /// Its id in the backup (its record now `removed`).
    pub old: NodeId,
    /// Whether the operator named it to be kept: its node keeps the role, and the running
    /// leader's reconciler makes it a member again (a new id) once it passes the role's checks.
    pub kept: bool,
}

/// After `torngatd restore` has written a backup's keys into a new store: makes member
/// [`FIRST_ID`] the restored controller, `node`, with the key the restore enrolled it with
/// (`spki_sha256`, a new one), so that its member certificates are for that key.
///
/// - A backup without a counter (made before member records existed) and without records: the
///   counter and member 1 are made as `init` makes them, at `address` if one is given.
/// - A backup whose only controller that is not removed is member 1 of `node`, a voter: that
///   record gets the new key and a new `since`, by compare-and-swap, and `address` if one is given
///   (the restored machine's), else it keeps the backup's. Each standby of the backup (a
///   non-voting record `adding`, `learner` or `ready`) is ended (`removed`, by compare-and-swap):
///   the restored cluster has a new cluster uid and a Raft group of member 1 alone, and those
///   nodes hold Raft state of the old one. So is each controller member that never voted (a
///   controller record other than member 1, `adding`, `learner` or `ready`), never kept: its copy
///   and the keys it may hold are of the old cluster, and the caller takes the role `controller`
///   away from its node. Restore makes no member: the caller keeps the role
///   `standby-controller` only on the nodes named in `keep` and takes it away from every other
///   node, and the running leader's reconciler makes a kept one a member again (a new id) under
///   the role's checks, once it passes them; the node joins it once it has cleared its old copy
///   (`torngatd member reset`). A name in `keep` that is not a standby of the backup is refused
///   before anything is written ([`Members::keepable`]). A record already `removing` is left as it
///   is (the reconciler ends it). Removed records and the counter stay as the backup has them: no
///   id is taken again, no record deleted.
/// - Anything else (records without a counter, a record that cannot be read, member 1 not a voter
///   or of another node, another voting controller, two current records of one node) is refused,
///   and
///   nothing is written: making the restored controller a new member and the old ones removed
///   comes with the restore of several controllers.
pub async fn restore_first(
    store: &Store,
    node: &Name,
    spki_sha256: &str,
    address: Option<SocketAddr>,
    keep: &BTreeSet<Name>,
    now: OffsetDateTime,
) -> Result<Restored, MemberError> {
    let members = read(store).await?;
    let restorable = members.restorable(node)?;
    members.keepable(keep)?;
    let Some((rev, first)) = restorable else {
        let first = NewMember {
            node: node.clone(),
            kind: MemberKind::Controller,
            address,
            spki_sha256: spki_sha256.into(),
        };
        init_first(store, first, now).await?;
        return Ok(Restored {
            address,
            standbys: Vec::new(),
            controllers: Vec::new(),
            removing_controllers: Vec::new(),
        });
    };
    let record = Record {
        spki_sha256: spki_sha256.into(),
        address: address.or(first.address),
        since: now,
        ..first.clone()
    };
    let key = record_key(FIRST_ID)?;
    let value = encode(&record).map_err(format_error(key.as_str()))?;
    store.put(key, value, Precondition::Revision(rev)).await?;
    let mut standbys = Vec::new();
    for (id, r) in members.standbys() {
        set_state(store, id, &[r.state], MemberState::Removed, now).await?;
        let kept = keep.contains(&r.node);
        standbys.push(RestoredStandby {
            node: r.node,
            old: id,
            kept,
        });
    }
    let mut controllers = Vec::new();
    for (id, r) in members.controller_members() {
        set_state(store, id, &[r.state], MemberState::Removed, now).await?;
        controllers.push(RestoredController {
            node: r.node,
            old: id,
        });
    }
    let removing_controllers = members
        .records()
        .filter(|(id, r)| {
            *id != FIRST_ID && r.kind == MemberKind::Controller && r.state == MemberState::Removing
        })
        .map(|(id, r)| RestoredController {
            node: r.node.clone(),
            old: id,
        })
        .collect();
    Ok(Restored {
        address: record.address,
        standbys,
        controllers,
        removing_controllers,
    })
}

/// `torngat member renew`: marks `node`'s non-voting record `removing` (compare-and-swap from the
/// state read), so that the reconciler takes it out of Raft and marks it `removed`; then, as the
/// node still holds the role, the reconciler makes it a new member (a new id), and the node, told
/// of a later membership of its cluster, wipes its copy and joins under that id. Refused for a
/// node with no record that is not removed ([`MemberError::NotMember`]), a controller
/// ([`MemberError::Controller`]), and a record already `removing` ([`MemberError::State`]). The
/// record's id and the record as written. Whether the node holds the role is the caller's check.
pub async fn renew(
    store: &Store,
    node: &Name,
    now: OffsetDateTime,
) -> Result<(NodeId, Record), MemberError> {
    let members = read(store).await?;
    let Some((id, _, r)) = members.current(node)? else {
        return Err(MemberError::NotMember(node.clone()));
    };
    if r.kind != MemberKind::NonVoting {
        return Err(MemberError::Controller(id));
    }
    if r.state == MemberState::Removing {
        return Err(MemberError::State { id, state: r.state });
    }
    let r = set_state_of(
        store,
        id,
        MemberKind::NonVoting,
        &[r.state],
        MemberState::Removing,
        now,
    )
    .await?;
    Ok((id, r))
}

/// Sets member `id`'s peer address to `address`, by compare-and-swap on the record read: while
/// the record is `adding` (a correction before the member is in Raft's group), or once on a
/// controller record that has none (the first member made without one). Refused otherwise
/// ([`MemberError::AddressFixed`]), and for an address other members cannot reach. The record as
/// written.
pub async fn set_address(
    store: &Store,
    id: NodeId,
    address: SocketAddr,
) -> Result<Record, MemberError> {
    if !torngat_api::node::peer_address(address) {
        return Err(MemberError::BadAddress);
    }
    let key = record_key(id)?;
    for _ in 0..ATTEMPTS {
        let v = store.get(&key).await?.ok_or(MemberError::NoRecord(id))?;
        let mut r = decode(&v.value).map_err(format_error(key.as_str()))?;
        if !r.is_current() {
            return Err(MemberError::Removed(id));
        }
        if !r.address_may_change() {
            return Err(MemberError::AddressFixed { id, state: r.state });
        }
        r.address = Some(address);
        let value = encode(&r).map_err(format_error(key.as_str()))?;
        match store
            .put(key.clone(), value, Precondition::Revision(v.revision))
            .await
        {
            Ok(_) => return Ok(r),
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

#[cfg(test)]
mod tests;

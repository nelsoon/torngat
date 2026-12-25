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
//! - `platform/raft/first`: the Raft id of the cluster's first controller ([`first_key`]): the one
//!   `torngatd init` made, or the one a restore made. Kept and written as before; since nodes
//!   follow the leader, nothing decides from it (a store that does not record it, written before
//!   it was, is not supported).
//! - `platform/raft/recovery`: the record of the last recovery of a controller after its cluster
//!   lost its majority ([`recovery::Recovery`], written by `torngatd recover-store`). Not a member
//!   record: [`Members`] does not read it.
//! - `platform/raft/peerkeys/<id>`: the peer key pinned for member `<id>` ([`peerkeys`]), written
//!   once. [`Members`] reads it with the records ([`Members::pin`]).
//! - `platform/raft/cleared/<id>`: the cleared mark of member `<id>` ([`cleared`], role removal
//!   RR-1), written once: the cluster stopped waiting for that member's node to finish removing
//!   that membership. [`Members`] reads it with the records ([`Members::cleared`]). The leader's
//!   removal pass writes it (`torngat_controller::removals`), and `restore` for each record of the
//!   backup that has none.
//!
//! Outside `platform/raft`, `platform/roleremovals/<node>/<role>` is the removal record of a role
//! without a member record ([`removal`]); [`Members`] does not read it. Nothing writes one yet.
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
//! (apart from `torngatd restore` and `torngatd recover-store`, offline: [`restore`],
//! [`recovery::recover`]).

#![forbid(unsafe_code)]

pub mod admit;
mod author;
pub mod cleared;
pub mod leader;
pub mod level;
pub mod peerkeys;
pub mod proved;
pub mod recovery;
pub mod removal;

pub use author::{Author, Person};
pub use peerkeys::{pin, pin_key, pins_prefix};

use std::collections::BTreeSet;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState, MemberStatus};
use torngat_store::{
    Condition, Key, KeyError, Kv, NodeId, Precondition, Prefix, Store, StoreError, Versioned,
};

use crate::proved::PutError;

/// The format version of both values.
pub const VERSION: u32 = 1;

/// The Raft id of the cluster's first member, the controller `torngatd init` makes. A restore
/// makes the restored controller a member under a new id: which controller is the first one is
/// stored ([`first_key`]), never taken from this number.
pub const FIRST_ID: NodeId = 1;

/// The port of a controller's control endpoint, which nodes dial (owner's decision 3 a: every
/// controller listens there, at the IP address of its member record's peer address).
pub const CONTROL_PORT: u16 = torngat_api::node::ControllerList::CONTROL_PORT;

/// The port of a controller's API on the network, at the same IP address (decision 3 a).
pub const API_PORT: u16 = 8443;

/// The port of the operators' side of the API on the network (`/v1/platform/...`), at the same IP
/// address (#571, owner's decision Q573 a): a listener of its own on every member, under a name of
/// its own (`platform.torngat`).
pub const PLATFORM_PORT: u16 = 8444;

/// The port of a controller's join endpoint, which joining nodes and renewals dial, at the same IP
/// address (decision 3 a, PR 8b): a controller that does not lead passes a join connection on to
/// the leader's ([`leader::Known::join`]).
pub const JOIN_PORT: u16 = 7444;

/// The control endpoint of the controller whose peer listener is `peer`: the same IP address at
/// `port` ([`CONTROL_PORT`] outside tests).
pub fn control_address(peer: SocketAddr, port: u16) -> SocketAddr {
    SocketAddr::new(peer.ip(), port)
}

/// The API of the controller whose peer listener is `peer`: the same IP address at `port`
/// ([`API_PORT`], or [`PLATFORM_PORT`] for the operators' side, outside tests).
pub fn api_address(peer: SocketAddr, port: u16) -> SocketAddr {
    SocketAddr::new(peer.ip(), port)
}

/// The join endpoint of the controller whose peer listener is `peer`: the same IP address at
/// `port` ([`JOIN_PORT`] outside tests).
pub fn join_address(peer: SocketAddr, port: u16) -> SocketAddr {
    SocketAddr::new(peer.ip(), port)
}

/// Attempts of a write that other writers keep from happening (compare-and-swap conflicts).
const ATTEMPTS: usize = 16;

/// A member is in reach when it acknowledged the leader within this long (the leader's own Raft
/// metrics): what a voter change counts on.
pub const CONTACT: std::time::Duration = std::time::Duration::from_secs(5);

/// Why a voter is not taken out of the voters now ([`voter_removal`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VoterRemoval {
    /// The only voter: a store without a voter has no leader.
    #[error("member {0} is the store's only voter: the last voter is never removed")]
    Last(NodeId),
    /// The voters that would remain could not form their majority with those in reach now.
    #[error(
        "of the {remaining} voters that would remain, only {reachable} are in reach now: they \
         could not form a majority (bring the others back first)"
    )]
    NoMajority { remaining: usize, reachable: usize },
}

/// Whether voter `id` may be taken out of `voters` now: refused when no voter would remain, and
/// when the voters that would remain and are in reach (`in_reach`, the leader's view) are not a
/// majority of them. Any voter, the cluster's first controller included (nodes follow the
/// leader). A voter that does not answer is removed when the others can.
pub fn voter_removal(
    voters: &BTreeSet<NodeId>,
    in_reach: impl Fn(NodeId) -> bool,
    id: NodeId,
) -> Result<(), VoterRemoval> {
    let remaining: Vec<NodeId> = voters.iter().copied().filter(|v| *v != id).collect();
    if remaining.is_empty() {
        return Err(VoterRemoval::Last(id));
    }
    let reachable = remaining.iter().filter(|v| in_reach(**v)).count();
    if reachable * 2 > remaining.len() {
        Ok(())
    } else {
        Err(VoterRemoval::NoMajority {
            remaining: remaining.len(),
            reachable,
        })
    }
}

/// The counter: `platform/raft/nextid`.
pub fn next_id_key() -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "nextid"])
}

/// The record of member `id`: `platform/raft/members/<id>`.
pub fn record_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "members", &id.to_string()])
}

/// The Raft id of the cluster's first controller: `platform/raft/first` ([`encode_first`]).
pub fn first_key() -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "first"])
}

/// Every record, removed ones included.
pub fn records_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft", "members"])
}

/// The counter, every record and the first controller's id: what one view of the members reads.
pub fn raft_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft"])
}

/// The Raft id in a record's key, if `key` is one.
pub fn id_of(key: &Key) -> Option<NodeId> {
    decimal_id(key.as_str().strip_prefix("platform/raft/members/")?)
}

/// A Raft id written in decimal, as `record_key` and `pin_key` write it: no sign, no leading zero,
/// no other text.
fn decimal_id(rest: &str) -> Option<NodeId> {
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
    /// Its peer listener. `None` only in a record of an earlier release (`torngatd init` without
    /// an address; this release requires one, Q159): such a member takes no part in the peer
    /// transport.
    pub address: Option<SocketAddr>,
    /// SHA-256 (lowercase hex) of the public key recorded for the node when the record was made
    /// (its identity's `spki_sha256`): the key of the node's identity, which the control
    /// connection that asks for its member certificates must authenticate with. Not its peer key:
    /// that one is pinned apart ([`peerkeys`], [`Members::pin`]).
    pub spki_sha256: String,
    /// When it entered `state`.
    pub since: OffsetDateTime,
    /// When the cluster CA's key and the platform key were given to it (a controller member, by
    /// `Cluster.TakeControllerKeys` on its peer connection), written before they are sent: they are
    /// given once per record.
    /// `None`: never.
    pub keys_sent: Option<OffsetDateTime>,
}

impl Record {
    /// Not [`MemberState::Removed`].
    pub fn is_current(&self) -> bool {
        self.state != MemberState::Removed
    }

    /// Whether its peer address may be set now ([`set_address`]): only while it is `adding`.
    pub fn address_may_change(&self) -> bool {
        self.state == MemberState::Adding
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

/// The stored form of the first controller's id.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstValue {
    version: u32,
    id: NodeId,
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

/// The stored form of the first controller's id.
pub fn encode_first(id: NodeId) -> Result<Vec<u8>, FormatError> {
    serde_json::to_vec(&FirstValue {
        version: VERSION,
        id,
    })
    .map_err(|_| FormatError)
}

pub fn decode_first(value: &[u8]) -> Result<NodeId, FormatError> {
    let v: FirstValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    (v.version == VERSION && v.id >= FIRST_ID)
        .then_some(v.id)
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
    /// What the request for the change was decided from ([`proved`]) changed: the write that rested
    /// on it was not made.
    #[error("what the request was decided from changed")]
    ProofMoved,
    /// The member's peer address cannot change in its state ([`Record::address_may_change`]).
    #[error(
        "the peer address of member {id} cannot change: it is {state:?}, and an address is \
         corrected only while the member is adding"
    )]
    AddressFixed { id: NodeId, state: MemberState },
    /// An address other members cannot reach ([`torngat_api::node::peer_address`]).
    #[error("a peer address must be one that other members can reach")]
    BadAddress,
    /// A restore that would make the restored controller without a peer address
    /// ([`Restorable::peer_address`]).
    #[error(
        "the restored controller needs a peer address, and the backup has none for it: give \
         one with --peer-address (one of this machine's own addresses, which other members can \
         reach)"
    )]
    NoPeerAddress,
    /// A backup whose members a restore cannot take.
    #[error("the backup's members cannot be restored by this version: {0}")]
    Restore(String),
    /// A store whose members a recovery cannot take ([`recovery::recover`]).
    #[error("the store's members cannot be recovered: {0}")]
    Recover(String),
    /// The node has no record that is not removed.
    #[error("node {0} is not a member of the store")]
    NotMember(Name),
    /// A controller's membership is not renewed here.
    #[error("member {0} is a controller: only a standby controller's membership is renewed")]
    Controller(NodeId),
    /// The keys were given to this record already ([`mark_keys_sent`]).
    #[error("the keys were given to member {0} already: they are given once per member record")]
    KeysSent(NodeId),
    /// Another key is pinned for this member ([`peerkeys::pin`]).
    #[error("member {0} has another peer key pinned: a certificate is only ever for that one")]
    OtherKey(NodeId),
    /// A removal record does not change that way ([`removal::change`]).
    #[error(transparent)]
    Removal(#[from] removal::NotAStep),
    /// A cleared mark or a removal record in a form this version does not read (nothing is decided
    /// from it, and nothing is written over it) or does not write.
    #[error("{what} {key} is not in a form this version reads or writes")]
    BadForm { what: Form, key: String },
    /// A cleared mark is not written for that record ([`cleared::mark`]): only for one removed,
    /// or one being removed when a restore writes it.
    #[error(
        "member {id} is {state:?}: a cleared mark is written only for a removed member record (or \
         one being removed, by a restore)"
    )]
    NotEnded { id: NodeId, state: MemberState },
    /// A removed record of the node has no cleared mark: no new member is made for it ([`create`],
    /// the member gate's first half).
    #[error(
        "node {node} was member {id} of the store and has not reported that membership cleared: \
         no new member is made for it until it has"
    )]
    NotCleared { node: Name, id: NodeId },
    /// An administrator's end of a wait ([`cleared::end_wait`]) names a member record of another
    /// node.
    #[error("member {id} is not a membership of node {node}")]
    OtherNode { node: Name, id: NodeId },
    /// An administrator's force ([`cleared::end_wait`]) names a member record of another kind than
    /// the role it forces.
    #[error("member {id} is a {kind} membership, not one of the role {role}", kind = kind.name(), role = role.name())]
    OtherRole {
        id: NodeId,
        kind: MemberKind,
        role: torngat_api::node::Role,
    },
    /// An administrator's end of a wait ([`cleared::end_wait`]) for a node that holds a current
    /// membership: nothing of the node is ended beside a live membership (owner's decision Q82 a).
    #[error(
        "node {node} is member {id} of the store now: the wait for an earlier membership of it is \
         not ended while it holds one (it ends when that one does)"
    )]
    StillMember { node: Name, id: NodeId },
    /// An administrator's end of a wait ([`cleared::end_wait`]) while the node's last report is
    /// stamped more than [`cleared::REPORT_AHEAD_LIMIT`] ahead of this controller's clock (owner's
    /// decision Q127 b): a mark dated after it would be far in the future. Nothing is written,
    /// unless `drop_report_time` cleared the time before a registration stamped one far ahead
    /// again: the node is then refused until it reports again, and a retry works.
    #[error(
        "node {node}'s last membership report is stamped {reported}, more than 5 minutes ahead of \
         this controller's clock ({now}): the controllers' clocks disagree. Retry with \
         `--drop-report-time` (API: `drop_report_time`), which clears that time (the node is then \
         made a member only once it has reported again). Correct the clock of the controller that \
         is wrong (NTP) as well; without the flag, restart `torngatd` on the node so that it \
         reports again and retry, or wait until this controller's clock is within 5 minutes of \
         {reported}",
        reported = cleared::rfc3339(*reported),
        now = cleared::rfc3339(*now)
    )]
    ReportAhead {
        node: Name,
        reported: OffsetDateTime,
        now: OffsetDateTime,
    },
    /// The wait for member `id` already ended ([`cleared::end_wait`]): its cleared mark is there,
    /// written by whoever ended it.
    #[error(
        "the wait for member {id} already ended: {how} at {time}",
        how = how.token(),
        time = cleared::rfc3339(*time)
    )]
    AlreadyEnded {
        id: NodeId,
        how: cleared::How,
        time: OffsetDateTime,
    },
    /// A role whose removal has no removal record ([`removal::removal_key`]).
    #[error("the role {0} has no removal record: only compute's removal is recorded")]
    NoRemovalRecord(String),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl MemberError {
    /// Whether this error refuses what was asked by the records' rules: definite, and nothing was
    /// written. An operation of the controller program answers it as a refusal
    /// (`OpError::Member`), the rest as the store's error or one that cannot be read or made
    /// (#144 S2-3c). No catch-all: a new variant is sorted here.
    pub fn is_refusal(&self) -> bool {
        match self {
            Self::AlreadyMember { .. }
            | Self::NoCounter
            | Self::NoRecord(_)
            | Self::Removed(_)
            | Self::State { .. }
            | Self::Contended
            | Self::AddressFixed { .. }
            | Self::BadAddress
            | Self::NotMember(_)
            | Self::Controller(_)
            | Self::KeysSent(_)
            | Self::OtherKey(_)
            | Self::Removal(_)
            | Self::BadForm { .. }
            | Self::NotEnded { .. }
            | Self::NotCleared { .. }
            | Self::OtherNode { .. }
            | Self::OtherRole { .. }
            | Self::StillMember { .. }
            | Self::ReportAhead { .. }
            | Self::AlreadyEnded { .. }
            | Self::NoRemovalRecord(_) => true,
            Self::Format { .. }
            | Self::Duplicate(_)
            | Self::NoPeerAddress
            | Self::Restore(_)
            | Self::Recover(_)
            | Self::Key(_)
            | Self::ProofMoved
            | Self::Store(_) => false,
        }
    }

    /// Whether [`admit::renewable`] says a node cannot be renewed because of this error (the
    /// grant's checks refused it): the refusals that the API answers `FAILED_PRECONDITION`, and
    /// [`MemberError::BadAddress`] (`INVALID_ARGUMENT` there). The other refusals of
    /// [`MemberError::is_refusal`] are steps the grant's checks never meet, passed on as they are
    /// (#144 S2-3c). No catch-all: a new variant is sorted here.
    pub fn renewal_refusal(&self) -> bool {
        match self {
            Self::NoCounter
            | Self::Contended
            | Self::AddressFixed { .. }
            | Self::BadAddress
            | Self::NotMember(_)
            | Self::Controller(_)
            | Self::State { .. }
            | Self::NotCleared { .. }
            | Self::BadForm { .. }
            | Self::NotEnded { .. }
            | Self::OtherNode { .. }
            | Self::OtherRole { .. }
            | Self::StillMember { .. }
            | Self::ReportAhead { .. }
            | Self::AlreadyEnded { .. } => true,
            Self::AlreadyMember { .. }
            | Self::NoRecord(_)
            | Self::Removed(_)
            | Self::KeysSent(_)
            | Self::OtherKey(_)
            | Self::Removal(_)
            | Self::NoRemovalRecord(_)
            | Self::Format { .. }
            | Self::Duplicate(_)
            | Self::NoPeerAddress
            | Self::Restore(_)
            | Self::Recover(_)
            | Self::Key(_)
            | Self::ProofMoved
            | Self::Store(_) => false,
        }
    }
}

/// The counter and every record, from one view of the store.
#[derive(Debug, Clone, Default)]
pub struct Members {
    /// The counter's value and its revision (or why it does not decode); `None` if there is none.
    next: Option<Result<(NodeId, u64), FormatError>>,
    /// Each record's id, revision and content (or why it does not decode), in id order.
    records: Vec<(NodeId, u64, Result<Record, FormatError>)>,
    /// The first controller's id and its revision (or why it does not decode); `None` if there is
    /// none.
    first: Option<Result<(NodeId, u64), FormatError>>,
    /// Each pinned peer key ([`peerkeys`]) by id (or why it does not decode).
    pins: std::collections::BTreeMap<NodeId, Result<String, FormatError>>,
    /// Each cleared mark ([`cleared`]) by id (or why it does not decode).
    marks: std::collections::BTreeMap<NodeId, Result<cleared::Mark, FormatError>>,
}

impl Members {
    /// The members in `rows` (what a read of [`raft_prefix`] gives). Rows of other keys are left
    /// out.
    pub fn from_rows(rows: impl IntoIterator<Item = (Key, Versioned)>) -> Self {
        let mut m = Members::default();
        let (Ok(counter), Ok(first)) = (next_id_key(), first_key()) else {
            return m;
        };
        for (k, v) in rows {
            if k == counter {
                m.next = Some(decode_next_id(&v.value).map(|n| (n, v.revision)));
            } else if k == first {
                m.first = Some(decode_first(&v.value).map(|n| (n, v.revision)));
            } else if let Some(id) = id_of(&k) {
                m.records.push((id, v.revision, decode(&v.value)));
            } else if let Some(id) = peerkeys::pin_id_of(&k) {
                m.pins.insert(id, peerkeys::decode_pin(&v.value));
            } else if let Some(id) = cleared::mark_id_of(&k) {
                m.marks.insert(id, cleared::decode_mark(&v.value));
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

    /// The peer key pinned for member `id` (SHA-256, lowercase hex): `None` when none is pinned,
    /// or the pin does not decode (no key is then taken for that member).
    pub fn pin(&self, id: NodeId) -> Option<&str> {
        self.pins.get(&id)?.as_deref().ok()
    }

    /// Whether a peer key was ever pinned for member `id` ([`peerkeys`]): an error for a pin that
    /// does not decode, which decides nothing (it is neither a pin nor its absence).
    pub fn pinned(&self, id: NodeId) -> Result<bool, MemberError> {
        match self.pins.get(&id) {
            None => Ok(false),
            Some(Ok(_)) => Ok(true),
            Some(Err(e)) => Err(format_error(pin_key(id)?.as_str())(*e)),
        }
    }

    /// The removed records of `node` that have no cleared mark, with their id; an error for a mark
    /// that cannot be read (it decides nothing). The first half of the member gate
    /// ([`admit::gate`], [`create`]).
    pub fn uncleared(&self, node: &Name) -> Result<Vec<(NodeId, &Record)>, MemberError> {
        let mut waiting = Vec::new();
        for (id, r) in self.records() {
            if &r.node == node && !r.is_current() && self.cleared(id)?.is_none() {
                waiting.push((id, r));
            }
        }
        Ok(waiting)
    }

    /// The latest administrator's end of a wait for a removed record of `node` (a mark `forced` or
    /// `forgotten`), with its id; an error for a mark that cannot be read. The member gate believes
    /// a report of that node only if it was stored after it ([`admit::gate`], owner's decisions
    /// Q116 b, Q118 b).
    pub fn ended_by_administrator(
        &self,
        node: &Name,
    ) -> Result<Option<(NodeId, &cleared::Mark)>, MemberError> {
        let mut latest: Option<(NodeId, &cleared::Mark)> = None;
        for (id, r) in self.records() {
            if &r.node != node || r.is_current() {
                continue;
            }
            if let Some(m) = self.cleared(id)?.filter(|m| m.how.by_administrator())
                && latest.is_none_or(|(_, l)| m.time > l.time)
            {
                latest = Some((id, m));
            }
        }
        Ok(latest)
    }

    /// The cleared mark of member `id` ([`cleared`]): `None` when it has none; an error when the
    /// mark does not decode, which decides nothing (neither a mark nor its absence).
    pub fn cleared(&self, id: NodeId) -> Result<Option<&cleared::Mark>, MemberError> {
        match self.marks.get(&id) {
            None => Ok(None),
            Some(Ok(m)) => Ok(Some(m)),
            Some(Err(e)) => Err(bad_form(cleared::WHAT, cleared::mark_key(id)?.as_str())(*e)),
        }
    }

    /// The revision of member `id`'s record (the log index of its last write), if it has one.
    pub fn revision(&self, id: NodeId) -> Option<u64> {
        self.records
            .iter()
            .find(|(i, _, _)| *i == id)
            .map(|(_, rev, _)| *rev)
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

    /// The first controller's id ([`first_key`]): `None` when the store has none (a store made
    /// before it was kept); an error when it does not decode.
    pub fn first(&self) -> Result<Option<NodeId>, MemberError> {
        self.first
            .map(|f| f.map(|(id, _)| id))
            .transpose()
            .map_err(format_error(first_key()?.as_str()))
    }

    /// Whether a restore of `node` can take these members ([`restore`]'s rules), and what it makes:
    /// the restored controller's new id, and the peer address of the node's current record if it
    /// has one. Any number of voters is taken, of any node: a restore ends every membership. Refused
    /// for records without a counter, a record, a cleared mark or a first controller's id that
    /// cannot be read, and two records of one node that are not removed. Run on a backup's rows before a restore
    /// writes anything (its id is the Raft id the restored store is opened with), and again on the
    /// restored store.
    pub fn restorable(&self, node: &Name) -> Result<Restorable, MemberError> {
        if self.next.is_none() {
            // Reachable by design (#264): a backup with no records and no counter.
            return if self.records.is_empty() {
                Ok(Restorable {
                    id: FIRST_ID,
                    address: None,
                    has_members: false,
                })
            } else {
                Err(MemberError::Restore(
                    "it has member records but no Raft id counter".into(),
                ))
            };
        }
        let (next, _) = self.counter()?;
        self.readable()?;
        // A restore writes a mark for each record that has none (role removal): a mark it cannot
        // read is refused here, before anything is written, not after it began.
        for id in self.marks.keys() {
            self.cleared(*id)?;
        }
        // A new id, never one given before: past the counter, and past a record left at or above
        // it by a creator that stopped before raising it.
        let id = self.highest().map_or(next, |h| next.max(h + 1));
        let address = self.current(node)?.and_then(|(_, _, r)| r.address);
        Ok(Restorable {
            id,
            address,
            has_members: true,
        })
    }

    /// Refused when a record or the first controller's id cannot be read, or a node has more
    /// than one record that is not removed, as every decision here assumes one.
    fn readable(&self) -> Result<(), MemberError> {
        if let Some(id) = self.unreadable().next() {
            return Err(format_error(record_key(id)?.as_str())(FormatError));
        }
        self.first()?;
        let mut nodes = std::collections::BTreeSet::new();
        for (_, r) in self.records() {
            if r.is_current() && !nodes.insert(&r.node) {
                return Err(MemberError::Duplicate(r.node.clone()));
            }
        }
        Ok(())
    }

    /// Whether every node of `keep` is a standby of these members, other than `node` (the restored
    /// one, which becomes the controller): a name that is not is refused, before a restore writes
    /// anything.
    pub fn keepable(&self, keep: &BTreeSet<Name>, node: &Name) -> Result<(), MemberError> {
        let standbys: BTreeSet<Name> = self.standbys().into_iter().map(|(_, r)| r.node).collect();
        if let Some(n) = keep.iter().find(|n| !standbys.contains(n)) {
            return Err(MemberError::Restore(format!(
                "node {n}, named to be kept, is not a standby controller of the backup (one \
                 `adding`, `learner` or `ready`; a controller member is never kept)"
            )));
        }
        if keep.contains(node) {
            return Err(MemberError::Restore(format!(
                "node {node}, named to be kept as a standby controller, is the node restored: it \
                 becomes the controller"
            )));
        }
        Ok(())
    }

    /// The non-voting records whose node holds the role (`adding`, `learner`, `ready`: not
    /// removed, not being removed), with their id: the standbys of a backup.
    pub fn standbys(&self) -> Vec<(NodeId, Record)> {
        self.never_voted(MemberKind::NonVoting)
    }

    /// The controller records that are current and not being removed (`adding`, `learner`,
    /// `ready`, `voter`), with their id: the controllers of a backup, which a restore ends.
    pub fn controllers(&self) -> Vec<(NodeId, Record)> {
        self.records()
            .filter(|(_, r)| {
                r.kind == MemberKind::Controller
                    && r.is_current()
                    && r.state != MemberState::Removing
            })
            .map(|(id, r)| (id, r.clone()))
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

/// What a [`MemberError::BadForm`] is about: one of a fixed set, so that the error crosses the
/// seam by name and comes back as itself (#144).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// A cleared mark ([`cleared`]).
    ClearedMark,
    /// A removal record ([`removal`]).
    RemovalRecord,
    /// A node record, as a cleared mark's end of a wait reads it ([`cleared::end_wait`]).
    NodeRecord,
}

impl std::fmt::Display for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Form::ClearedMark => "cleared mark",
            Form::RemovalRecord => "removal record",
            Form::NodeRecord => "node record",
        })
    }
}

/// A [`MemberError::BadForm`] about `what` at `key`.
fn bad_form<'a>(what: Form, key: &'a str) -> impl FnOnce(FormatError) -> MemberError + 'a {
    move |_| MemberError::BadForm {
        what,
        key: key.to_owned(),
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

/// The parts of `platform/raft` a view of the members needs without its pins and its recovery
/// record: the records, the counter, the first controller, the cleared marks (#144 S2-2, owner's
/// decision Q324 a: what the serving program reads of it).
pub fn view_prefixes() -> Result<[Prefix; 4], KeyError> {
    Ok([
        records_prefix()?,
        Prefix::from(&next_id_key()?),
        Prefix::from(&first_key()?),
        cleared::marks_prefix()?,
    ])
}

/// [`read`] without the pins ([`view_prefixes`]): [`Members::pin`] and [`Members::pinned`] know
/// none in what it gives. The serving program's view of the members (Q324 a).
pub async fn read_view(kv: &impl Kv) -> Result<Members, MemberError> {
    let (rows, _) = kv.read_prefixes(&view_prefixes()?).await?;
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

/// Writes the first member's record (id [`FIRST_ID`], a controller voter), the counter after it,
/// and names it the first controller ([`first_key`]), for a store that has neither (`torngatd
/// init`, `restore` of a store made before records existed). The record first: the counter never
/// goes past an id without its record (rule 2).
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
    set_first(store, FIRST_ID).await
}

/// Names member `id` the first controller ([`first_key`]), by compare-and-swap on the value read
/// (absent, or the backup's: a restore's controller replaces the one the backup names).
async fn set_first(store: &Store, id: NodeId) -> Result<(), MemberError> {
    let key = first_key()?;
    let value = encode_first(id).map_err(format_error(key.as_str()))?;
    let precondition = match store.get(&key).await? {
        Some(v) => Precondition::Revision(v.revision),
        None => Precondition::Absent,
    };
    store.put(key, value, precondition).await?;
    Ok(())
}

/// Makes `new` a member in state [`MemberState::Adding`] with a new Raft id, unless its node
/// already has a record that is not removed ([`MemberError::AlreadyMember`], whatever its kind:
/// the caller decides whether that one will do), or has a removed record without its cleared mark
/// ([`MemberError::NotCleared`]; a mark that cannot be read: [`MemberError::BadForm`]), both
/// checked in the one view the record is created from (the member gate's first half, role
/// removal). The id.
pub async fn create(
    store: &Store,
    new: &NewMember,
    now: OffsetDateTime,
) -> Result<NodeId, MemberError> {
    create_while(store, new, now, &[]).await
}

/// [`create`], the record written while `proof`, what a request was decided from, holds
/// ([`MemberError::ProofMoved`]). The counter is raised without it: before, past a record another
/// left; after, past this one.
pub async fn create_while(
    store: &Store,
    new: &NewMember,
    now: OffsetDateTime,
    proof: &[Condition],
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
        if let Some((id, _)) = members.uncleared(&new.node)?.first() {
            return Err(MemberError::NotCleared {
                node: new.node.clone(),
                id: *id,
            });
        }
        let (next, rev) = members.counter()?;
        // A record at or past the counter: its creator stopped before raising the counter (or is
        // about to). Raise it past that record, then read again.
        if let Some(high) = members.highest().filter(|h| *h >= next) {
            raise(store, rev, high + 1).await?;
            continue;
        }
        // Else another creator took this id first.
        if swap(store, &record_key(next)?, value.clone(), None, proof).await? {
            // Another writer may have raised it already: either way it is past `next` now
            // or will be at the next creator's repair.
            raise(store, rev, next + 1).await?;
            return Ok(next);
        }
    }
    Err(MemberError::Contended)
}

/// [`proved::put`]: whether it was written, or `key` changed since it was read.
async fn swap(
    store: &Store,
    key: &Key,
    value: Vec<u8>,
    read: Option<u64>,
    proof: &[Condition],
) -> Result<bool, MemberError> {
    match proved::put(store, key.clone(), value, read, proof).await {
        Ok(()) => Ok(true),
        Err(PutError::Changed) => Ok(false),
        Err(PutError::ProofMoved) => Err(MemberError::ProofMoved),
        Err(PutError::Store(e)) => Err(e.into()),
    }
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
    change_state(store, id, None, from, to, now, &[]).await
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
    change_state(store, id, Some(kind), from, to, now, &[]).await
}

/// [`set_state`] of a record of `kind` (`None`: of any), written while `proof`, what a request was
/// decided from, holds ([`MemberError::ProofMoved`]).
pub async fn change_state(
    store: &Store,
    id: NodeId,
    kind: Option<MemberKind>,
    from: &[MemberState],
    to: MemberState,
    now: OffsetDateTime,
    proof: &[Condition],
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
        if swap(store, &key, value, Some(v.revision), proof).await? {
            return Ok(r);
        }
    }
    Err(MemberError::Contended)
}

/// Turns standby `id` into a controller member (the role `standby-controller` replaced by
/// `controller`): the same record and Raft id, kind [`MemberKind::Controller`], by compare-and-swap
/// on the record read, only while it is a non-voting `learner` or `ready` (it holds a copy and
/// never voted). Its state becomes `learner`: a controller member is `ready` only once it holds the
/// keys a leader needs, which a standby never had. Refused for a record of another kind or state
/// ([`MemberError::State`]) and for a removed one. Written while `proof`, what a request was decided
/// from, holds ([`MemberError::ProofMoved`]). The record as written.
pub async fn make_controller(
    store: &Store,
    id: NodeId,
    now: OffsetDateTime,
    proof: &[Condition],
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
        if swap(store, &key, value, Some(v.revision), proof).await? {
            return Ok(r);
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

/// What a restore of a node makes of a backup's members ([`Members::restorable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restorable {
    /// The restored controller's Raft id: a new one, past every id the backup gave ([`FIRST_ID`]
    /// for a backup without members).
    pub id: NodeId,
    /// The peer address of the node's current record in the backup, if it has one.
    pub address: Option<SocketAddr>,
    /// Whether the backup has member records (a backup of a version that keeps them).
    pub has_members: bool,
}

impl Restorable {
    /// The restored controller's peer address: `given` (`restore --peer-address`), else the
    /// backup's. Refused when neither has one ([`MemberError::NoPeerAddress`]): no member could
    /// join a controller without one (Q159).
    pub fn peer_address(&self, given: Option<SocketAddr>) -> Result<SocketAddr, MemberError> {
        given.or(self.address).ok_or(MemberError::NoPeerAddress)
    }
}

/// What [`restore`] made of the backup's members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The restored controller's new Raft id.
    pub id: NodeId,
    /// Its peer address.
    pub address: SocketAddr,
    /// The backup's standbys other than the restored node, in id order: each was ended
    /// (`removed`).
    pub standbys: Vec<RestoredStandby>,
    /// The backup's controllers (voters, and controller members that never voted) other than the
    /// restored node, in id order: each was ended (`removed`). None is kept: its copy of the store
    /// and the keys it holds are of the old cluster.
    pub controllers: Vec<RestoredController>,
    /// The backup's controllers that were being removed (`removing`), left as they are (the
    /// reconciler ends them): their nodes too hold a copy of the old cluster.
    pub removing_controllers: Vec<RestoredController>,
}

/// A controller of the backup, ended by a restore ([`restore`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredController {
    pub node: Name,
    /// Its id in the backup (its record now `removed`).
    pub old: NodeId,
}

/// A standby of the backup, ended by a restore ([`restore`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredStandby {
    pub node: Name,
    /// Its id in the backup (its record now `removed`).
    pub old: NodeId,
    /// Whether the operator named it to be kept: its node keeps the role, and the running
    /// leader's reconciler makes it a member again (a new id) once it passes the role's checks.
    pub kept: bool,
}

/// After `torngatd restore` has written a backup's keys into a new store: ends every membership of
/// the backup and makes the restored controller, `node`, a new member, a voter, for the key the
/// restore enrolled it with (`spki_sha256`), and pins `peer_key` (the SHA-256 of its member key)
/// for its new id ([`peerkeys::pin`]), right after its record: its peer certificates are for that
/// key. The backup's pins stay, as records of ids that are all ended.
///
/// - A backup without a counter (made before member records existed) and without records: the
///   counter and member 1 are made as `init` makes them, at `address`.
/// - Otherwise every current record that is not being removed is ended (`removed`, by
///   compare-and-swap), voters included, whatever their node: the restored cluster has a new
///   cluster uid and a Raft group of the restored controller alone, and those nodes hold Raft state
///   of the old one. So is the restored node's own record, whatever its state. Then the restored
///   controller gets a record under a new id ([`Members::restorable`]: past every id the backup
///   gave), a voter, at `address` if one is given, else at the address of its node's record in the
///   backup ([`Restorable::peer_address`]); the counter is raised past it, and it is named the first controller ([`first_key`]).
///   Restore makes no standby: the caller keeps the role `standby-controller` only on the nodes
///   named in `keep` and takes it away from every other node, and the running leader's reconciler
///   makes a kept one a member again (a new id) under the role's checks, once it passes them,
///   which include the member gate: only once the node reports that it holds no membership, so
///   after it cleared its old copy (`torngatd member reset`). Every record of the backup that has
///   no cleared mark gets one (`restore`, [`cleared::mark`]), once the ends are written: the new
///   cluster uid means that no node can report the old ids; the restored controller's new record
///   gets none. No controller is
///   kept: the caller takes the role `controller` away from every other node. A name in `keep`
///   that is not a standby of the backup, or is `node`, is refused before anything is written
///   ([`Members::keepable`]). A record of another node already `removing` is left as it is (the
///   reconciler ends it). Removed records stay as the backup has them: no id is taken again, no
///   record deleted.
/// - Anything else (records without a counter, a record, a cleared mark or the first controller's
///   id that cannot be read, two current records of one node), and a restored controller that
///   would have no peer address (none given, none in the backup), is refused, and nothing is
///   written.
///
/// The store is to be opened as the Raft id [`Members::restorable`] gives for these members: the
/// record is written at that id, which [`Restored::id`] returns.
pub async fn restore(
    store: &Store,
    node: &Name,
    spki_sha256: &str,
    peer_key: &str,
    address: Option<SocketAddr>,
    keep: &BTreeSet<Name>,
    now: OffsetDateTime,
) -> Result<Restored, MemberError> {
    let members = read(store).await?;
    let restorable = members.restorable(node)?;
    members.keepable(keep, node)?;
    let address = restorable.peer_address(address)?;
    // Reachable by design: a backup of a version that keeps no member records (#264).
    if !restorable.has_members {
        let first = NewMember {
            node: node.clone(),
            kind: MemberKind::Controller,
            address: Some(address),
            spki_sha256: spki_sha256.into(),
        };
        init_first(store, first, now).await?;
        pin(store, FIRST_ID, peer_key).await?;
        return Ok(Restored {
            id: FIRST_ID,
            address,
            standbys: Vec::new(),
            controllers: Vec::new(),
            removing_controllers: Vec::new(),
        });
    }
    // The restored node's own record first, whatever its state: one current record per node.
    if let Some((id, _, r)) = members.current(node)? {
        set_state(store, id, &[r.state], MemberState::Removed, now).await?;
    }
    let others = |r: &Record| &r.node != node;
    let mut standbys = Vec::new();
    for (id, r) in members.standbys().into_iter().filter(|(_, r)| others(r)) {
        set_state(store, id, &[r.state], MemberState::Removed, now).await?;
        let kept = keep.contains(&r.node);
        standbys.push(RestoredStandby {
            node: r.node,
            old: id,
            kept,
        });
    }
    let mut controllers = Vec::new();
    for (id, r) in members.controllers().into_iter().filter(|(_, r)| others(r)) {
        set_state(store, id, &[r.state], MemberState::Removed, now).await?;
        controllers.push(RestoredController {
            node: r.node,
            old: id,
        });
    }
    let removing_controllers = members
        .records()
        .filter(|(_, r)| {
            others(r) && r.kind == MemberKind::Controller && r.state == MemberState::Removing
        })
        .map(|(id, r)| RestoredController {
            node: r.node.clone(),
            old: id,
        })
        .collect();
    // Every record of the backup is ended now (`removed`, or `removing`); under the new cluster
    // uid no node can report one of them cleared, so the restore ends their wait itself. A mark
    // already there is kept as it is.
    for (id, _) in members.records() {
        if members.cleared(id)?.is_none() {
            cleared::mark(store, id, &cleared::Mark::new(cleared::How::Restore, now)).await?;
        }
    }
    let record = Record {
        node: node.clone(),
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: Some(address),
        spki_sha256: spki_sha256.into(),
        since: now,
        keys_sent: None,
    };
    // The record first, then the counter past it (rule 2).
    let key = record_key(restorable.id)?;
    let value = encode(&record).map_err(format_error(key.as_str()))?;
    store.put(key, value, Precondition::Absent).await?;
    pin(store, restorable.id, peer_key).await?;
    let (_, rev) = members.counter()?;
    let next = encode_next_id(restorable.id + 1).map_err(format_error("counter"))?;
    store
        .put(next_id_key()?, next, Precondition::Revision(rev))
        .await?;
    set_first(store, restorable.id).await?;
    Ok(Restored {
        id: restorable.id,
        address,
        standbys,
        controllers,
        removing_controllers,
    })
}

/// `torngat member renew`: marks `node`'s non-voting record `removing` (compare-and-swap from the
/// state read), so that the reconciler takes it out of Raft and marks it `removed`; the node, told
/// to leave, wipes its copy and reports it cleared, the leader marks the record cleared, and then,
/// as the node still holds the role, the reconciler makes it a new member (a new id, under the
/// member gate, [`admit::gate`]), which the node joins. Refused for a
/// node with no record that is not removed ([`MemberError::NotMember`]), a controller
/// ([`MemberError::Controller`]), and a record already `removing` ([`MemberError::State`]). The
/// record's id and the record as written. Whether the node holds the role is the caller's check.
/// Written while `proof`, what the request was decided from, holds ([`MemberError::ProofMoved`]).
pub async fn renew(
    store: &Store,
    node: &Name,
    now: OffsetDateTime,
    proof: &[Condition],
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
    let standby = Some(MemberKind::NonVoting);
    let to = MemberState::Removing;
    let r = change_state(store, id, standby, &[r.state], to, now, proof).await?;
    Ok((id, r))
}

/// Sets member `id`'s peer address to `address`, by compare-and-swap on the record read: while
/// the record is `adding` (a correction before the member is in Raft's group). Refused otherwise
/// ([`MemberError::AddressFixed`]), and for an address other members cannot reach. Written while
/// `proof`, what a request was decided from, holds ([`MemberError::ProofMoved`]). The record as
/// written.
pub async fn set_address(
    store: &Store,
    id: NodeId,
    address: SocketAddr,
    proof: &[Condition],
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
        if swap(store, &key, value, Some(v.revision), proof).await? {
            return Ok(r);
        }
    }
    Err(MemberError::Contended)
}

#[cfg(test)]
mod tests;

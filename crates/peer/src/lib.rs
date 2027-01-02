//! The transport between the members of the store's Raft group (controllers and standbys), on
//! their peer port: `proto/peer.proto` in `crates/proto`, over TLS 1.3 with peer certificates
//! (`torngat_pki::member`). Raft's messages travel in three services (`Replication`: appends;
//! `Snapshot`: snapshot transfers; `Election`: votes, pre-votes, leader hand-over), each with its
//! own bound on a message's size; the `Cluster` service gives a read index to a member that is
//! not the leader.
//!
//! - [`network::PeerNetwork`]: the store's Raft network over this transport (the dialer side).
//! - [`listen::PeerListener`]: the peer listener. Before TLS it takes connections only from the
//!   address of a member, and at most [`Limits::handshakes_per_address`] handshakes at once from
//!   each current member's (every other address it takes shares [`Limits::handshakes_shared`]),
//!   each within [`Limits::handshake_timeout`] and on a blocking thread: the listener's key (the
//!   member key, a file, since #144 S1-3; a TPM key if #223 puts it back in hardware) signs before
//!   the client has shown its certificate.
//!   It closes an established connection once no call of it would be taken, and at
//!   [`Limits::connection_age`]; the dialer replaces its own at [`DIAL_CONNECTION_AGE`].
//! - [`auth::Authority`]: the authorization of every call on the listener, before its body is
//!   read: the certificate presented (also on a resumed session, which keeps its first
//!   certificate) is valid on this replica's clock, names a member that is not removed, carries
//!   the key pinned for it and is in this replica's Raft membership with the role the call
//!   needs; then the call's envelope names this cluster, that member and this replica, and an
//!   append is checked entry by entry ([`append`]) before Raft sees it. A vote's term is
//!   bounded on both sides, and an append's answer is checked against its request, before Raft
//!   sees them (`trust`, [`MAX_TERM_JUMP`]).
//! - [`read::ReadIndexClient`]: one read on this replica behind a read index of the leader.
//! - [`recovered`]: the meeting rule's call (#234), by which a controller forced to run alone
//!   tells a voter of the membership it replaced that it was recovered; that voter decides.
//! - [`renew`]: the renewal of a member's peer certificate by the leader, on the member's own
//!   peer connection, for the key pinned for it (#144, S1-3).
//! - [`keys`]: the keys a leader needs, given by the leader to a controller member that does not
//!   vote yet, on that member's own peer connection, never through its node's agent (#144, S1-4).
//! - [`api_cert`]: the certificate of a member's API listeners (`api.torngat`), issued by the
//!   leader on the member's own peer connection, for a key the member made for them (#144, 8c).
//! - [`leader`]: a member with no working leader asks the voters it knows which leader they
//!   follow (`Cluster.Leader`), and takes one its records do not hold only when a majority of them
//!   name it (#141); a joining member with no data asks only the leader it was named, and takes
//!   the one that leader names for its first data (#404).
//! - [`customers`]: a call of the customers' API that only the leader can answer, passed on to it by
//!   a controller that votes (`Customers.PassOn`, #571): a class of its own on the gate
//!   ([`MAX_CUSTOMERS_PER_MEMBER`]) and a connection of its own on the dialer.
//!
//! **Protocol numbers.** A member supports its own number and the previous one
//! ([`Protocol`]): it accepts a request in either and answers in the request's number, and it
//! sends in the cluster's *active* number, one of the two, which starts as its own and can be
//! changed while it runs ([`Protocol::set_active`]). The switch of a cluster to a new number is a
//! cluster decision made through the store (the cluster level: the leader raises it only once
//! every member runs the new release, and never lowers it). It is built outside this crate: the
//! level and its rules are in `crates/members/src/level.rs`; the leader's pass in
//! `crates/controller/src/level.rs` raises it; each member's `follow_level`
//! (`crates/torngatd/src/member.rs`) reads it every 5 s through [`stored_level`], maps it to a
//! number with `torngat_members::level::peer_protocol` and calls [`Protocol::set_active`]. A
//! change of the wire form takes a new number, and a release keeps the previous form until the
//! next release; each number's form is chosen in one place ([`Form::of`]). Number 0 is never
//! valid.
//!
//! **Memory a member can make a listener hold** (derived from the code of this crate, tonic
//! 0.14.9, hyper 1.13 and serde, not measured), at [`Limits::DEFAULT`]:
//! - An append: tonic reserves the message's declared length (at most [`MAX_MESSAGE_BYTES`],
//!   40 MiB) when its 5-byte header arrives, and keeps it until the message and the end of the
//!   request are read, at most [`REQUEST_TIMEOUT`]; prost copies the body out of it (40 MiB);
//!   tonic's buffer is dropped before the handler, which decodes the body. What the body decodes
//!   into is bounded by its bytes: at most [`torngat_store::MAX_PAYLOAD_ENTRIES`] entries, and a
//!   membership of at most 2 configurations of 64 ids and 64 nodes ([`wire`]), each refused while
//!   decoding past its bound; keys and node addresses are strings the size of their encoded
//!   bytes; a value's byte vector grows by doubling from 1 MiB (serde's capacity hint is capped
//!   there), so one value of a 40 MiB body takes 64 MiB, with 32 MiB more during its last growth.
//!   The body is dropped before Raft sees the entries. At most 40 + 96 = 136 MiB per append, and
//!   [`MAX_APPENDS_PER_MEMBER`] (3) at once: 408 MiB.
//! - Its other calls (at most [`MAX_IN_FLIGHT_PER_MEMBER`] (8) calls in all): an election or read
//!   index message is at most 64 KiB (4 KiB) and its copy as much; a snapshot transfer holds its
//!   first message, at most [`MAX_SNAPSHOT_CHUNK_BYTES`] + 64 KiB, and its copy, and decodes its
//!   head (a vote and a bounded membership) only once it holds the listener's one receiving slot.
//!   With 3 appends, the other 5 add at most 5 × 2 × (1 MiB + 64 KiB), under 11 MiB.
//! - Its customers' calls ([`MAX_CUSTOMERS_PER_MEMBER`], 64): a message of at most
//!   [`MAX_CUSTOMERS_MESSAGE_BYTES`] and its copy each: 64 × 2 × 1.07 MiB, about 136 MiB. The copy
//!   is no larger than the message but for some kilobytes: the lists of a transaction or a proof are
//!   bounded while they are decoded ([`torngat_proto::seam::MAX_ENTRIES`]), and every other field is
//!   text or bytes of the message's own size.
//! - Its connections ([`MAX_CONNECTIONS_PER_MEMBER`], 8): HTTP/2 (hyper's defaults, which tonic
//!   keeps) holds per connection at most its 1 MiB receive window, the headers of its 72 streams
//!   ([`Limits::streams`]; [`MAX_HEADER_LIST_BYTES`] each: 1.1 MiB) and its answers waiting to be
//!   sent (72 of at most [`MAX_REPLY_BYTES`]: 4.5 MiB): about 6.6 MiB, 53 MiB for 8 connections.
//! - So about 608 MiB per member, of which the connections' share counts against the listener's
//!   [`MAX_CONNECTIONS`] (64 in all, about 424 MiB).
//! - One snapshot per listener ([`MAX_SNAPSHOTS_RECEIVING`]): its data, allocated once at its
//!   declared length, at most [`MAX_SNAPSHOT_BYTES`] (256 MiB), and one chunk's message and copy
//!   (about 2 MiB); then the store keeps these bytes (it saves them as its own snapshot) while it
//!   decodes every key into a map: that map's size is not derived here.
//! - So a listener with `m` members holds at most about `m` × 555 MiB, plus 6.6 MiB for each of
//!   its connections (at most 424 MiB), plus 258 MiB, plus what the store builds from a snapshot.
//!
//! - [`wired::Wired`]: a member's store with this transport as its Raft network and its own
//!   records as its member list, as `torngatd` runs it.

#![forbid(unsafe_code)]

pub mod api_cert;
pub mod append;
pub mod auth;
mod conn;
pub mod customers;
pub mod dial;
pub mod keys;
pub mod leader;
pub mod listen;
pub mod members;
pub mod network;
pub mod read;
pub mod recovered;
pub mod renew;
mod service;
pub mod stored;
mod trust;
pub mod wire;
pub mod wired;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use auth::{Authority, Bootstrap, Clock, Refusal};
pub use members::{Kind, LeftOut, Member, Roster, StaticRoster};
pub use stored::{StoredRoster, stored_level};
pub use trust::HandOvers;
pub use wired::{Wired, applied_own_addition_at_open, knows_voters};

/// The peer protocol number of this release: the encoding of openraft 0.10.2's messages in
/// MessagePack (named fields) inside `peer.proto`'s envelopes, pinned by the known answers in
/// `tests/known_answers.rs`: an upgrade that changes one byte fails there and takes the next
/// number.
pub const PEER_PROTOCOL: u32 = 1;

/// A protocol number that a member does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "peer protocol {theirs} is not supported here: this member's protocol is {own}, and it supports {own} and the one before it"
)]
pub struct ProtocolGap {
    pub own: u32,
    pub theirs: u32,
}

/// Whether a member whose own number is `own` supports `theirs`: its own number and the previous
/// one, never 0 (owner's rule for versions, n and n-1, applied to the peer protocol). A newer
/// number or a wider gap is refused.
pub fn accepts(own: u32, theirs: u32) -> Result<(), ProtocolGap> {
    if theirs != 0 && (theirs == own || own.checked_sub(1) == Some(theirs)) {
        Ok(())
    } else {
        Err(ProtocolGap { own, theirs })
    }
}

/// The wire forms of the bodies this release reads and writes, chosen by protocol number in this
/// one place. Today every supported number has the one form; a release that changes it adds a
/// form here, keeps the previous one for the previous number, and the encoding and decoding of
/// bodies match on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// openraft 0.10.2's types in MessagePack, named fields (pinned in `tests/known_answers.rs`).
    MsgpackOpenraft0_10,
}

impl Form {
    /// The form of the supported number `_number`.
    pub fn of(_number: u32) -> Form {
        Form::MsgpackOpenraft0_10
    }
}

/// A member's protocol numbers: its own, which it and the previous one it accepts, and the
/// cluster's active number, which it sends in. Clones share the active number.
#[derive(Debug, Clone)]
pub struct Protocol {
    own: u32,
    active: Arc<AtomicU32>,
}

impl Protocol {
    /// Own number `own` (not 0), active `own`.
    pub fn new(own: u32) -> Result<Self, ProtocolGap> {
        accepts(own, own)?;
        Ok(Self {
            own,
            active: Arc::new(AtomicU32::new(own)),
        })
    }

    /// This release's: [`PEER_PROTOCOL`], active.
    pub fn current() -> Self {
        Self {
            own: PEER_PROTOCOL,
            active: Arc::new(AtomicU32::new(PEER_PROTOCOL)),
        }
    }

    pub fn own(&self) -> u32 {
        self.own
    }

    /// The number this member sends in now.
    pub fn active(&self) -> u32 {
        self.active.load(Ordering::SeqCst)
    }

    /// Sends in the lowest number this member accepts from the next request on: its own minus
    /// one, or 1 when its own is 1. How a member starts, before it has read the cluster's
    /// decision, so that a member of the previous release refuses nothing it sends.
    pub fn start_low(&self) {
        self.active
            .store(self.own.saturating_sub(1).max(1), Ordering::SeqCst);
    }

    /// Sends in `number` from the next request on: its own number or the previous one, nothing
    /// else. The caller is each member's `follow_level` (`crates/torngatd/src/member.rs`), which
    /// reads the cluster level the leader raises ([`stored_level`]) and maps it to a number: every
    /// member follows the leader's value.
    pub fn set_active(&self, number: u32) -> Result<(), ProtocolGap> {
        accepts(self.own, number)?;
        self.active.store(number, Ordering::SeqCst);
        Ok(())
    }
}

/// The largest message the `Replication` service decodes: an append of the store's most entries
/// (`MAX_PAYLOAD_ENTRIES`, 16) at the largest value (1 MiB) and key (1 KiB), whose MessagePack form
/// can be about twice the raw bytes (a byte vector is an array of integers), with room for
/// framing: 16 × (2 MiB + 2 KiB) is about 32 MiB. Proposed (design §2.13), to confirm.
pub const MAX_MESSAGE_BYTES: usize = 40 << 20;
/// The largest message the `Election` service decodes: a vote or a hand-over is under 1 KiB.
pub const MAX_ELECTION_MESSAGE_BYTES: usize = 64 << 10;
/// The largest message the `Cluster` service decodes: a read index request is under 100 bytes, a
/// CSR of a P-256 key (a peer renewal, an API certificate) a few hundred.
pub const MAX_CLUSTER_MESSAGE_BYTES: usize = 4 << 10;
/// The largest message the `Customers` service decodes: the seam's largest of the calls passed on (a
/// write of the store's 1 MiB with its keys and framing), and room for the envelope.
pub const MAX_CUSTOMERS_MESSAGE_BYTES: usize = (1 << 20) + (65 << 10);
/// The largest answer a dialer decodes: Raft's answers and a read index are small (a vote, a log
/// id, a conflict hint).
pub const MAX_REPLY_BYTES: usize = 64 << 10;
/// Most bytes of snapshot data in one `SnapshotChunk`. Proposed (design §2.13), to confirm.
pub const MAX_SNAPSHOT_CHUNK_BYTES: usize = 1 << 20;
/// Room for a chunk's envelope and the first chunk's head (a vote and a snapshot meta with its
/// membership) in a `Snapshot` message.
pub const SNAPSHOT_HEAD_ROOM: usize = 64 << 10;
/// Most bytes of one snapshot's data received: about six times the 42 MB measured at 50,000
/// instances. Proposed (design §2.13), to confirm.
pub const MAX_SNAPSHOT_BYTES: usize = 256 << 20;
/// Most snapshots received at once by one listener: openraft sends one at a time to a replica.
pub const MAX_SNAPSHOTS_RECEIVING: usize = 1;
/// The longest wait for the next message of a snapshot transfer (design §2.7).
pub const SNAPSHOT_IDLE: Duration = Duration::from_secs(10);
/// The slowest a snapshot transfer may be, in bytes a second: a transfer of `n` bytes ends within
/// the larger of [`SNAPSHOT_IDLE`] and `n` / this (64 s at [`MAX_SNAPSHOT_BYTES`]), so that a slow
/// sender cannot hold the one receiving slot.
pub const MIN_SNAPSHOT_RATE: u64 = 4 << 20;
/// TLS handshakes in progress at once on the peer listener from every address it takes that is no
/// current member's, together: former members' (on a voter's listener), a named or an introduced
/// leader's. More connections are closed at once (#205 205-C, owner's decision Q476 b).
pub const MAX_HANDSHAKES_SHARED: usize = 4;
/// Of [`MAX_HANDSHAKES_SHARED`], how many one address holds at most: a host at one former member's
/// address leaves places to a named or introduced leader and to the other former members (#205
/// 205-C, an addition to Q476 b).
pub const MAX_HANDSHAKES_SHARED_PER_ADDRESS: usize = 2;
/// How long one TLS handshake between members may take, from the TCP connection on: on the peer
/// listener, and on the dialer, which waits as long as the listener does. A handshake given up
/// earlier begins anew, so that a member too busy to end one in that time would never be reached.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a request of a unary call (all but a snapshot transfer) may take to arrive whole,
/// from its headers on: what a member can hold by sending headers alone.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Calls of one member in progress at once on this listener, over all its connections.
pub const MAX_IN_FLIGHT_PER_MEMBER: usize = 8;
/// Customers' calls of one member in progress at once on this listener, over all its connections and
/// apart from [`MAX_IN_FLIGHT_PER_MEMBER`]; also how many a controller passes on at once. A starting
/// judgement: a lab run sets it.
pub const MAX_CUSTOMERS_PER_MEMBER: usize = 64;
/// How long a customers' call passed on may take in all, its second sending too: as a write in the
/// leader's own store.
pub const PASS_ON_WITHIN: Duration = torngat_store::WRITE_TIMEOUT;
/// Appends of one member in progress at once on this listener: a leader's replication stream and
/// its heartbeats to one replica, which openraft runs side by side (each stream sends its appends
/// one after the other), and one more for a stream replaced while its last append is answered.
pub const MAX_APPENDS_PER_MEMBER: usize = 3;
/// Established connections of one member on this listener (a dialer keeps one per member, and one
/// more for the customers' calls it passes on).
pub const MAX_CONNECTIONS_PER_MEMBER: usize = 8;
/// Established connections on this listener, all members together.
pub const MAX_CONNECTIONS: usize = 64;
/// HTTP/2 streams at once on one connection to the peer listener (design §2.9), beside those of
/// customers' calls: a connection may open as many as both together
/// ([`Limits::streams`]), as HTTP/2 has one number for all.
pub const MAX_STREAMS_PER_CONNECTION: u32 = 8;
/// HTTP/2's bounds on one connection, the same for the seam's server (`torngat_proto::http2`).
pub use torngat_proto::http2::{
    MAX_HEADER_LIST_BYTES, MAX_LOCAL_ERROR_RESETS, MAX_PENDING_ACCEPT_RESETS,
};
/// How long a leader that a round of `Cluster.Leader` agreed on stays introduced after that round
/// ([`leader::Introductions`]): a later round that agrees on it again renews it. A member's
/// sample without a working leader (`torngatd`'s `Watch`) takes at most about 31 s (a read behind
/// the leader of 5 s, a probe and a round of 8 s each, then the 10 s sample), so this life outlasts
/// one round that fails. Proposed (#141 spec §10.2), to confirm.
pub const INTRODUCTION_LIFE: Duration = Duration::from_secs(60);
/// How often the listener judges each established connection's certificate as its gate would
/// judge a call ([`auth::Authority::keeps`]), and closes those of which no call would be taken: a
/// member whose certificate ended, or a removed member on a listener that takes former addresses,
/// holds a place at most this long after this replica knows it (#205 item 3, P205-Q4 a). On a
/// listener that takes none, a removed member's connection is kept until a call on it has been
/// refused as removed (then closed at a check about one check after the refusal, so 5 to 10 s),
/// or [`REMOVED_GRACE`] without one (Q461 c).
pub const CONNECTION_CHECK_EVERY: Duration = Duration::from_secs(5);
/// The age at which a dialer replaces a connection it keeps, making the new one first and moving
/// to it once it is up (so that no call waits for a handshake): a renewed certificate is on every
/// connection within it, and no connection outlives its certificate (30 days, renewed at 20). Each
/// connection's age is this ±10% ([`jittered`]), so that connections made together are not all
/// replaced together (gRPC's gRFC A9). #205 item 3, P205-Q4 a.
pub const DIAL_CONNECTION_AGE: Duration = Duration::from_secs(60 * 60);
/// How long a dialer waits after a replacement of a connection failed before it tries again (the
/// old connection serves meanwhile): without it, each call past the age (a heartbeat every
/// 150 ms) would start a handshake while the listener sheds them.
pub const RENEW_RETRY: Duration = Duration::from_secs(5);
/// The age at which the listener closes a connection (gracefully: calls in progress get
/// [`CONNECTION_AGE_GRACE`] more): twice the dialer's, so that an honest dialer has replaced its
/// connection before. ±10% per listener ([`jittered`]; tonic sets one age for all of a server's
/// connections). #205 item 3, P205-Q4 a.
pub const MAX_CONNECTION_AGE: Duration = Duration::from_secs(2 * 60 * 60);
/// How long calls in progress on a connection closed at its age may take to end: above the
/// longest call, a snapshot transfer of [`MAX_SNAPSHOT_BYTES`] at [`MIN_SNAPSHOT_RATE`] (64 s).
/// Not jittered (gRFC A9).
pub const CONNECTION_AGE_GRACE: Duration = Duration::from_secs(90);
/// How long a removed member's connection is kept, on a listener that takes no former address,
/// for a call on it to be refused as removed (it could not connect again there to hear it): past
/// it, without such a call, it is closed at the next check (Q461 c, owner's decision).
pub const REMOVED_GRACE: Duration = Duration::from_secs(60);
/// TLS handshakes in progress at once on the peer listener from the address of a current member,
/// which no other address can take: an honest member has at most a kept connection, its
/// replacement, a probe and one meeting call in a handshake at once. One that passes on customers'
/// calls has a second kept connection, with its replacement. The fifth at once is closed, whichever it
/// is, one for Raft's calls too, and is made again at the next call; a customers' call that it was for
/// was not made, and is sent once more. In all, at most this for each
/// current member's address and [`MAX_HANDSHAKES_SHARED`], each on a blocking thread (#205 item 8a,
/// P205-Q7 a; 205-C, owner's decision Q476 b).
pub const MAX_HANDSHAKES_PER_ADDRESS: usize = 4;
/// `age` ±10%, by `sample` (any `u64`, evenly drawn): from 0.9 × `age` at 0 to 1.1 × `age` at
/// `u64::MAX`.
pub fn jittered(age: Duration, sample: u64) -> Duration {
    let fraction = sample as f64 / u64::MAX as f64;
    age.mul_f64(0.9 + 0.2 * fraction)
}
/// A random sample for [`jittered`] (the middle, no jitter, should the system's source fail).
pub(crate) fn jitter_sample() -> u64 {
    torngat_pki::random::<8>().map_or(u64::MAX / 2, u64::from_le_bytes)
}
/// How far above a replica's own term a vote it is sent may be (and on the dialer, how far above
/// the term of the request an answer's vote may be): each message accepted moves the term by at
/// most this, so that bringing it to its end takes 2^44 messages each saved durably, while an
/// honest member falls outside it only after more than a million elections in its absence (#205
/// item 2; owner's decision Q464 a (P205-Q2)). A replica that has not applied its own addition
/// takes any term on its listener from its named or introduced leader alone; every other caller is
/// bounded.
pub const MAX_TERM_JUMP: u64 = 1 << 20;
/// Hand-overs a replica notes, one per ordering leader ([`HandOvers`], #205 205-A): a cluster
/// has 3 or 5 voters; ids of removed voters age out.
pub const MAX_HAND_OVERS_NOTED: usize = 8;
/// How long a vote whose hand-over this replica has not noted waits for the leader's hand-over
/// naming its candidate, before its claim is dropped and it is an ordinary vote (#205 205-A,
/// owner's decision Q468 b): the vote can overtake the hand-over on another connection.
pub const HAND_OVER_WAIT: Duration = Duration::from_millis(150);
/// How long a dialer waits for a TCP connection to a member (design §2.8), its TLS handshake not
/// counted ([`HANDSHAKE_TIMEOUT`]).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Calls queued on a dialer's connection (tonic's default is 1,024). While the connection is made
/// nothing takes a call given up out of the queue, so its message stays in memory: these and the
/// one waiting for the connection, 3 in all, whatever the handshake takes. Another call waits for
/// a place, holding its own message, until its own limit. Once the connection is up the queue is
/// emptied as it fills, those given up unsent, so a place is never waited for as long as an answer,
/// but behind [`MAX_IN_FLIGHT_PER_MEMBER`] calls in progress on it: a further one waits for one of
/// those to end.
pub const MAX_CALLS_QUEUED: usize = 2;
/// HTTP/2 keepalive of a connection between members, the same as the seam's
/// (`torngat_proto::http2`): a dead member is noticed well within an election timeout.
pub use torngat_proto::http2::{KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT};

/// The listener's bounds. [`Limits::DEFAULT`] holds the constants above; tests shorten some.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_message: usize,
    pub max_snapshot_chunk: usize,
    pub max_snapshot: usize,
    pub snapshots_receiving: usize,
    pub snapshot_idle: Duration,
    pub min_snapshot_rate: u64,
    pub handshake_timeout: Duration,
    pub request_timeout: Duration,
    pub in_flight_per_member: usize,
    pub appends_per_member: usize,
    pub customers_per_member: usize,
    pub connections_per_member: usize,
    pub connections: usize,
    pub streams_per_connection: u32,
    pub handshakes_per_address: usize,
    pub handshakes_shared: usize,
    pub handshakes_shared_per_address: usize,
    /// How often the listener sweeps its connections (at least 10 ms: 0 is taken as that).
    pub connection_check: Duration,
    pub connection_age: Duration,
    pub connection_age_grace: Duration,
    /// [`REMOVED_GRACE`].
    pub removed_grace: Duration,
    pub term_jump: u64,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        max_message: MAX_MESSAGE_BYTES,
        max_snapshot_chunk: MAX_SNAPSHOT_CHUNK_BYTES,
        max_snapshot: MAX_SNAPSHOT_BYTES,
        snapshots_receiving: MAX_SNAPSHOTS_RECEIVING,
        snapshot_idle: SNAPSHOT_IDLE,
        min_snapshot_rate: MIN_SNAPSHOT_RATE,
        handshake_timeout: HANDSHAKE_TIMEOUT,
        request_timeout: REQUEST_TIMEOUT,
        in_flight_per_member: MAX_IN_FLIGHT_PER_MEMBER,
        appends_per_member: MAX_APPENDS_PER_MEMBER,
        customers_per_member: MAX_CUSTOMERS_PER_MEMBER,
        connections_per_member: MAX_CONNECTIONS_PER_MEMBER,
        connections: MAX_CONNECTIONS,
        streams_per_connection: MAX_STREAMS_PER_CONNECTION,
        handshakes_per_address: MAX_HANDSHAKES_PER_ADDRESS,
        handshakes_shared: MAX_HANDSHAKES_SHARED,
        handshakes_shared_per_address: MAX_HANDSHAKES_SHARED_PER_ADDRESS,
        connection_check: CONNECTION_CHECK_EVERY,
        connection_age: MAX_CONNECTION_AGE,
        connection_age_grace: CONNECTION_AGE_GRACE,
        removed_grace: REMOVED_GRACE,
        term_jump: MAX_TERM_JUMP,
    };

    /// The HTTP/2 streams one connection may open at once: room for every customers' call beside the
    /// others', so that the gate refuses one too many at once instead of HTTP/2 holding back any.
    pub fn streams(&self) -> u32 {
        let customers = u32::try_from(self.customers_per_member).unwrap_or(u32::MAX);
        self.streams_per_connection.saturating_add(customers)
    }

    /// How long a snapshot transfer of `len` bytes may take in all.
    pub fn snapshot_time(&self, len: usize) -> Duration {
        let rate = self.min_snapshot_rate.max(1);
        let millis = (len as u64).saturating_mul(1000) / rate;
        self.snapshot_idle.max(Duration::from_millis(millis))
    }
}

/// Text from a peer (an error's message) as a log or an error shows it: at most 64 characters,
/// and not at all with control, invisible or direction characters.
pub(crate) fn shown(text: &str) -> String {
    const MAX: usize = 64;
    if text.chars().any(torngat_api::is_hidden) {
        return "<not shown: hidden characters>".into();
    }
    let mut s: String = text.chars().take(MAX).collect();
    if text.chars().nth(MAX).is_some() {
        s.push_str("...");
    }
    s
}

/// How often one cause of a log line about one member may be logged.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// Who a log line is about: a member by its Raft id once its record is found, else the node its
/// certificate names (a valid node name of a peer certificate of the cluster CA: bounded and of a
/// fixed alphabet), else no one known (no certificate, or not a peer certificate).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Who {
    Member(u64),
    Node(torngat_api::Name),
    Unknown,
}

/// A log line's cause and who it is about.
type LogKey = (&'static str, Who);

/// Most keys a [`LogLimit`] keeps: past it, keys whose last line is older than [`LOG_EVERY`] are
/// dropped, and if none can be, new keys share one key of their cause (`Who::Unknown`), so the
/// map never holds more than this many plus one per cause.
const MAX_LOG_KEYS: usize = 1024;

/// Lets a log line through once per [`LOG_EVERY`] for each cause and member, so that Raft's
/// retries do not repeat it at every attempt, and one member's lines never hide another's.
#[derive(Debug, Default)]
pub(crate) struct LogLimit {
    /// When each line (by cause and member) was last let through, and how many were held back
    /// since.
    last: Mutex<HashMap<LogKey, (Instant, u64)>>,
}

impl LogLimit {
    /// How many keys it holds (tests).
    #[cfg(test)]
    pub(crate) fn keys(&self) -> usize {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether the line of `cause` about `who` may be logged now: `Some` with how many such lines
    /// were held back since the last one let through (the first is always let through).
    pub(crate) fn due(&self, cause: &'static str, who: Who) -> Option<u64> {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let mut key = (cause, who);
        if !last.contains_key(&key) && last.len() >= MAX_LOG_KEYS {
            last.retain(|_, (t, _)| now.duration_since(*t) < LOG_EVERY);
            if last.len() >= MAX_LOG_KEYS {
                key = (cause, Who::Unknown);
            }
        }
        match last.get_mut(&key) {
            Some((t, held)) if now.duration_since(*t) < LOG_EVERY => {
                *held += 1;
                None
            }
            Some((t, held)) => {
                let since = *held;
                *t = now;
                *held = 0;
                Some(since)
            }
            None => {
                last.insert(key, (now, 0));
                Some(0)
            }
        }
    }
}

#[cfg(test)]
mod tests;

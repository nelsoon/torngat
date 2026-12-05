//! The transport between the members of the store's Raft group (controllers and standbys): the
//! `Peer` service (Raft's messages) and the `Cluster` service (a read index for a member that is
//! not the leader), `proto/peer.proto` in `crates/proto`, over TLS 1.3 with peer certificates
//! (`torngat_pki::member`).
//!
//! - [`network::PeerNetwork`]: the store's Raft network over this transport (the dialer side).
//! - [`listen::serve`]: the peer listener. Before TLS it takes connections only from the address
//!   of a member, and at most [`Limits::handshakes`] handshakes at once, each within
//!   [`Limits::handshake_timeout`]: the listener's key may be the node's TPM key, which signs
//!   before the client has shown its certificate.
//! - [`auth::Authority`]: the authorization of every call on the listener, before its body is
//!   read: the certificate presented (also on a resumed session, which keeps its first
//!   certificate) is valid on this replica's clock, names a member that is not removed, carries
//!   the key recorded for it and is in this replica's Raft membership with the role the call
//!   needs; then the call's envelope names this cluster, that member and this replica.
//! - [`read::ReadIndexClient`]: one read on this replica behind a read index of the leader.
//!
//! Not wired into `torngatd` yet: nothing listens on the peer port in the product.

#![forbid(unsafe_code)]

pub mod auth;
pub mod dial;
pub mod listen;
pub mod members;
pub mod network;
pub mod read;
mod service;

use std::time::Duration;

pub use auth::{Authority, Bootstrap, Clock, Refusal};
pub use members::{Kind, Member, Roster, StaticRoster};

/// The peer protocol number this release speaks: the encoding of openraft 0.10.1's messages in
/// MessagePack (named fields) inside `peer.proto`'s envelopes. A change of either, an openraft
/// upgrade included, takes the next number.
pub const PEER_PROTOCOL: u32 = 1;

/// A request's peer protocol number that this member does not serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "peer protocol {theirs} is not served here: this member speaks {own} and accepts {own} and the one before it"
)]
pub struct ProtocolGap {
    pub own: u32,
    pub theirs: u32,
}

/// Whether a member that speaks `own` serves a request in `theirs`: its own number and the
/// previous one (owner's rule for versions, n and n-1, applied to the peer protocol); a wider gap,
/// or a newer number, is refused. The answer is in the request's number, so the asker checks
/// only that it is the one it sent.
pub fn accepts(own: u32, theirs: u32) -> Result<(), ProtocolGap> {
    if theirs == own || own.checked_sub(1) == Some(theirs) {
        Ok(())
    } else {
        Err(ProtocolGap { own, theirs })
    }
}

/// The largest message the `Peer` service decodes: an `AppendEntries` of the store's most
/// entries (`max_payload_entries`, 16) at the largest value (1 MiB) and key (1 KiB), whose
/// MessagePack form can be about twice the raw bytes (a byte vector is an array of integers),
/// with room for framing: 16 × (2 MiB + 2 KiB) is about 32 MiB. Proposed (design §2.13), to
/// confirm.
pub const MAX_MESSAGE_BYTES: usize = 40 << 20;
/// The largest message the `Cluster` service decodes: a read index request is under 100 bytes.
pub const MAX_CLUSTER_MESSAGE_BYTES: usize = 4 << 10;
/// The largest answer a dialer decodes: Raft's answers and a read index are small (a vote, a log
/// id, a conflict hint).
pub const MAX_REPLY_BYTES: usize = 64 << 10;
/// Most bytes of snapshot data in one `SnapshotChunk`. Proposed (design §2.13), to confirm.
pub const MAX_SNAPSHOT_CHUNK_BYTES: usize = 1 << 20;
/// Most bytes of one snapshot's data received: about six times the 42 MB measured at 50,000
/// instances. Proposed (design §2.13), to confirm.
pub const MAX_SNAPSHOT_BYTES: usize = 256 << 20;
/// Most snapshots received at once by one listener: openraft sends one at a time to a replica.
pub const MAX_SNAPSHOTS_RECEIVING: usize = 1;
/// The longest wait for the next message of a snapshot transfer (design §2.7).
pub const SNAPSHOT_IDLE: Duration = Duration::from_secs(10);
/// TLS handshakes in progress at once on the peer listener (more connections are closed at
/// once). Proposed (design §2.13), to confirm.
pub const MAX_HANDSHAKES: usize = 16;
/// How long one TLS handshake on the peer listener may take, from the TCP connection on.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Calls of one member in progress at once on this listener, over all its connections.
pub const MAX_IN_FLIGHT_PER_MEMBER: usize = 8;
/// HTTP/2 streams at once on one connection to the peer listener (design §2.9).
pub const MAX_STREAMS_PER_CONNECTION: u32 = 8;
/// How long a dialer waits for a TCP connection to a member (design §2.8).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// HTTP/2 keepalive of a connection between members: a ping every second, and a connection whose
/// ping is not answered within three is closed (design §2.8): a dead member is noticed well within
/// an election timeout.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(3);

/// The listener's bounds. [`Limits::DEFAULT`] holds the constants above; tests shorten some.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_message: usize,
    pub max_snapshot_chunk: usize,
    pub max_snapshot: usize,
    pub snapshots_receiving: usize,
    pub snapshot_idle: Duration,
    pub handshakes: usize,
    pub handshake_timeout: Duration,
    pub in_flight_per_member: usize,
    pub streams_per_connection: u32,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        max_message: MAX_MESSAGE_BYTES,
        max_snapshot_chunk: MAX_SNAPSHOT_CHUNK_BYTES,
        max_snapshot: MAX_SNAPSHOT_BYTES,
        snapshots_receiving: MAX_SNAPSHOTS_RECEIVING,
        snapshot_idle: SNAPSHOT_IDLE,
        handshakes: MAX_HANDSHAKES,
        handshake_timeout: HANDSHAKE_TIMEOUT,
        in_flight_per_member: MAX_IN_FLIGHT_PER_MEMBER,
        streams_per_connection: MAX_STREAMS_PER_CONNECTION,
    };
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

#[cfg(test)]
mod tests;

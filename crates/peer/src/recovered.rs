//! The meeting rule's call (#234, PR 10c): a controller forced to run alone by `torngatd
//! recover-store` tells each voter of the membership its recovery replaced that it was recovered
//! (`Cluster.Recovered`), and that voter alone decides what it does and answers ([`Meeting`], given
//! by `torngatd`).
//!
//! - The listener takes the call only from a voter of this replica's membership whose record is a
//!   controller's (the gate, [`crate::auth::may_call`]), with this cluster's envelope, and only
//!   with a forced entry whose leader is the caller. A listener given no [`Meeting`] (a standby's)
//!   refuses it as an unknown call, as a member of an earlier release does.
//! - The caller ([`tell`]) dials a member it names itself (the recovery record's old voter, whose
//!   record is removed in the caller's own store, so not through [`Dialer::channel`]; or the
//!   leader an old voter follows, as that voter's records hold it), verified for its name and
//!   pinned key as any other, from the caller's own recorded address.
//! - The age is the caller's word, measured on its clock: no check here can make it true.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use tonic::Request;
use torngat_api::Name;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::recovered_reply::Answer as Wire;
use torngat_proto::peer::v1::{RecoveredReply, RecoveredRequest};
use torngat_store::{LogPosition, NodeId};

use crate::MAX_REPLY_BYTES;
use crate::dial::{CallError, Dialer};
use crate::members::{Kind, Member};

/// What a forced controller tells an old voter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Told {
    /// The caller (the forced controller), authorized by the gate.
    pub caller: NodeId,
    pub generation: u64,
    /// The forced membership entry (its leader is the caller).
    pub forced: LogPosition,
    /// The time since the recovery, on the caller's clock.
    pub age: Duration,
}

/// A member as the answering old voter's records hold it: where the caller can call it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub node: Name,
    /// Its peer listener.
    pub address: SocketAddr,
    /// SHA-256 (lowercase hex) of its pinned key.
    pub spki_sha256: String,
}

impl Recorded {
    /// Member `id`, a controller, at this record: to be dialed with [`tell`].
    pub fn member(&self, id: NodeId) -> Member {
        Member {
            id,
            node: self.node.clone(),
            address: self.address,
            spki_sha256: self.spki_sha256.clone(),
            kind: Kind::Controller,
            removed: false,
            learns: false,
            removing: false,
        }
    }
}

/// The leader an old voter follows: its id, and its record there when the voter has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub id: NodeId,
    pub at: Option<Recorded>,
}

/// What an old voter answers ([`Meeting`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It follows a working leader (if known): nothing done.
    Follows(Option<Followed>),
    /// It leads, confirmed now, since before the recovery: nothing done; the caller stops.
    Refused,
    /// It ended its membership, written before the answer.
    Left,
    /// No working leader for a short while: nothing done; asked again.
    Wait,
}

/// The old voter's side: decides and acts on a [`Told`]; set on a controller's listener
/// ([`crate::listen::PeerListener::with_meeting`]).
pub type Meeting = Arc<dyn Fn(Told) -> BoxFuture<'static, Answer> + Send + Sync>;

/// `a` as the reply's fields (the envelope aside), `own` being the answering member.
pub(crate) fn to_wire(a: Answer, own: NodeId) -> RecoveredReply {
    let (answer, leader_id, at) = match a {
        Answer::Follows(None) => (Wire::Follows, 0, None),
        Answer::Follows(Some(f)) => (Wire::Follows, f.id, f.at),
        Answer::Refused => (Wire::Refused, own, None),
        Answer::Left => (Wire::Left, 0, None),
        Answer::Wait => (Wire::Wait, 0, None),
    };
    let at = at.map(|r| (r.node.to_string(), r.address.to_string(), r.spki_sha256));
    let (leader_node, leader_address, leader_spki_sha256) = at.unwrap_or_default();
    RecoveredReply {
        envelope: None,
        answer: answer.into(),
        leader_id,
        leader_node,
        leader_address,
        leader_spki_sha256,
    }
}

/// The answer a reply carries; `None` for an answer this release does not know. A leader's
/// record that does not parse whole (a name, an address, 64 lowercase hex digits) is left out.
pub(crate) fn from_wire(r: &RecoveredReply) -> Option<Answer> {
    Some(match Wire::try_from(r.answer).ok()? {
        Wire::Follows => Answer::Follows((r.leader_id != 0).then(|| Followed {
            id: r.leader_id,
            at: recorded(r),
        })),
        Wire::Refused => Answer::Refused,
        Wire::Left => Answer::Left,
        Wire::Wait => Answer::Wait,
        Wire::Unspecified => return None,
    })
}

fn recorded(r: &RecoveredReply) -> Option<Recorded> {
    Recorded::parse(&r.leader_node, &r.leader_address, &r.leader_spki_sha256)
}

impl Recorded {
    /// A record as a reply carries it, only when each part parses whole: a node name, an address
    /// (`ip:port`) and 64 lowercase hex digits.
    pub(crate) fn parse(node: &str, address: &str, spki: &str) -> Option<Self> {
        let hex = spki.len() == 64 && spki.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        Some(Self {
            node: Name::new(node).ok()?,
            address: address.parse().ok()?,
            spki_sha256: hex.then(|| spki.to_owned())?,
        })
    }
}

/// The request's fields, checked: a generation and a forced entry whose leader is the caller.
pub(crate) fn told(caller: NodeId, r: &RecoveredRequest) -> Result<Told, tonic::Status> {
    if r.generation == 0 {
        return Err(tonic::Status::invalid_argument(
            "a recovery of generation 0",
        ));
    }
    if r.forced_leader != caller {
        return Err(tonic::Status::invalid_argument(
            "a forced entry whose leader is not the caller",
        ));
    }
    Ok(Told {
        caller,
        generation: r.generation,
        forced: LogPosition {
            term: r.forced_term,
            leader: r.forced_leader,
            index: r.forced_index,
        },
        age: Duration::from_millis(r.age_ms),
    })
}

/// Why a call made with [`tell`] got no answer, as far as the caller can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No connection: refused, timed out, or no route (a member that is off, or not there).
    Unreachable,
    /// The connection was closed before any TLS answer: the member's listener does not take this
    /// member's address (on its side this member is removed, or no member).
    ClosedBeforeTls,
    /// The member's gate refused this member as removed ([`crate::auth::Refusal::Removed`]): on its
    /// side this member is removed, and its voter's listener took the former address (Q10-2 a′).
    Removed,
    /// TLS failed: not the member named, or not with its pinned key.
    Tls,
    /// The member does not know the call (a member of an earlier release, or one with no store).
    Unknown,
    /// Anything else (a refusal of the gate, a body refused, an answer not understood...).
    Other,
}

/// A call that got no answer ([`tell`]): what the caller saw, and the error.
#[derive(Debug)]
pub struct Failed {
    pub failure: Failure,
    pub error: CallError,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl From<CallError> for Failed {
    fn from(error: CallError) -> Self {
        let failure = match &error {
            CallError::Timeout(_) => Failure::Unreachable,
            _ => Failure::Other,
        };
        Self { failure, error }
    }
}

/// What a status that ended a call says of why ([`Failure`]): its code, then the first I/O
/// error among its sources (the connection's).
fn failure_of(s: &tonic::Status) -> Failure {
    if s.code() == tonic::Code::Unimplemented {
        return Failure::Unknown;
    }
    if crate::read::refused_as_removed(s) {
        return Failure::Removed;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(s);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind as K;
            return match io.kind() {
                K::ConnectionRefused
                | K::TimedOut
                | K::HostUnreachable
                | K::NetworkUnreachable
                | K::AddrNotAvailable => Failure::Unreachable,
                K::UnexpectedEof | K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe => {
                    Failure::ClosedBeforeTls
                }
                K::InvalidData => Failure::Tls,
                _ => Failure::Other,
            };
        }
        source = e.source();
    }
    Failure::Other
}

/// Tells `to` (an old voter, as the recovery record names it, or the leader one follows) that
/// this member was recovered (`generation`, `forced`, `age`), within `wait`: its answer. A member
/// of an earlier release answers `UNIMPLEMENTED` ([`Failure::Unknown`]).
pub async fn tell(
    dialer: &Dialer,
    to: &Member,
    generation: u64,
    forced: LogPosition,
    age: Duration,
    wait: Duration,
) -> Result<Answer, Failed> {
    let id = to.id;
    let mut client =
        ClusterClient::new(dialer.channel_to(to)?).max_decoding_message_size(MAX_REPLY_BYTES);
    let envelope = dialer.envelope(id);
    let sent = envelope.protocol;
    let mut req = Request::new(RecoveredRequest {
        envelope: Some(envelope),
        generation,
        forced_term: forced.term,
        forced_leader: forced.leader,
        forced_index: forced.index,
        age_ms: u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
    });
    req.set_timeout(wait);
    let reply: RecoveredReply = tokio::time::timeout(wait, client.recovered(req))
        .await
        .map_err(|_| CallError::Timeout(id))?
        .map_err(|s| Failed {
            failure: failure_of(&s),
            error: CallError::status(id, &s),
        })?
        .into_inner();
    dialer.check_answer(id, sent, reply.envelope.as_ref())?;
    Ok(from_wire(&reply).ok_or(CallError::Answer(id, "no answer it knows"))?)
}

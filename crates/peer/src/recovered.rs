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
//!   record is removed in the caller's own store, so not through [`Dialer::channel`]), verified
//!   for its name and recorded key as any other, from the caller's own recorded address.
//! - The age is the caller's word, measured on its clock: no check here can make it true.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use tonic::Request;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::recovered_reply::Answer as Wire;
use torngat_proto::peer::v1::{RecoveredReply, RecoveredRequest};
use torngat_store::{LogPosition, NodeId};

use crate::MAX_REPLY_BYTES;
use crate::dial::{CallError, Dialer};
use crate::members::Member;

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

/// What an old voter answers ([`Meeting`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It follows a working leader (its id, if known): nothing done.
    Follows(Option<NodeId>),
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

/// The answer on the wire, and the leader it names.
pub(crate) fn to_wire(a: Answer, own: NodeId) -> (Wire, NodeId) {
    match a {
        Answer::Follows(l) => (Wire::Follows, l.unwrap_or(0)),
        Answer::Refused => (Wire::Refused, own),
        Answer::Left => (Wire::Left, 0),
        Answer::Wait => (Wire::Wait, 0),
    }
}

fn from_wire(answer: i32, leader: NodeId) -> Option<Answer> {
    Some(match Wire::try_from(answer).ok()? {
        Wire::Follows => Answer::Follows((leader != 0).then_some(leader)),
        Wire::Refused => Answer::Refused,
        Wire::Left => Answer::Left,
        Wire::Wait => Answer::Wait,
        Wire::Unspecified => return None,
    })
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

/// Tells `to` (an old voter, as the recovery record names it) that this member was recovered
/// (`generation`, `forced`, `age`), within `wait`: its answer. A member of an earlier release
/// answers `UNIMPLEMENTED` ([`CallError::Status`]).
pub async fn tell(
    dialer: &Dialer,
    to: &Member,
    generation: u64,
    forced: LogPosition,
    age: Duration,
    wait: Duration,
) -> Result<Answer, CallError> {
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
        .map_err(|s| CallError::status(id, &s))?
        .into_inner();
    dialer.check_answer(id, sent, reply.envelope.as_ref())?;
    from_wire(reply.answer, reply.leader_id).ok_or(CallError::Answer(id, "no answer it knows"))
}

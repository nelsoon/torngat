//! The renewal of a member's peer certificate on its own peer connection (#144, S1-3,
//! `Cluster.RenewPeer`): a member asks the leader for a new peer certificate for its pinned key,
//! authenticated by the peer certificate it holds, so that nothing between the member and the
//! leader (the node's agent) takes part in it.
//!
//! - The listener takes the call from any member of this replica's membership (a voter or a
//!   learner) that the gate admitted: a valid peer certificate for the key pinned for it, a record
//!   that is not removed. A listener given no [`Signer`] (a member that does not hold the cluster
//!   CA) refuses it as an unknown call, as a member of an earlier release does.
//! - The [`Signer`] (given by `torngatd` on a member that holds the CA) decides: only as the
//!   confirmed leader, for a current member, for the key pinned for it, never another.
//! - The caller ([`renew`]) asks the member it takes for the leader, over a connection verified for
//!   that member's name and pinned key, and checks the answer's envelope; the certificate it gets
//!   is checked by its owner (its key, its name) before it is used.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use tonic::Request;
use torngat_proto::peer::v1::RenewPeerRequest;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_store::{NodeId, Store};

use crate::MAX_REPLY_BYTES;
use crate::dial::{CallError, Dialer};

/// The leader's side: a peer certificate chain (PEM) for member `caller` (authorized by the gate)
/// from `csr_der`, or the refusal the caller gets. Set on a listener with
/// [`crate::listen::PeerListener::with_renewal`].
pub type Signer =
    Arc<dyn Fn(NodeId, Vec<u8>) -> BoxFuture<'static, Result<String, tonic::Status>> + Send + Sync>;

/// Why [`renew`] got no certificate.
#[derive(Debug, thiserror::Error)]
pub enum RenewError {
    #[error("no leader known")]
    NoLeader,
    /// This member leads: it holds the CA and signs its own.
    #[error("this member is the leader")]
    Leading,
    #[error(transparent)]
    Call(#[from] CallError),
}

/// Asks the member this replica takes for the leader to renew this member's peer certificate,
/// for the key of `csr_der` (the one pinned for it), within `wait`: the chain (PEM) it answers,
/// not checked yet (its owner checks the key and the name before it uses it).
pub async fn renew(
    dialer: &Dialer,
    store: &Store,
    csr_der: Vec<u8>,
    wait: Duration,
) -> Result<String, RenewError> {
    let leader = store
        .raft()
        .metrics()
        .borrow_watched()
        .current_leader
        .ok_or(RenewError::NoLeader)?;
    if leader == store.id() {
        return Err(RenewError::Leading);
    }
    let mut client =
        ClusterClient::new(dialer.channel(leader)?).max_decoding_message_size(MAX_REPLY_BYTES);
    let envelope = dialer.envelope(leader);
    let sent = envelope.protocol;
    let mut req = Request::new(RenewPeerRequest {
        envelope: Some(envelope),
        csr_der,
    });
    req.set_timeout(wait);
    let answer = tokio::time::timeout(wait, client.renew_peer(req))
        .await
        .map_err(|_| CallError::Timeout(leader))?
        .map_err(|s| CallError::status(leader, &s));
    if let Err(e) = &answer {
        dialer.report(e);
    }
    let reply = answer?.into_inner();
    dialer.check_answer(leader, sent, reply.envelope.as_ref())?;
    Ok(reply.chain_pem)
}

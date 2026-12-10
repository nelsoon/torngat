//! The certificate of a member's API listeners (`api.torngat`), issued by the leader on the
//! member's own peer connection (#144 8c, `Cluster.IssueApiCertificate`): a member that does not
//! run the controller's services (a standby, a controller member before it holds the keys) serves
//! the API with it, so that nothing between the member and the leader (the node's agent) takes
//! part in it.
//!
//! - The listener takes the call from any member of this replica's membership (a voter or a
//!   learner) that the gate admitted: a valid peer certificate for the key pinned for it, a record
//!   that is not removed. A listener given no [`Signer`] (a member that does not hold the cluster
//!   CA) refuses it as an unknown call, as a member of an earlier release does.
//! - The [`Signer`] (given by `torngatd` on a member that holds the CA) decides, with the leader's
//!   checks (`torngat_controller::member_certs::issue_api`): it hears the caller as the gate
//!   admitted it (its id and the key of the peer certificate it presented) and the CSR, whose key
//!   is the only thing of it used.
//! - The caller ([`ask`]) asks the member it takes for the leader, over a connection verified for
//!   that member's name and pinned key, and checks the answer's envelope; the certificate it gets
//!   is checked by its owner (its key, its name) before it is kept or presented.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use tonic::Request;
use torngat_proto::peer::v1::ApiCertificateRequest;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_store::Store;

use crate::MAX_REPLY_BYTES;
use crate::auth::Caller;
use crate::dial::{CallError, Dialer};

/// The leader's side: the API certificate chain (PEM) for `caller` (authorized by the gate: its id
/// and the key of the peer certificate it presented) from the CSR (DER), or the refusal the caller
/// gets. Set on a listener with [`crate::listen::PeerListener::with_api_certificates`].
pub type Signer =
    Arc<dyn Fn(Caller, Vec<u8>) -> BoxFuture<'static, Result<String, tonic::Status>> + Send + Sync>;

/// Why [`ask`] got no certificate.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    #[error("no leader known")]
    NoLeader,
    /// This member leads: it holds the CA and signs its own.
    #[error("this member is the leader")]
    Leading,
    #[error(transparent)]
    Call(#[from] CallError),
}

impl AskError {
    /// Whether the member taken for the leader does not know the call (a release before it).
    pub fn unknown_call(&self) -> bool {
        matches!(
            self,
            Self::Call(CallError::Status {
                code: tonic::Code::Unimplemented,
                ..
            })
        )
    }
}

/// Asks the member this replica takes for the leader for an API certificate for the key of
/// `csr_der`, within `wait`: the chain (PEM) it answers, not checked yet (its owner checks the key
/// and the name before it uses it).
pub async fn ask(
    dialer: &Dialer,
    store: &Store,
    csr_der: Vec<u8>,
    wait: Duration,
) -> Result<String, AskError> {
    let leader = store
        .raft()
        .metrics()
        .borrow_watched()
        .current_leader
        .ok_or(AskError::NoLeader)?;
    if leader == store.id() {
        return Err(AskError::Leading);
    }
    let mut client =
        ClusterClient::new(dialer.channel(leader)?).max_decoding_message_size(MAX_REPLY_BYTES);
    let envelope = dialer.envelope(leader);
    let sent = envelope.protocol;
    let mut req = Request::new(ApiCertificateRequest {
        envelope: Some(envelope),
        csr_der,
    });
    req.set_timeout(wait);
    let answer = tokio::time::timeout(wait, client.issue_api_certificate(req))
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

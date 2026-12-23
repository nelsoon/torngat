//! The certificate of a member's operators' API listeners (`platform.torngat`, #571), issued by the
//! leader on the
//! member's own peer connection (#144 8c, `Cluster.IssueApiCertificate`): a member that does not
//! run the controller's services (a standby, a controller member before it holds the keys) serves
//! the operators' API with it, so that nothing between the member and the leader (the node's agent)
//! takes part in it.
//!
//! - The listener takes the call from any member of this replica's membership (a voter or a
//!   learner) that the gate admitted: a valid peer certificate for the key pinned for it, a record
//!   that is not removed. A listener given no [`Signer`] (a member that does not hold the cluster
//!   CA) refuses it as an unknown call, as a member of an earlier release does.
//! - The request names the role `platform`: without it (a member of a release before #571, which
//!   wants `api.torngat`) it is refused before the signer hears of it. No member gets the
//!   customers' name from a leader.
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
use torngat_proto::peer::v1::{ApiCertificateRequest, MemberApiRole};
use torngat_store::Store;

use crate::auth::Caller;
use crate::dial::Dialer;
use crate::renew::call_leader;

/// The leader's side: the operators' API certificate chain (PEM) for `caller` (authorized by the
/// gate: its id and the key of the peer certificate it presented) from the CSR (DER), or the
/// refusal the caller gets. Set on a listener with
/// [`crate::listen::PeerListener::with_api_certificates`].
pub type Signer =
    Arc<dyn Fn(Caller, Vec<u8>) -> BoxFuture<'static, Result<String, tonic::Status>> + Send + Sync>;

/// Why [`ask`] got no certificate: the errors of a call to the leader, the renewal's
/// ([`crate::renew::RenewError::unknown_call`]: a leader of a release before the call).
pub type AskError = crate::renew::RenewError;

/// Asks the member this replica takes for the leader for an operators' API certificate for the key
/// of `csr_der`, within `wait`: the chain (PEM) it answers, not checked yet (its owner checks the
/// key and the name before it uses it).
pub async fn ask(
    dialer: &Dialer,
    store: &Store,
    csr_der: Vec<u8>,
    wait: Duration,
) -> Result<String, AskError> {
    let reply = call_leader(
        dialer,
        store,
        wait,
        |envelope| ApiCertificateRequest {
            envelope: Some(envelope),
            csr_der,
            role: MemberApiRole::Platform.into(),
        },
        |mut c, req| async move { c.issue_api_certificate(req).await },
        |r| r.envelope.as_ref(),
    )
    .await?;
    Ok(reply.chain_pem)
}

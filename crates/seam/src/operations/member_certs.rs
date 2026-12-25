//! `Server.Certificate` on a member without the CA (#144 S2-6b; spec-144-s2-6 3.5 point 4): a
//! standby, or a controller member before it holds the keys a leader needs. No change of the
//! wire: the controller program of such a member answers the role `platform`
//! (the operators' API, `platform.torngat`, #571) by asking the leader on its own peer connection
//! (`Cluster.IssueApiCertificate`, `torngat_peer::api_cert::ask`, as a member's API does in one
//! process, `crates/torngatd/src/standby_api.rs`), and refuses the role `controller` and `api`: a
//! member without the services runs no control and no join endpoint, and serves no customers' API.
//! The waits between attempts and what is said of them stay the serving side's.
//!
//! The ask is given as a function ([`AskLeader`]), so that the seam names no peer transport; the
//! controller program gives it `torngat_peer::api_cert::ask` on its member's peer connection (S2-6e).
//! The answer is the leader's chain: its leaf is read here for its expiry only; the serving side
//! checks it (its profile, its key, the cluster CA, its validity) before it writes or presents it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use torngat_pki::ServerRole;

use super::OpError;
use super::signing::{Certificate, OpFuture};

/// `Server.Certificate` without the operations that sign ([`super::Operations`]): a member
/// without the CA ([`FromLeader`]). Given to a handle by [`crate::Seam::with_server_certificates`].
pub trait ServerCertificates: Send + Sync {
    /// A certificate for this controller's own server role `role`, for the key of `csr_der`.
    fn server_certificate(&self, role: ServerRole, csr_der: Vec<u8>) -> OpFuture<'_, Certificate>;
}

/// The leader's operators' API certificate chain (PEM) for the key of a CSR (DER), asked on the
/// member's peer connection: an error is the operation's (a leader that does not know the call is
/// [`OpError::Unimplemented`], one that cannot be reached now [`OpError::Unavailable`]).
pub type AskLeader = Arc<
    dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Result<String, OpError>> + Send>> + Send + Sync,
>;

/// The refusal of the roles `controller` and `api` on a member without the CA.
pub(crate) const NO_MEMBER_CONTROLLER_CERTIFICATE: &str = "a member without the services has no controller certificate, nor one of the customers' API: only \
     its operators' API's is asked of the leader";

/// `Server.Certificate` of a member without the CA: the role `platform` asked of the leader, the
/// others refused ([`OpError::Unimplemented`]).
pub struct FromLeader {
    ask: AskLeader,
}

/// Its name only: the function is not shown.
impl std::fmt::Debug for FromLeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FromLeader").finish_non_exhaustive()
    }
}

impl FromLeader {
    /// The member's form, asking the leader through `ask`.
    pub fn new(ask: AskLeader) -> Self {
        Self { ask }
    }
}

impl ServerCertificates for FromLeader {
    fn server_certificate(&self, role: ServerRole, csr_der: Vec<u8>) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            if role != ServerRole::Platform {
                return Err(OpError::Unimplemented(
                    NO_MEMBER_CONTROLLER_CERTIFICATE.into(),
                ));
            }
            let chain_pem = (self.ask)(csr_der).await?;
            let leaf = torngat_pki::pem_certs(chain_pem.as_bytes())
                .ok()
                .and_then(|certs| certs.into_iter().next())
                .ok_or_else(|| {
                    OpError::Internal(
                        "the leader's API certificate chain holds no certificate".into(),
                    )
                })?;
            let not_after = torngat_pki::Validity::of(&leaf)
                .map_err(|e| OpError::Internal(format!("the leader's API certificate: {e}")))?
                .not_after;
            tracing::info!(not_after = %not_after, "API certificate asked of the leader");
            Ok(Certificate {
                chain_pem,
                not_after,
            })
        })
    }
}

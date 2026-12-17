//! The controller program's operations that use the cluster CA (#144 S2-3a-1, owner's decisions
//! Q363 a, Q365 c, Q366 a): `Node.RenewCertificate` and `Member.FirstCertificates`, the
//! implementation of `torngat_seam::Operations` that [`crate::Controller::with_ca`] gives its
//! handle. The control service asks them on that handle and never names the CA. Each checks its
//! evidence on its own reads, with its own clock, and answers a chain and an expiry, never a key.
//!
//! What the serving program gives and the controller program cannot check (it does not see the
//! TLS session): the caller's name, the id of the enrollment that authenticated it and, for the
//! first certificates, the certificate it authenticated with. A taken-over serving program can
//! have a certificate signed for a node's recorded key from a CSR it has seen (useless without
//! that key), and its own peer key pinned for a member not pinned yet (S2-N7).

use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{Node, NodePhase};
use torngat_pki::{Ca, Issued, PkiError};
use torngat_seam::{Certificate, FirstCertificates, OpError, OpFuture, Operations};
use torngat_store::Store;
use uuid::Uuid;

use crate::identity::{self, ResignError};

/// The operations that sign, with the store and the CA.
#[derive(Clone)]
pub struct Signing {
    store: Store,
    ca: Arc<Ca>,
}

impl std::fmt::Debug for Signing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signing").finish_non_exhaustive()
    }
}

impl Signing {
    pub fn new(store: Store, ca: Arc<Ca>) -> Self {
        Self { store, ca }
    }
}

impl Operations for Signing {
    fn renew_certificate(
        &self,
        node: Name,
        caller: Uuid,
        csr_der: Vec<u8>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            let now = OffsetDateTime::now_utc();
            renew_certificate(&self.store, &self.ca, &node, caller, &csr_der, now).await
        })
    }

    fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> OpFuture<'_, FirstCertificates> {
        Box::pin(async move {
            let now = OffsetDateTime::now_utc();
            let issued = crate::member_certs::issue(
                &self.store,
                &self.ca,
                &node,
                &cert_der,
                &peer_csr_der,
                &controller_csr_der,
                now,
            )
            .await
            .map_err(refusal)?;
            Ok(FirstCertificates {
                member: issued.id,
                peer: certificate(issued.peer),
                controller: issued.controller.map(certificate),
            })
        })
    }
}

/// `Node.RenewCertificate`: a certificate valid from `now` for node `node`'s recorded key, for
/// the caller of enrollment `caller`, from `csr_der` ([`identity::reissue`]). Refused for a node
/// being removed (decommissioned), an identity of another enrollment of the name or none, and a
/// CSR of another key; the identity's new expiry is written on the condition of the identity it
/// read, so an identity changed meanwhile gives no certificate. It reads the identity and then
/// the node record, and refuses in the order the control service did before (decommissioned
/// first), so that a node gets the answers it got.
pub async fn renew_certificate(
    store: &Store,
    ca: &Ca,
    node: &Name,
    caller: Uuid,
    csr_der: &[u8],
    now: OffsetDateTime,
) -> Result<Certificate, OpError> {
    let me = identity::Caller {
        name: node.clone(),
        uid: caller,
    };
    // Read first, refused after the decommission check: a write between this read and the
    // certificate's is caught by `reissue`'s compare-and-swap.
    let current = identity::caller_identity(store, &me).await;
    if let Some(v) = store.get(&crate::keys::node(node)?).await? {
        let record: Node = serde_json::from_slice(&v.value)?;
        if record.status.phase == NodePhase::Decommissioned {
            return Err(OpError::Denied("node is decommissioned".into()));
        }
    }
    let current = current.map_err(resign_err)?;
    let issued = identity::reissue(store, ca, node, csr_der, current, now)
        .await
        .map_err(resign_err)?;
    Ok(certificate(issued))
}

/// The chain and the expiry of `issued`: its key, if it held one, goes no further.
fn certificate(issued: Issued) -> Certificate {
    Certificate {
        chain_pem: issued.chain_pem,
        not_after: issued.not_after,
    }
}

/// A renewal's refusal, as the control service answered it before (`resign_status`): the
/// enrollment's refusals `PERMISSION_DENIED`, a changed identity `ABORTED`, a CSR that does not
/// hold `INVALID_ARGUMENT`, the store's errors as the store's.
fn resign_err(e: ResignError) -> OpError {
    match e {
        ResignError::NotEnrolled => OpError::Denied("node is not enrolled with this key".into()),
        // As `service::another_enrollment`.
        ResignError::AnotherEnrollment => OpError::Denied("node is not enrolled".into()),
        ResignError::OtherKey => {
            OpError::Denied("the CSR is not for the key this node is enrolled with".into())
        }
        ResignError::Changed => OpError::Conflict("the node's identity changed, retry".into()),
        ResignError::Pki(e @ (PkiError::BadCsr | PkiError::UnsupportedKey)) => {
            OpError::Invalid(e.to_string())
        }
        ResignError::Store(e) => OpError::Store(e),
        e => OpError::Internal(e.to_string()),
    }
}

/// `member_certs::issue`'s refusal, by its code and with its message: the control service's answer
/// from it is the one it gave before. An internal error was logged with its detail where it
/// happened; its message is `internal error`.
fn refusal(s: tonic::Status) -> OpError {
    let m = s.message().to_owned();
    match s.code() {
        tonic::Code::PermissionDenied => OpError::Denied(m),
        tonic::Code::InvalidArgument => OpError::Invalid(m),
        tonic::Code::Unavailable => OpError::Unavailable(m),
        _ => OpError::Internal(m),
    }
}

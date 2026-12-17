//! The controller program's operations that use the cluster CA (#144 S2-3a-1, owner's decisions
//! Q363 a, Q365 c, Q366 a): `Node.RenewCertificate` and `Member.FirstCertificates`. The seam
//! defines them; `torngat_controller` implements them with the store and the CA, and a [`Seam`]
//! given that implementation ([`Seam::with_operations`]) calls it. S2-5's socket client is a
//! second implementation of the same trait.
//!
//! An answer is a certificate chain and its expiry, never a private key: the operations sign from
//! a CSR, and no type here can hold a key.
//!
//! [`Seam`]: crate::Seam
//! [`Seam::with_operations`]: crate::Seam::with_operations

use std::future::Future;
use std::pin::Pin;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_store::NodeId;
use uuid::Uuid;

use super::OpError;

/// What an operation of [`Operations`] answers, later.
pub type OpFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, OpError>> + Send + 'a>>;

/// A certificate an operation signed: its chain (PEM) and its expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub chain_pem: String,
    pub not_after: OffsetDateTime,
}

/// What `Member.FirstCertificates` gives: the member's Raft id, its peer certificate and, when
/// asked, its controller certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstCertificates {
    pub member: NodeId,
    pub peer: Certificate,
    pub controller: Option<Certificate>,
}

/// The operations of the controller program that sign, as the serving program asks them. Each
/// checks its evidence on its own reads and takes its own clock.
pub trait Operations: Send + Sync {
    /// `Node.RenewCertificate`: a new certificate for node `node`'s recorded key, for the caller
    /// of enrollment `caller` (the id of the identity that authenticated it), from `csr_der`.
    fn renew_certificate(
        &self,
        node: Name,
        caller: Uuid,
        csr_der: Vec<u8>,
    ) -> OpFuture<'_, Certificate>;

    /// `Member.FirstCertificates`: node `node`'s member certificates, for the node key of
    /// `cert_der` (the certificate it authenticated with), its peer CSR and, not empty, its
    /// controller CSR.
    fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> OpFuture<'_, FirstCertificates>;
}

/// Without the operations: `RenewCertificate`'s refusal.
pub(crate) const NO_RENEWAL: &str = "this controller does not renew certificates";
/// Without the operations: `IssueMemberCertificates`'s refusal.
pub(crate) const NO_MEMBER_CERTIFICATES: &str =
    "this controller does not issue member certificates";

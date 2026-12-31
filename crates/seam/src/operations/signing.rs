//! The controller program's operations that use the cluster CA (#144 S2-3a-1, owner's decisions
//! Q363 a, Q365 c, Q366 a): `Node.RenewCertificate` and `Member.FirstCertificates`; and the
//! join's five (S2-3a-2, owner's decisions Q371 a, Q372 a), `Join.FileKey`, `Join.Begin`,
//! `Join.Finish`, `Join.Resume` and `Join.RenewWithToken`; and `Server.Certificate` (Q364 c), a
//! controller's own two server certificates. The seam defines them;
//! `torngat_controller` implements them with the store and the CA, and a [`Seam`] given that
//! implementation ([`Seam::with_operations`]) calls it. S2-5's socket client is a second
//! implementation of the same trait.
//!
//! An answer is a certificate chain and its expiry, or a TPM join's challenge, never a private
//! key: the operations sign from a CSR, and no type here can hold a key.
//!
//! [`Seam`]: crate::Seam
//! [`Seam::with_operations`]: crate::Seam::with_operations

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_pki::ServerRole;
use torngat_store::NodeId;
use uuid::Uuid;

use super::OpError;
use super::join::{Challenge, FileKeyJoin, Secret, TpmAnswer, TpmJoin};

/// What an operation of [`Operations`] answers, later.
pub type OpFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, OpError>> + Send + 'a>>;

/// A certificate an operation signed: its chain (PEM) and its expiry.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub chain_pem: String,
    pub not_after: OffsetDateTime,
}

/// What `Member.FirstCertificates` gives: the member's Raft id, its peer certificate and, when
/// asked, its controller certificate.
#[derive(Debug, Clone)]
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

    /// `Join.FileKey` (`Join`): enrolls `join.node` with a key in a file, spending its join
    /// token: the token, the name, the CSR and both policies checked, then one write.
    fn join_file_key(&self, join: FileKeyJoin) -> OpFuture<'_, Certificate>;

    /// `Join.Begin` (`BeginTpmJoin`): checks the token, the root disk's value and the TPM's
    /// endorsement, and opens a challenge, kept on the controller program's side for
    /// `Join.Finish`.
    fn join_begin(&self, join: TpmJoin) -> OpFuture<'_, Challenge>;

    /// `Join.Finish` (`FinishTpmJoin`): the TPM's answer to an open challenge (taken out whatever
    /// the outcome) and its boot attestation, then the enrollment as `Join.FileKey`'s.
    fn join_finish(&self, answer: TpmAnswer) -> OpFuture<'_, Certificate>;

    /// `Join.Resume` (`ResumeJoin`): a certificate again for node `node`'s enrolled key, from
    /// `csr_der`, within an hour of its enrollment (an answer that was lost). `peer`: the caller's
    /// address as the serving program says it, for the log only.
    fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate>;

    /// `Join.RenewWithToken` (`RenewWithToken`): a certificate for the enrolled key of the node
    /// a renewal token names, `token` its text as the node sent it, spent once. `peer`: as
    /// `join_resume`'s.
    fn join_renew_with_token(
        &self,
        token: Secret,
        csr_der: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate>;

    /// `Server.Certificate` (#144 Q364 c): a certificate for this controller's own server role
    /// `role` (`controller.torngat`, its control and join endpoints'; `api.torngat`, its API's),
    /// for the key of `csr_der`, whose signature proves the caller holds it. The caller (the
    /// serving half) makes and keeps the key; it never comes here. Unlike the others, it confirms
    /// no leadership and reads no store, by design (docs/SECURITY-NOTES.md, **leader-only
    /// work**): every voter serves both roles and only one leads, a controller promoted makes its
    /// first pair while still a learner, and a leader just deposed must still renew its own.
    /// Nothing is checked but the CSR: no record of the keys signed for, no bound (S2-N7).
    fn server_certificate(&self, role: ServerRole, csr_der: Vec<u8>) -> OpFuture<'_, Certificate>;
}

/// Without the operations: `RenewCertificate`'s refusal.
pub(crate) const NO_RENEWAL: &str = "this controller does not renew certificates";
/// Without the operations: `IssueMemberCertificates`'s refusal.
pub(crate) const NO_MEMBER_CERTIFICATES: &str =
    "this controller does not issue member certificates";
/// Without the operations: `Server.Certificate`'s refusal.
pub(crate) const NO_SERVER_CERTIFICATES: &str = "this controller does not sign server certificates";

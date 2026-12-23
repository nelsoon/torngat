//! The controller program's operations that use the cluster CA (#144 S2-3a-1, owner's decisions
//! Q363 a, Q365 c, Q366 a): `Node.RenewCertificate` and `Member.FirstCertificates`, and the
//! join's five (S2-3a-2, owner's decisions Q371 a, Q372 a: [`crate::join`]), and
//! `Server.Certificate` (Q364 c: [`server_certificate`], a voter's own server certificates, the
//! one that confirms no leadership and reads no store), the implementation
//! of `torngat_seam::Operations` that [`crate::Controller::with_ca`] gives its handle. The
//! control service and the join endpoint ask them on that handle and never name the CA. Each
//! checks its evidence on its own reads, with its own clock, and answers a chain and an expiry
//! (or a TPM join's challenge), never a key.
//!
//! What the serving program gives and the controller program cannot check (it does not see the
//! TLS session): the caller's name, the id of the enrollment that authenticated it and, for the
//! first certificates, the certificate it authenticated with; for a join, the caller's address
//! (for the log only). A taken-over serving program can have a certificate signed for a node's
//! recorded key from a CSR it has seen (useless without that key), its own peer key pinned for a
//! member not pinned yet, and a join token or a renewal token it sees used for a key of its own
//! (S2-N7); and it can have `controller.torngat`, `api.torngat` or `platform.torngat` signed for a
//! key of its own, as often as it asks: `Server.Certificate` checks the CSR and nothing else.

use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{Node, NodePhase};
use torngat_pki::{Ca, Issued, LEAF_LIFETIME, PkiError, ServerRole, Validity};
use torngat_seam::{
    Certificate, Challenge, FileKeyJoin, FirstCertificates, OpError, OpFuture, Operations, Secret,
    TpmAnswer, TpmJoin,
};
use torngat_store::Store;
use uuid::Uuid;

use crate::identity::{self, ResignError};
use crate::join::Joins;

/// The operations that sign, with the store and the CA; the join's with their table of open TPM
/// challenges.
pub struct Signing {
    store: Store,
    ca: Arc<Ca>,
    joins: Joins,
}

impl std::fmt::Debug for Signing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signing").finish_non_exhaustive()
    }
}

impl Signing {
    pub fn new(store: Store, ca: Arc<Ca>) -> Self {
        let joins = Joins::new(store.clone(), ca.clone());
        Self { store, ca, joins }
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

    fn join_file_key(&self, join: FileKeyJoin) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            let issued = self.joins.file_key(join).await.map_err(join_refusal)?;
            Ok(certificate(issued))
        })
    }

    fn join_begin(&self, join: TpmJoin) -> OpFuture<'_, Challenge> {
        Box::pin(async move { self.joins.begin(join).await.map_err(join_refusal) })
    }

    fn join_finish(&self, answer: TpmAnswer) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            let issued = self.joins.finish(answer).await.map_err(join_refusal)?;
            Ok(certificate(issued))
        })
    }

    fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            let issued = self
                .joins
                .resume(&node, &csr_der, peer)
                .await
                .map_err(join_refusal)?;
            Ok(certificate(issued))
        })
    }

    fn join_renew_with_token(
        &self,
        token: Secret,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        Box::pin(async move {
            let issued = self
                .joins
                .renew_with_token(&token, &csr_der, peer)
                .await
                .map_err(join_refusal)?;
            Ok(certificate(issued))
        })
    }

    fn server_certificate(&self, role: ServerRole, csr_der: Vec<u8>) -> OpFuture<'_, Certificate> {
        Box::pin(
            async move { server_certificate(&self.ca, role, &csr_der, OffsetDateTime::now_utc()) },
        )
    }
}

/// `Server.Certificate` (#144 Q364 c): this controller's own server certificate for `role`, valid
/// from `now` for [`LEAF_LIFETIME`] (backdated as every certificate), for the key of `csr_der`:
/// the certificate the CA signed from the key itself before ([`Ca::sign_server_csr`]). It
/// confirms no leadership and reads no store, on purpose (a voter that does not lead, a
/// controller promoted while still a learner and a leader just deposed renew their own), and
/// keeps no record of the keys it signed for. A CSR that does not hold is `Invalid`, any other
/// failure `Internal`. Logged with the role's name, the key's digest and the expiry: never the
/// CSR or the chain. Also called directly, without a handle, by a controller that stood down
/// (`torngatd`'s `run_void`).
pub fn server_certificate(
    ca: &Ca,
    role: ServerRole,
    csr_der: &[u8],
    now: OffsetDateTime,
) -> Result<Certificate, OpError> {
    let issued = ca
        .sign_server_csr(role, csr_der, Validity::starting(now, LEAF_LIFETIME))
        .map_err(|e| match e {
            PkiError::BadCsr | PkiError::UnsupportedKey => OpError::Invalid(e.to_string()),
            e => OpError::Internal(e.to_string()),
        })?;
    let key =
        torngat_pki::spki_sha256(&issued.cert_der).map_err(|e| OpError::Internal(e.to_string()))?;
    tracing::info!(name = role.dns_name(), key_sha256 = %key, not_after = %issued.not_after,
        "server certificate signed");
    Ok(certificate(issued))
}

/// `Node.RenewCertificate`: a certificate valid from `now` for node `node`'s recorded key, for
/// the caller of enrollment `caller`, from `csr_der` ([`identity::reissue`]). Refused for a node
/// being removed (decommissioned), an identity of another enrollment of the name or none, and a
/// CSR of another key; the identity's new expiry is written on the condition of the identity it
/// read, so an identity changed meanwhile gives no certificate. It reads the identity and then
/// the node record, and refuses in the order the control service did before (decommissioned
/// first), so that a node gets the answers it got.
async fn renew_certificate(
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
        ResignError::AnotherEnrollment => {
            OpError::Denied(crate::service::another_enrollment().message().to_owned())
        }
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

/// `member_certs::issue`'s refusal ([`refusal_of`]).
fn refusal(s: tonic::Status) -> OpError {
    refusal_of("member certificates", s)
}

/// A join's operation's refusal ([`crate::join`], [`refusal_of`]).
fn join_refusal(s: tonic::Status) -> OpError {
    refusal_of("join", s)
}

/// The refusal of `op` (`member_certs::issue`, or a join's operation), by its code and with its
/// message: the answer the serving program makes of it ([`crate::service::op_status`]) is the one
/// the control service and the join endpoint gave before. An internal error was logged with its
/// detail where it happened; its message is `internal error`. No other code comes
/// (`tests::issue_answers_only_the_codes_refusal_maps` and
/// `tests::the_join_answers_only_the_codes_its_refusal_maps` pin them from the sources); one
/// would be answered as internal, its text naming `op`.
fn refusal_of(op: &str, s: tonic::Status) -> OpError {
    let m = s.message().to_owned();
    match s.code() {
        tonic::Code::FailedPrecondition => OpError::Refused(m),
        tonic::Code::PermissionDenied => OpError::Denied(m),
        tonic::Code::InvalidArgument => OpError::Invalid(m),
        tonic::Code::Aborted => OpError::Conflict(m),
        tonic::Code::Unavailable => OpError::Unavailable(m),
        tonic::Code::AlreadyExists => OpError::Exists(m),
        tonic::Code::NotFound => OpError::NotFound(m),
        tonic::Code::ResourceExhausted => OpError::Exhausted(m),
        tonic::Code::Internal => OpError::Internal(m),
        code => OpError::Internal(format!("{op}: unexpected {code:?}: {m}")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::collections::BTreeSet;

    use super::*;

    /// The codes `member_certs::issue` answers with, each of which [`refusal`] maps.
    const ISSUE_CODES: [tonic::Code; 4] = [
        tonic::Code::PermissionDenied,
        tonic::Code::InvalidArgument,
        tonic::Code::Unavailable,
        tonic::Code::Internal,
    ];

    /// The body of `fn <name>(` in `src`, to the end of the item (`\n}\n`).
    fn body<'a>(src: &'a str, name: &str) -> &'a str {
        let at = src
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("fn {name}"));
        let b = &src[at..];
        &b[..b.find("\n}\n").expect("its end")]
    }

    /// The codes of the `Status::<code>(..)` a source makes, as `tonic::Code`s (`Status` as a
    /// word: not `NodeStatus::default()`).
    fn made(src: &str) -> BTreeSet<String> {
        src.match_indices("Status::")
            .filter(|(i, _)| {
                !src[..*i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
            .filter_map(|(i, _)| {
                let rest = &src[i + "Status::".len()..];
                let name = &rest[..rest.find('(')?];
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
                    .then(|| name.split('_').map(capitalized).collect::<String>())
            })
            .collect()
    }

    fn capitalized(w: &str) -> String {
        let mut c = w.chars();
        c.next()
            .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
            .unwrap_or_default()
    }

    /// #144 S2-3a-1: every code `member_certs::issue` can answer is one [`refusal`] maps with its
    /// message (a new one fails here, not silently as internal). A source check of `issue` and of
    /// what makes its `Status`: its own helpers (`renews`, `peer_key`, `csr_key`, `member_err`) and
    /// the control service's `internal` and `store_err`. A `Status` made in another helper would
    /// pass it.
    #[test]
    fn issue_answers_only_the_codes_refusal_maps() {
        let certs = include_str!("member_certs.rs");
        let service = include_str!("service.rs");
        let issue = body(certs, "issue");
        for helper in ["renews", "peer_key", "member_err", "internal", "store_err"] {
            assert!(issue.contains(helper), "issue no longer calls {helper}");
        }
        let mut codes = BTreeSet::new();
        for f in ["issue", "renews", "peer_key", "csr_key", "member_err"] {
            codes.extend(made(body(certs, f)));
        }
        for f in ["internal", "store_err"] {
            codes.extend(made(body(service, f)));
        }
        let mapped: BTreeSet<String> = ISSUE_CODES.iter().map(|c| format!("{c:?}")).collect();
        assert_eq!(codes, mapped);
        // Each mapped with its code and message, none as an unexpected one.
        for code in ISSUE_CODES {
            let back = crate::service::op_status(refusal(tonic::Status::new(code, "m")));
            assert_eq!(back.code(), code);
            if code != tonic::Code::Internal {
                assert_eq!(back.message(), "m");
            }
        }
        // The scan itself.
        assert_eq!(
            made("Status::permission_denied(x); Status::internal(\"y\"); -> Status { }"),
            BTreeSet::from(["PermissionDenied".to_owned(), "Internal".to_owned()])
        );
    }

    /// The codes the join's operations answer with, each of which [`join_refusal`] maps.
    const JOIN_CODES: [tonic::Code; 9] = [
        tonic::Code::FailedPrecondition,
        tonic::Code::PermissionDenied,
        tonic::Code::InvalidArgument,
        tonic::Code::Aborted,
        tonic::Code::Unavailable,
        tonic::Code::Internal,
        tonic::Code::AlreadyExists,
        tonic::Code::NotFound,
        tonic::Code::ResourceExhausted,
    ];

    /// #144 S2-3a-2: every code the join's operations can answer is one [`join_refusal`] maps,
    /// and each comes back to the node through the serving program's `op_status` with its code
    /// and its message (`INTERNAL` with its code and `internal error`): a node that joins gets
    /// the answers it got before the split, and a code added to the join fails here, not
    /// silently as internal. A source check of the non-test code of `join.rs`, of what the join
    /// calls in `boot.rs` (`at_join`, and `policy`'s refusal through `PolicyError`'s conversion)
    /// and of the control service's `internal` and `store_err`. A `Status` made in another
    /// helper would pass it.
    #[test]
    fn the_join_answers_only_the_codes_its_refusal_maps() {
        let join = include_str!("join.rs");
        let join = &join[..join.find("#[cfg(test)]\nmod tests").expect("its tests")];
        let boot = include_str!("boot.rs");
        let service = include_str!("service.rs");
        let mut codes = made(join);
        codes.extend(made(body(boot, "at_join")));
        let conversion = &boot[boot.find("impl From<PolicyError> for Status").expect("it")..];
        let conversion = &conversion[..conversion.find("\n}\n").expect("its end")];
        assert!(conversion.contains("store_err") && conversion.contains("internal"));
        codes.extend(made(conversion));
        for f in ["internal", "store_err"] {
            codes.extend(made(body(service, f)));
        }
        let mapped: BTreeSet<String> = JOIN_CODES.iter().map(|c| format!("{c:?}")).collect();
        assert_eq!(codes, mapped);
        assert_eq!(
            made("NodeStatus::default(); tonic::Status::not_found(m)"),
            BTreeSet::from(["NotFound".to_owned()])
        );
        for code in JOIN_CODES {
            let back = crate::service::op_status(join_refusal(tonic::Status::new(code, "m")));
            assert_eq!(back.code(), code);
            let message = if code == tonic::Code::Internal {
                "internal error"
            } else {
                "m"
            };
            assert_eq!(back.message(), message, "{code:?}");
        }
    }
}

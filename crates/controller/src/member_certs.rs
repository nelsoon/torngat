//! Member certificates (`IssueMemberCertificates`): issued only to a node that has a member record
//! of the store's Raft group that is not removed, for the key recorded there, which must be the key
//! of the certificate the node authenticated with.
//!
//! The peer certificate (`torngat_pki::member`), which every member needs to take part in Raft;
//! and, asked for with a CSR, the controller certificate `<node>.controller.torngat`, for a key the
//! node made and keeps, only to a member whose record is a controller's and that learns
//! (`learner` or `ready`). The API certificate of a member comes with the members that serve the
//! API: nothing uses it yet.

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_members::MemberError;
use torngat_store::{NodeId, Store};

use crate::service::{internal, store_err};

/// What [`issue`] gives: the member's Raft id, its peer certificate and, when asked, its
/// controller certificate.
#[derive(Debug)]
pub struct Certificates {
    pub id: NodeId,
    pub peer: torngat_pki::Issued,
    pub controller: Option<torngat_pki::Issued>,
}

/// `node`'s peer certificate, valid from `now` for `torngat_pki::MEMBER_LIFETIME`, for the public
/// key of `cert_der` (the client certificate `node` authenticated with: the handshake proved the
/// key is held), and its Raft id; with `controller_csr` (not empty), its controller certificate
/// for the CSR's key (its signature checked). Refused (`PERMISSION_DENIED`) without a member record
/// that is not removed, or when the record's key is not that key; the controller certificate also
/// unless the record is a controller's, `learner` or `ready`.
pub async fn issue(
    store: &Store,
    ca: &torngat_pki::Ca,
    node: &Name,
    cert_der: &[u8],
    controller_csr: &[u8],
    now: OffsetDateTime,
) -> Result<Certificates, Status> {
    use torngat_api::node::{MemberKind, MemberState};
    let members = torngat_members::read(store).await.map_err(member_err)?;
    let Some((id, _, record)) = members.current(node).map_err(member_err)? else {
        let removed = members.records().any(|(_, r)| &r.node == node);
        return Err(Status::permission_denied(if removed {
            "this node's membership of the store is removed"
        } else {
            "this node is not a member of the store"
        }));
    };
    // A non-voting member being removed renews nothing: the certificate it holds covers its
    // removal. A controller being removed still takes part in it.
    if record.kind == MemberKind::NonVoting && record.state == MemberState::Removing {
        return Err(Status::permission_denied(
            "this node's membership of the store is being removed",
        ));
    }
    let spki_der = torngat_pki::spki_der(cert_der).map_err(internal)?;
    if !torngat_pki::digest_eq(&record.spki_sha256, &torngat_pki::hex_sha256(&spki_der)) {
        return Err(Status::permission_denied(
            "the key of this connection is not the one recorded for this member",
        ));
    }
    let learns = record.kind == MemberKind::Controller
        && matches!(record.state, MemberState::Learner | MemberState::Ready);
    if !controller_csr.is_empty() && !learns {
        return Err(Status::permission_denied(
            "a controller certificate is issued only to a controller member that is a learner or \
             ready",
        ));
    }
    // The CA signs only for the confirmed leader (leader-only work).
    store.confirm_leader().await.map_err(store_err)?;
    let peer = ca.sign_peer(node, &spki_der, now).map_err(|e| match e {
        torngat_pki::PkiError::UnsupportedKey => {
            Status::failed_precondition("a member's key must be a P-256 key")
        }
        e => internal(e),
    })?;
    let controller = if controller_csr.is_empty() {
        None
    } else {
        let role = torngat_pki::member::MemberServer::Controller;
        Some(
            ca.sign_member_csr(role, node, controller_csr, now)
                .map_err(|e| match e {
                    e @ (torngat_pki::PkiError::BadCsr | torngat_pki::PkiError::UnsupportedKey) => {
                        Status::invalid_argument(format!("controller certificate: {e}"))
                    }
                    e => internal(e),
                })?,
        )
    };
    Ok(Certificates {
        id,
        peer,
        controller,
    })
}

fn member_err(e: MemberError) -> Status {
    match e {
        MemberError::Store(e) => store_err(e),
        e => internal(e),
    }
}

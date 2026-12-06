//! Member certificates (`IssueMemberCertificates`): issued only to a node that has a member record
//! of the store's Raft group that is not removed, for the key recorded there, which must be the key
//! of the certificate the node authenticated with.
//!
//! Only the peer certificate today (`torngat_pki::member`): a non-voting member needs it to take
//! part in Raft, and nothing else of a member is served yet. The controller and API certificates
//! of a member, for keys of their own, come with the members that serve agents and the API.

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_members::MemberError;
use torngat_store::{NodeId, Store};

use crate::service::{internal, store_err};

/// `node`'s peer certificate, valid from `now` for `torngat_pki::MEMBER_LIFETIME`, for the public
/// key of `cert_der` (the client certificate `node` authenticated with: the handshake proved the
/// key is held), and its Raft id. Refused (`PERMISSION_DENIED`) without a member record that is
/// not removed, or when the record's key is not that key.
pub async fn issue(
    store: &Store,
    ca: &torngat_pki::Ca,
    node: &Name,
    cert_der: &[u8],
    now: OffsetDateTime,
) -> Result<(NodeId, torngat_pki::Issued), Status> {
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
    if record.kind == torngat_api::node::MemberKind::NonVoting
        && record.state == torngat_api::node::MemberState::Removing
    {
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
    // The CA signs only for the confirmed leader (leader-only work).
    store.confirm_leader().await.map_err(store_err)?;
    let issued = ca.sign_peer(node, &spki_der, now).map_err(|e| match e {
        torngat_pki::PkiError::UnsupportedKey => {
            Status::failed_precondition("a member's key must be a P-256 key")
        }
        e => internal(e),
    })?;
    Ok((id, issued))
}

fn member_err(e: MemberError) -> Status {
    match e {
        MemberError::Store(e) => store_err(e),
        e => internal(e),
    }
}

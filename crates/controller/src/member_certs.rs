//! Member certificates (`IssueMemberCertificates`): issued only to a node that has a member record
//! of the store's Raft group that is not removed, recorded for the node key the node authenticated
//! its control connection with.
//!
//! The peer certificate (`torngat_pki::member`), which every member needs to take part in Raft, for
//! the member's own peer key (its CSR's, never the node key): the key is pinned for the member's
//! Raft id at the first issuance (`torngat_members::peerkeys`, written once, before anything is
//! signed) and every later one, here or on the peer connection ([`renew_peer`]), is only for it.
//! And, asked for with a CSR, the controller certificate `<node>.controller.torngat`, for a key the
//! node made and keeps, only to a member whose record is a controller's and that learns
//! (`learner` or `ready`). The API certificate of a member that does not run the controller's
//! services (`platform.torngat`, for a key it made for its operators' API) is never issued by this
//! call: it is asked on the member's peer connection ([`issue_api`], #144 8c).
//!
//! The limit of the first issuance (#144, stated in `docs/SECURITY-NOTES.md`): the leader cannot
//! tell which program of the node made the key it pins first; after the pin, no other key is
//! signed for that member.

use std::sync::Arc;
use std::time::Instant;

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::{MemberError, Record};
use torngat_store::{NodeId, Store};

use crate::service::{RenewalLimit, internal, store_err};

/// What [`issue`] gives: the member's Raft id, its peer certificate and, when asked, its
/// controller certificate.
#[derive(Debug)]
pub struct Certificates {
    pub id: NodeId,
    pub peer: torngat_pki::Issued,
    pub controller: Option<torngat_pki::Issued>,
}

/// `node`'s peer certificate, valid from `now` for `torngat_pki::MEMBER_LIFETIME`, for the key of
/// `peer_csr` (its signature checked: the member's own peer key), and its Raft id; with
/// `controller_csr` (not empty), its controller certificate for that CSR's key (its signature
/// checked). Refused (`PERMISSION_DENIED`) without a member record that is not removed, when the
/// record's key is not the key of `cert_der` (the client certificate `node` authenticated its
/// control connection with), and when another key is pinned for the member; the controller
/// certificate also unless the record is a controller's, `learner` or `ready`. Without a peer CSR,
/// or with one that does not hold: `INVALID_ARGUMENT`. The peer key is pinned for the member's id
/// (written once, as the confirmed leader) before anything is signed.
pub async fn issue(
    store: &Store,
    ca: &torngat_pki::Ca,
    node: &Name,
    cert_der: &[u8],
    peer_csr: &[u8],
    controller_csr: &[u8],
    now: OffsetDateTime,
) -> Result<Certificates, Status> {
    let members = torngat_members::read(store).await.map_err(member_err)?;
    let Some((id, _, record)) = members.current(node).map_err(member_err)? else {
        let removed = members.records().any(|(_, r)| &r.node == node);
        return Err(Status::permission_denied(if removed {
            "this node's membership of the store is removed"
        } else {
            "this node is not a member of the store"
        }));
    };
    renews(record)?;
    let node_spki = torngat_pki::spki_der(cert_der).map_err(internal)?;
    if !torngat_pki::digest_eq(&record.spki_sha256, &torngat_pki::hex_sha256(&node_spki)) {
        return Err(Status::permission_denied(
            "the key of this connection is not the one recorded for this member",
        ));
    }
    let peer_key = peer_key(peer_csr)?;
    let learns = record.kind == MemberKind::Controller
        && matches!(record.state, MemberState::Learner | MemberState::Ready);
    if !controller_csr.is_empty() && !learns {
        return Err(Status::permission_denied(
            "a controller certificate is issued only to a controller member that is a learner or \
             ready",
        ));
    }
    // The CA signs only for the confirmed leader (leader-only work); the pin is written first.
    store.confirm_leader().await.map_err(store_err)?;
    torngat_members::pin(store, id, &torngat_pki::hex_sha256(&peer_key))
        .await
        .map_err(member_err)?;
    // `peer_key` refused any other key than P-256: `sign_peer` fails only on an internal error.
    let peer = ca.sign_peer(node, &peer_key, now).map_err(internal)?;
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

/// Refused for a non-voting member being removed: the certificate it holds covers its removal. A
/// controller being removed still takes part in it.
fn renews(record: &Record) -> Result<(), Status> {
    if record.kind == MemberKind::NonVoting && record.state == MemberState::Removing {
        return Err(Status::permission_denied(
            "this node's membership of the store is being removed",
        ));
    }
    Ok(())
}

/// The key of a member's peer CSR (DER SubjectPublicKeyInfo), its signature checked and the key
/// one the CA signs (P-256: nothing is pinned that could not be served).
fn peer_key(peer_csr: &[u8]) -> Result<Vec<u8>, Status> {
    if peer_csr.is_empty() {
        return Err(Status::invalid_argument(
            "no peer CSR: a member's peer certificate is for a key of its own, never the node key",
        ));
    }
    csr_key(peer_csr, "peer certificate")
}

/// The key of a member's CSR for the certificate `what` (DER SubjectPublicKeyInfo), its signature
/// checked and the key one the CA signs for a member (P-256).
fn csr_key(csr: &[u8], what: &str) -> Result<Vec<u8>, Status> {
    let key = torngat_pki::ca::csr_spki_der(csr)
        .map_err(|e| Status::invalid_argument(format!("{what}: {e}")))?;
    torngat_pki::member::check_peer_key(&key)
        .map_err(|_| Status::invalid_argument(format!("{what}: a member's key must be P-256")))?;
    Ok(key)
}

/// Whether the node of `record` is still enrolled, with the key the record names (constant-time
/// comparison of the hashes), and not decommissioned: what the control connection's
/// `identity::authenticate` and its record check gave a renewal before it moved to the peer
/// connection. `PERMISSION_DENIED` if not.
async fn enrolled(store: &Store, record: &Record) -> Result<(), Status> {
    let node = &record.node;
    let denied = || Status::permission_denied("the node of this member is not enrolled");
    let identity = crate::keys::node_identity(node).map_err(|_| denied())?;
    let identity = store
        .get(&identity)
        .await
        .map_err(store_err)?
        .ok_or_else(denied)?;
    let identity: torngat_pki::NodeIdentity =
        serde_json::from_slice(&identity.value).map_err(internal)?;
    if !torngat_pki::digest_eq(&identity.spki_sha256, &record.spki_sha256) {
        return Err(Status::permission_denied(
            "the node of this member is enrolled with another key than its record's",
        ));
    }
    let key = crate::keys::node(node).map_err(|_| denied())?;
    let record = store
        .get(&key)
        .await
        .map_err(store_err)?
        .ok_or_else(denied)?;
    let record: torngat_api::node::Node =
        serde_json::from_slice(&record.value).map_err(internal)?;
    if record.status.phase == torngat_api::node::NodePhase::Decommissioned {
        return Err(Status::permission_denied(
            "the node of this member is decommissioned",
        ));
    }
    Ok(())
}

/// The renewal of member `id`'s peer certificate on its peer connection (`Cluster.RenewPeer`,
/// `torngat_peer::renew`; the gate admitted its current peer certificate for its pinned key): a
/// new one for the key of `peer_csr` (its signature checked), which must be the key pinned for
/// `id` (nothing is pinned here), under the name of `id`'s record, from `now` for
/// `MEMBER_LIFETIME`; only as the confirmed leader. Refused (`PERMISSION_DENIED`) for a record that
/// is removed or missing, a non-voting member being removed, a node no longer enrolled (or with
/// another key than its record's) or decommissioned, no pin or another key.
pub async fn renew_peer(
    store: &Store,
    ca: &torngat_pki::Ca,
    id: NodeId,
    peer_csr: &[u8],
    now: OffsetDateTime,
) -> Result<torngat_pki::Issued, Status> {
    let key = peer_key(peer_csr)?;
    let members = torngat_members::read(store).await.map_err(member_err)?;
    let record = members
        .records()
        .find(|(i, _)| *i == id)
        .map(|(_, r)| r)
        .filter(|r| r.is_current())
        .ok_or_else(|| Status::permission_denied("not a current member"))?;
    renews(record)?;
    enrolled(store, record).await?;
    let pinned = members
        .pin(id)
        .ok_or_else(|| Status::permission_denied("no peer key is pinned for this member"))?;
    if !torngat_pki::digest_eq(pinned, &torngat_pki::hex_sha256(&key)) {
        return Err(Status::permission_denied(
            "the key of this request is not the one pinned for this member",
        ));
    }
    store.confirm_leader().await.map_err(store_err)?;
    ca.sign_peer(&record.node, &key, now).map_err(internal)
}

/// The leader's side of `Cluster.RenewPeer` on a member that holds the cluster CA: [`renew_peer`]
/// with the controller's clock, at most once a minute per member (refused or not, given back when
/// the store did not answer), each logged.
pub fn renewal_signer(store: Store, ca: Arc<torngat_pki::Ca>) -> torngat_peer::renew::Signer {
    let limit = Arc::new(RenewalLimit::<NodeId>::default());
    Arc::new(move |id, csr| {
        let (store, ca, limit) = (store.clone(), ca.clone(), limit.clone());
        Box::pin(async move {
            let taken = Instant::now();
            if !limit.allow(&id, taken) {
                return Err(Status::resource_exhausted(
                    "a peer certificate was asked for less than a minute ago",
                ));
            }
            let issued = renew_peer(&store, &ca, id, &csr, OffsetDateTime::now_utc()).await;
            match &issued {
                Ok(i) => tracing::info!(member = id, not_after = %i.not_after,
                    "peer certificate renewed on the peer connection"),
                Err(e) => {
                    if e.code() == tonic::Code::Unavailable {
                        limit.give_back(&id, taken);
                    }
                    tracing::warn!(member = id, error = %e.message(),
                        "peer certificate renewal refused");
                }
            }
            Ok(issued?.chain_pem)
        })
    })
}

/// The operators' API certificate (`platform.torngat`, #571, server authentication, from `now` for
/// `MEMBER_LIFETIME`) of member `caller` (the gate admitted its current peer certificate, for the
/// key it presented), on its peer connection (`Cluster.IssueApiCertificate`, #144 8c), for the key
/// of `csr` (the only thing of it used), in this order:
/// 1. the CSR parses, its signature holds and its key is P-256 (else `INVALID_ARGUMENT`), before
///    anything is read;
/// 2. the caller's record, read linearizably, is current and `learner` or `ready`, whatever its
///    kind (a voter signs its own; `adding`, `removing`, `removed` and no record are refused);
/// 3. its node is still enrolled with the key its record names and is not decommissioned;
/// 4. the key the gate admitted the caller with is the one pinned for it in the same read;
/// 5. the CSR's key is neither that pinned peer key nor the record's node key (a key for one use;
///    `INVALID_ARGUMENT`);
/// 6. only as the confirmed leader, then signed. Nothing is written to the store, nothing pinned.
///
/// Refusals of 2 to 4 are `PERMISSION_DENIED`.
pub async fn issue_api(
    store: &Store,
    ca: &torngat_pki::Ca,
    caller: &torngat_peer::auth::Caller,
    csr: &[u8],
    now: OffsetDateTime,
) -> Result<torngat_pki::Issued, Status> {
    let key = csr_key(csr, "API certificate")?;
    let members = torngat_members::read(store).await.map_err(member_err)?;
    let record = members
        .records()
        .find(|(i, _)| *i == caller.id)
        .map(|(_, r)| r)
        .filter(|r| r.is_current())
        .ok_or_else(|| Status::permission_denied("not a current member"))?;
    if !matches!(record.state, MemberState::Learner | MemberState::Ready) {
        return Err(Status::permission_denied(
            "an API certificate is issued only to a member that is a learner or ready",
        ));
    }
    enrolled(store, record).await?;
    let pinned = members
        .pin(caller.id)
        .ok_or_else(|| Status::permission_denied("no peer key is pinned for this member"))?;
    if !torngat_pki::digest_eq(pinned, &caller.spki_sha256) {
        return Err(Status::permission_denied(
            "the key of this connection is not the one pinned for this member",
        ));
    }
    let hash = torngat_pki::hex_sha256(&key);
    if torngat_pki::digest_eq(&hash, pinned) || torngat_pki::digest_eq(&hash, &record.spki_sha256) {
        return Err(Status::invalid_argument(
            "API certificate: the key of this request is the member's peer key or its node key",
        ));
    }
    store.confirm_leader().await.map_err(store_err)?;
    ca.sign_member_csr(torngat_pki::MemberServer::Platform, &record.node, csr, now)
        .map_err(internal)
}

/// The leader's side of `Cluster.IssueApiCertificate` on a member that holds the cluster CA:
/// [`issue_api`] with the controller's clock, at most once a minute per member in a count of its
/// own (not the peer renewal's: both may be due in the same minute), taken before anything is
/// read and given back when the store did not answer; each issuance and each refusal logged with
/// the member's id, never the request.
pub fn api_signer(store: Store, ca: Arc<torngat_pki::Ca>) -> torngat_peer::api_cert::Signer {
    let limit = Arc::new(RenewalLimit::<NodeId>::default());
    Arc::new(move |caller, csr| {
        let (store, ca, limit) = (store.clone(), ca.clone(), limit.clone());
        Box::pin(async move {
            let id = caller.id;
            let taken = Instant::now();
            if !limit.allow(&id, taken) {
                return Err(Status::resource_exhausted(
                    "an API certificate was asked for less than a minute ago",
                ));
            }
            let issued = issue_api(&store, &ca, &caller, &csr, OffsetDateTime::now_utc()).await;
            match &issued {
                Ok(i) => tracing::info!(member = id, not_after = %i.not_after,
                    "API certificate issued on the peer connection"),
                Err(e) => {
                    if e.code() == tonic::Code::Unavailable {
                        limit.give_back(&id, taken);
                    }
                    tracing::warn!(member = id, error = %e.message(),
                        "API certificate refused");
                }
            }
            Ok(issued?.chain_pem)
        })
    })
}

fn member_err(e: MemberError) -> Status {
    match e {
        MemberError::Store(e) => store_err(e),
        MemberError::OtherKey(_) => {
            Status::permission_denied("another peer key is pinned for this member")
        }
        e => internal(e),
    }
}

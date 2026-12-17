//! The controller program's operations that sign (#144 S2-3a-1): `Node.RenewCertificate` and
//! `Member.FirstCertificates`, called as the control service calls them, on the serving program's
//! handle (`Controller.seam`, given the operations by `Controller::with_ca`). Each checks its
//! evidence on its own reads: the renewal reads the node record and the identity itself and takes
//! no identity from its caller; the first certificates pin before they sign. Over the control
//! endpoint: `tests/renewal.rs`, `tests/member_certs.rs`; the functions they call:
//! `tests/leader_guards.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env_with, n, node_cfg, node_uid, set_phase};
use time::OffsetDateTime;
use torngat_api::node::MemberKind;
use torngat_controller::keys;
use torngat_seam::OpError;
use torngat_store::{Precondition, StoreError};

/// The CSR of `cfg`'s node key.
fn csr_of(cfg: &torngat_agent::AgentConfig) -> Vec<u8> {
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    let key = torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

/// A CSR for a key of its own.
fn fresh_csr() -> Vec<u8> {
    torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap()
}

/// `node`'s identity as stored: its value and revision.
async fn identity(e: &Env, node: &str) -> torngat_store::Versioned {
    e.store
        .get(&keys::node_identity(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap()
}

/// `node`'s identity, as another enrollment of its name (another node id) holds it.
async fn enrolled_again(e: &Env, node: &str) {
    let mut ident = e.identity(node).await;
    ident.node_uid = Some(uuid::Uuid::now_v7());
    e.store
        .put(
            keys::node_identity(&n(node)).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

fn denied(r: Result<impl std::fmt::Debug, OpError>, message: &str) {
    match r {
        Err(OpError::Denied(m)) => assert_eq!(m, message),
        r => panic!("not denied ({message}): {r:?}"),
    }
}

/// N4 a: the operation takes the node's name, the caller's enrollment id and the CSR, and reads
/// the identity itself: an identity of another enrollment of the name (another id, or the name
/// joined again since) is refused, and so is a CSR of another key; nothing is written. The
/// caller's enrollment and key: a certificate for the recorded key, its expiry recorded, and an
/// answer that holds no private key (a chain and a time only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_renewal_reads_the_identity_itself() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    seam.renews_certificates().unwrap();

    // Another id than the identity's.
    let r = seam
        .renew_certificate(n("n1"), uuid::Uuid::now_v7(), csr_of(&cfg))
        .await;
    denied(r, "node is not enrolled");
    // A CSR of another key.
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), fresh_csr())
        .await;
    denied(r, "the CSR is not for the key this node is enrolled with");
    // A CSR that does not parse.
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), b"junk".to_vec())
        .await;
    assert!(matches!(r, Err(OpError::Invalid(_))), "{r:?}");
    // A name with no identity.
    let r = seam
        .renew_certificate(n("n9"), node_uid("n9"), fresh_csr())
        .await;
    denied(r, "node is not enrolled with this key");
    assert_eq!(identity(&e, "n1").await, before, "nothing written");

    // The caller's enrollment and key.
    let got = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    let leaf = torngat_pki::pem_certs(got.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    let after = e.identity("n1").await;
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        after.spki_sha256,
        "the recorded key"
    );
    assert!(torngat_pki::issued_by(&leaf, e.ca.cert_der()));
    assert_eq!(after.not_after, got.not_after, "its expiry recorded");
    assert_eq!(
        torngat_pki::Validity::of(&leaf).unwrap().not_after,
        got.not_after
    );
    // The answer is a chain and a time: no field of it can hold a key.
    let torngat_seam::Certificate {
        chain_pem,
        not_after: _,
    } = got;
    assert!(!chain_pem.contains("PRIVATE KEY"));

    // The name joined again since: the caller's id no longer admits it.
    enrolled_again(&e, "n1").await;
    let joined = identity(&e, "n1").await;
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    denied(r, "node is not enrolled");
    assert_eq!(identity(&e, "n1").await, joined, "nothing written");
    e.store.shutdown().await.unwrap();
}

/// A node being removed (decommissioned first) gets no certificate from the operation, and its
/// identity stays as it was. The refusal says so first, also when the identity is of another
/// enrollment: the order of the control service's checks before the operation (#144 S2-3a-1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decommissioned_node_gets_no_renewal_from_the_operation() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    set_phase(&e, "n1", "decommissioned").await;
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    denied(r, "node is decommissioned");
    let r = seam
        .renew_certificate(n("n1"), uuid::Uuid::now_v7(), csr_of(&cfg))
        .await;
    denied(r, "node is decommissioned");
    assert_eq!(identity(&e, "n1").await, before, "nothing written");
    // Back in service: renewed.
    set_phase(&e, "n1", "active").await;
    seam.renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// The operation's write is a compare-and-swap on the identity it read: an identity written
/// between that read and the write (here, while the operation reads the node record, after the
/// identity) gives no certificate (`ABORTED` to the node: try again), and the identity stays as the
/// other writer left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_changed_between_the_operation_s_read_and_its_write_gives_no_certificate() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let (reached, release) = e.store.pause_next_get(keys::node(&n("n1")).unwrap());
    let seam = e.ctl.seam.clone();
    let csr = csr_of(&cfg);
    let renewal =
        tokio::spawn(async move { seam.renew_certificate(n("n1"), node_uid("n1"), csr).await });
    reached.await.unwrap();
    // The same identity, written again: a new revision.
    let ident = e.identity("n1").await;
    e.store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let written = identity(&e, "n1").await;
    release.send(()).unwrap();
    match renewal.await.unwrap() {
        Err(OpError::Conflict(m)) => assert_eq!(m, "the node's identity changed, retry"),
        r => panic!("{r:?}"),
    }
    assert_eq!(
        identity(&e, "n1").await,
        written,
        "as the other writer left it"
    );
    e.store.shutdown().await.unwrap();
}

/// A member whose record names `cert`'s key, as `init` makes the first one: `c1`, a controller,
/// member 1.
async fn first_member(e: &Env, cert: &[u8]) {
    torngat_members::init_first(
        &e.store,
        torngat_members::NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: None,
            spki_sha256: torngat_pki::spki_sha256(cert).unwrap(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

/// A self-signed certificate for a key of its own: what a node authenticated its control
/// connection with, as the member record names it.
fn node_cert() -> Vec<u8> {
    let key = torngat_pki::ca::node_key().unwrap();
    rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec()
}

/// A member key's CSR and the hash of its key.
fn member_csr() -> (Vec<u8>, String) {
    let csr = fresh_csr();
    let hash = torngat_pki::ca::csr_spki_sha256(&csr).unwrap();
    (csr, hash)
}

async fn pinned(e: &Env, id: u64) -> Option<String> {
    torngat_members::read(&e.store)
        .await
        .unwrap()
        .pin(id)
        .map(str::to_owned)
}

/// The leadership guard through the operations, as `tests/leader_guards.rs` pins it for the
/// functions: while the leadership is not confirmed (a leader just deposed), neither signs; the
/// renewal leaves the identity's revision as it was and the member's key is not pinned; the
/// refusal is the store's (`UNAVAILABLE` to the node). Confirmed again, both sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operations_sign_only_for_the_confirmed_leader() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let cert = node_cert();
    first_member(&e, &cert).await;
    let (peer, _) = member_csr();
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    e.store.refuse_confirmations(true);
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    assert!(
        matches!(r, Err(OpError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert_eq!(identity(&e, "n1").await.revision, before.revision);
    let r = seam
        .first_certificates(n("c1"), cert.clone(), peer.clone(), Vec::new())
        .await;
    assert!(matches!(r, Err(OpError::Unavailable(_))), "{r:?}");
    assert_eq!(pinned(&e, 1).await, None, "nothing pinned");
    e.store.refuse_confirmations(false);
    seam.renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    let got = seam
        .first_certificates(n("c1"), cert, peer, Vec::new())
        .await
        .unwrap();
    assert_eq!(got.member, 1);
    e.store.shutdown().await.unwrap();
}

/// `Member.FirstCertificates` pins the member's peer key before it signs: held right after the
/// pin's write, the operation has answered nothing and the pin is there. The certificate is for
/// that key; a controller certificate is refused to a voter, as today. A second key is refused and leaves the
/// pin as it was (`PERMISSION_DENIED` to the node, the message of today).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_certificates_pin_before_they_sign_through_the_operation() {
    let e = env_with(Vec::new(), false, false).await;
    let cert = node_cert();
    first_member(&e, &cert).await;
    let (k1, h1) = member_csr();
    let (reached, release) = e
        .store
        .pause_after_next_put(torngat_members::pin_key(1).unwrap());
    let seam = e.ctl.seam.clone();
    let (c, k) = (cert.clone(), k1.clone());
    let first =
        tokio::spawn(async move { seam.first_certificates(n("c1"), c, k, Vec::new()).await });
    reached.await.unwrap();
    assert_eq!(pinned(&e, 1).await, Some(h1.clone()), "pinned first");
    assert!(
        !first.is_finished(),
        "nothing signed before the pin is written"
    );
    release.send(()).unwrap();
    let got = first.await.unwrap().unwrap();
    assert_eq!(got.member, 1);
    assert!(got.controller.is_none(), "not asked");
    let leaf = torngat_pki::pem_certs(got.peer.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(torngat_pki::spki_sha256(&leaf).unwrap(), h1);
    assert!(torngat_pki::issued_by(&leaf, e.ca.cert_der()));
    // A controller certificate for a voter (it signs its own): refused, today's message.
    let (ctl_csr, _) = member_csr();
    let r = e
        .ctl
        .seam
        .first_certificates(n("c1"), cert.clone(), k1.clone(), ctl_csr)
        .await;
    denied(
        r,
        "a controller certificate is issued only to a controller member that is a learner or \
         ready",
    );

    // A second key: refused, the pin unchanged.
    let (k2, _) = member_csr();
    let r = e
        .ctl
        .seam
        .first_certificates(n("c1"), cert, k2, Vec::new())
        .await;
    denied(r, "another peer key is pinned for this member");
    assert_eq!(pinned(&e, 1).await, Some(h1));
    e.store.shutdown().await.unwrap();
}

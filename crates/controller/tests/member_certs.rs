//! Member certificates over the control connection (`IssueMemberCertificates`): only to a node with
//! a member record that is not removed, recorded for the key it calls with; the peer certificate's
//! key is the member's own (its peer CSR's), pinned for the member at the first issuance and the
//! only one ever served for it; the name is the node's identity's, the dates the controller's. The
//! renewal on the peer connection's leader side (`renew_peer`). And the address a node's control
//! connection comes from, recorded at `Register` as the controller sees it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{env, n, node_cfg};
use time::OffsetDateTime;
use torngat_agent::AgentConfig;
use torngat_api::node::{MemberKind, MemberState, Node};
use torngat_members::NewMember;
use torngat_pki::Validity;
use torngat_proto::API_VERSION;
use torngat_proto::v1::{MemberCertificates, MemberCertificatesRequest, RegisterRequest};

async fn ask(
    cfg: &AgentConfig,
    node: &str,
    peer: &MemberKey,
) -> Result<MemberCertificates, tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.issue_member_certificates(MemberCertificatesRequest {
        api_version: API_VERSION.into(),
        node: node.into(),
        controller_csr_der: Vec::new(),
        peer_csr_der: peer.csr.clone(),
    })
    .await
    .map(tonic::Response::into_inner)
}

/// A member's own peer key, as its controller side makes it: its CSR, its public key and that
/// key's SHA-256 (what is pinned).
struct MemberKey {
    csr: Vec<u8>,
    spki: Vec<u8>,
    hash: String,
}

fn member_key() -> MemberKey {
    let key = torngat_pki::ca::node_key().unwrap();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
    MemberKey {
        csr: torngat_pki::ca::node_csr(&key).unwrap(),
        hash: torngat_pki::hex_sha256(&spki),
        spki,
    }
}

/// The key pinned for member `id`, if any.
async fn pinned(e: &common::Env, id: u64) -> Option<String> {
    torngat_members::read(&e.store)
        .await
        .unwrap()
        .pin(id)
        .map(str::to_owned)
}

/// The key of the peer certificate in `chain_pem`.
fn peer_hash(chain_pem: &str) -> String {
    let chain = torngat_pki::pem_certs(chain_pem.as_bytes()).unwrap();
    torngat_pki::spki_sha256(&chain[0]).unwrap()
}

fn leaf(cfg: &AgentConfig) -> Vec<u8> {
    torngat_pki::pem_certs(&cfg.cert_pem).unwrap().remove(0)
}

/// A member record for `node`, recorded for `spki`.
async fn member(e: &common::Env, node: &str, spki: String) -> u64 {
    torngat_members::create(
        &e.store,
        &NewMember {
            node: n(node),
            kind: MemberKind::NonVoting,
            address: Some("10.0.0.9:7445".parse().unwrap()),
            spki_sha256: spki,
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap()
}

/// Member `id`'s cleared mark, as the leader writes it once its node reports it cleared (role
/// removal): without it no new member is made for that node.
async fn cleared(e: &common::Env, id: u64) {
    torngat_members::cleared::mark(
        &e.store,
        id,
        &torngat_members::cleared::Mark::new(
            torngat_members::cleared::How::Reported,
            OffsetDateTime::now_utc(),
        ),
    )
    .await
    .unwrap();
}

fn denied(r: Result<MemberCertificates, tonic::Status>, why: &str) {
    let s = r.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{why}: {s}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_certificates_go_to_current_members_for_their_own_key() {
    let e = env(Vec::new(), false).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let spki = torngat_pki::spki_sha256(&leaf(&n1)).unwrap();

    // No member records at all (no counter yet), then none for this node. (Each node has one
    // attempt a minute, refused or not: n1 asks only once it has a record.)
    let n0 = node_cfg(&e, "n0", "active").await;
    let k = member_key();
    denied(ask(&n0, "", &k).await, "no record");
    torngat_members::init_first(
        &e.store,
        NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: None,
            spki_sha256: "00".repeat(32),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let n5 = node_cfg(&e, "n5", "active").await;
    denied(ask(&n5, "", &k).await, "another node's record only");

    // Its record: its peer certificate, for the key of its peer CSR (its member key, never the
    // connection's), its own name, 30 days from the controller's clock, from the cluster CA; and
    // its Raft id.
    let id = member(&e, "n1", spki.clone()).await;
    // A request naming another node is refused (before the minute's attempt is spent).
    denied(ask(&n1, "c1", &k).await, "another node's name");
    let before = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let got = ask(&n1, "n1", &k).await.unwrap();
    let after = OffsetDateTime::now_utc() + time::Duration::seconds(1);
    assert_eq!(got.member_id, id);
    let chain = torngat_pki::pem_certs(got.peer_chain_pem.as_bytes()).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], e.ca.cert_der());
    let peer = &chain[0];
    assert_eq!(torngat_pki::member::peer_name(peer).unwrap(), n("n1"));
    assert_eq!(
        torngat_pki::spki_sha256(peer).unwrap(),
        k.hash,
        "the member key's, its peer CSR's"
    );
    assert_ne!(k.hash, spki, "not the connection's key");
    assert_eq!(pinned(&e, id).await, Some(k.hash.clone()), "pinned for it");
    assert!(torngat_pki::issued_by(peer, e.ca.cert_der()));
    let v = Validity::of(peer).unwrap();
    // 30 days from the controller's clock (and valid now: the CA dates it a little back).
    let lifetime = torngat_pki::MEMBER_LIFETIME;
    assert!(
        v.not_after >= before + lifetime && v.not_after <= after + lifetime,
        "{v:?}"
    );
    assert!(v.contains(OffsetDateTime::now_utc()), "{v:?}");
    // Asking again is the same call, at most once a minute per node.
    let s = ask(&n1, "", &k).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s}");

    // A removed record: refused, whatever was issued before.
    let n2 = node_cfg(&e, "n2", "active").await;
    let id2 = member(&e, "n2", torngat_pki::spki_sha256(&leaf(&n2)).unwrap()).await;
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&e.store, id2, &[from], to, OffsetDateTime::now_utc())
            .await
            .unwrap();
    }
    let s = ask(&n2, "", &member_key()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("removed"), "{s}");

    // A non-voting member being removed renews nothing (what it holds covers its removal).
    let n4 = node_cfg(&e, "n4", "active").await;
    let id4 = member(&e, "n4", torngat_pki::spki_sha256(&leaf(&n4)).unwrap()).await;
    torngat_members::set_state(
        &e.store,
        id4,
        &[MemberState::Adding],
        MemberState::Removing,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let s = ask(&n4, "n4", &member_key()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("being removed"), "{s}");
    // A controller being removed is still served: it takes part in its own removal.
    let n7 = node_cfg(&e, "n7", "active").await;
    let id7 = torngat_members::create(
        &e.store,
        &NewMember {
            node: n("n7"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.7:7445".parse().unwrap()),
            spki_sha256: torngat_pki::spki_sha256(&leaf(&n7)).unwrap(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    torngat_members::set_state(
        &e.store,
        id7,
        &[MemberState::Adding],
        MemberState::Removing,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(ask(&n7, "n7", &member_key()).await.unwrap().member_id, id7);

    // A record for another key than the one the node calls with (its identity's).
    let n3 = node_cfg(&e, "n3", "active").await;
    member(&e, "n3", "ab".repeat(32)).await;
    let s = ask(&n3, "", &member_key()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("key"), "{s}");

    // A certificate of the cluster CA with n1's name and another key cannot ask in its place:
    // it is not authenticated (the key recorded for n1 is another).
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let impostor = AgentConfig {
        cert_pem: e
            .ca
            .sign_node_csr(&csr, &n("n1"))
            .unwrap()
            .chain_pem
            .into_bytes(),
        key: torngat_agent::NodeKey::File(key.serialize_pem().into_bytes()),
        ..n1
    };
    denied(ask(&impostor, "n1", &k).await, "another key with n1's name");
    e.store.shutdown().await.unwrap();
}

/// `Register` keeps, in the node's status, the address its control connection came from as the
/// controller saw it, and drops what the node reports of it, of its member record, or of its
/// control protocol number (taken from the request's own field only: none when it is absent).
/// Here the connection comes from loopback, which is not recorded (#141 F-8): the
/// address stays absent, the reported one dropped. A real address is recorded: the unit test
/// `a_loopback_source_is_not_recorded_as_the_control_address`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_records_the_connection_s_address_not_the_reported_one() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let status = serde_json::json!({
        "phase": "active",
        "agent_version": "x",
        "control_address": "10.9.9.9",
        "member": {"id": 7, "kind": "controller", "state": "voter", "since": "2027-01-01T00:00:00Z"},
        "control_protocol": 7,
    });
    let stored = || async {
        let v = e
            .store
            .get(&torngat_controller::keys::node(&n("n1")).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice::<Node>(&v.value).unwrap()
    };
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let node = stored().await;
    assert_eq!(node.status.control_address, None, "loopback, not recorded");
    assert_eq!(node.status.member, None);
    assert_eq!(node.status.agent_version.as_deref(), Some("x"));
    assert_eq!(node.status.control_protocol, None, "absent in the request");
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        protocol: 1,
        protocol_oldest: 0,
    })
    .await
    .unwrap();
    assert_eq!(
        stored().await.status.control_protocol,
        Some(1),
        "the request's"
    );
    e.store.shutdown().await.unwrap();
}

/// #141 F-8: a registration whose connection comes from loopback (the
/// agent of a controller's own node) leaves the address the node had, and still drops the
/// reported one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_from_loopback_keeps_the_previous_control_address() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let stored = || async {
        let v = e.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Node>(&v.value).unwrap()
    };
    let before: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let mut node = stored().await;
    node.status.control_address = Some(before);
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&serde_json::json!({
            "agent_version": "x",
            "control_address": "10.9.9.9",
        }))
        .unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let node = stored().await;
    assert_eq!(
        node.status.agent_version.as_deref(),
        Some("x"),
        "registered"
    );
    assert_eq!(node.status.control_address, Some(before));
    e.store.shutdown().await.unwrap();
}

/// A node that registers again with an unchanged report writes nothing: reports that change
/// nothing cost no Raft write. Its connection comes from loopback, so no control address is
/// recorded (#141 F-8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchanged_registration_writes_nothing() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let request = || RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&serde_json::json!({"agent_version": "x"})).unwrap(),
        ..Default::default()
    };
    c.register(request()).await.unwrap();
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let first = e.store.get(&key).await.unwrap().unwrap();
    let node: Node = serde_json::from_slice(&first.value).unwrap();
    assert_eq!(node.status.control_address, None, "loopback, not recorded");
    // What the controller writes once at its start (the store's history) is done by now.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let (_, writes) = e.store.op_counts();
    for _ in 0..3 {
        c.register(request()).await.unwrap();
    }
    assert_eq!(e.store.op_counts().1, writes, "no write");
    assert_eq!(e.store.get(&key).await.unwrap().unwrap(), first);
    e.store.shutdown().await.unwrap();
}

/// A restored controller (member 1 of the backup, recorded for the old machine's key) gets its
/// member certificates for the member key the restore pinned once it made it a member under a new
/// id; another key is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_controller_gets_member_certificates_for_its_new_key() {
    let e = env(Vec::new(), false).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let spki = torngat_pki::spki_sha256(&leaf(&n1)).unwrap();
    // The backup's record: member 1, n1, the old machine's key.
    torngat_members::init_first(
        &e.store,
        NewMember {
            node: n("n1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let k = member_key();
    let restored = torngat_members::restore(
        &e.store,
        &n("n1"),
        &spki,
        &k.hash,
        None,
        &Default::default(),
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(restored.id, 2, "a new id, past the backup's");
    denied(ask(&n1, "n1", &member_key()).await, "another member key");
    let ca = &e.ca;
    let got = torngat_controller::member_certs::issue(
        &e.store,
        ca,
        &n("n1"),
        &leaf(&n1),
        &k.csr,
        &[],
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(got.id, restored.id);
    assert_eq!(torngat_pki::spki_der(&got.peer.cert_der).unwrap(), k.spki);
    e.store.shutdown().await.unwrap();
}

/// A standby that comes back after its peer certificate expired (30 days) asks on its control
/// connection and gets a new one, valid now, for its key: issuance looks only at its node
/// certificate and its record (here `ready`, as a standby that was away keeps it), never at what
/// it held. One whose node certificate expired too cannot ask (its control connection is refused)
/// until it has a new node certificate (a renewal token, `torngatd renew`); then it gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_standby_gets_a_new_peer_certificate() {
    let e = env(Vec::new(), false).await;
    torngat_members::init_first(
        &e.store,
        NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let ready = async |node: &str, cfg: &AgentConfig| {
        let id = member(&e, node, torngat_pki::spki_sha256(&leaf(cfg)).unwrap()).await;
        for (from, to) in [
            (MemberState::Adding, MemberState::Learner),
            (MemberState::Learner, MemberState::Ready),
        ] {
            torngat_members::set_state(&e.store, id, &[from], to, OffsetDateTime::now_utc())
                .await
                .unwrap();
        }
        id
    };
    // What it held: a peer certificate issued 31 days ago, expired.
    let n1 = node_cfg(&e, "n1", "active").await;
    let id1 = ready("n1", &n1).await;
    let k = member_key();
    torngat_members::pin(&e.store, id1, &k.hash).await.unwrap();
    let spki_der = k.spki.clone();
    let month_ago = OffsetDateTime::now_utc() - time::Duration::days(31);
    let held = e.ca.sign_peer(&n("n1"), &spki_der, month_ago).unwrap();
    let now = OffsetDateTime::now_utc();
    assert!(!Validity::of(&held.cert_der).unwrap().contains(now));
    let got = ask(&n1, "", &k).await.unwrap();
    assert_eq!(got.member_id, id1);
    let peer = torngat_pki::pem_certs(got.peer_chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    let v = Validity::of(&peer).unwrap();
    assert!(
        v.contains(now) && v.not_after > now + time::Duration::days(29),
        "{v:?}"
    );
    assert_eq!(torngat_pki::spki_der(&peer).unwrap(), spki_der);

    // Its node certificate expired too: no call gets through.
    let expired = Validity {
        not_before: now - time::Duration::days(400),
        not_after: now - time::Duration::days(35),
    };
    let mut n2 = common::node_cfg_valid(&e, "n2", "active", expired).await;
    let id2 = ready("n2", &n2).await;
    let refused = match torngat_agent::connect(&n2).await {
        Err(_) => true,
        Ok(mut c) => c
            .issue_member_certificates(MemberCertificatesRequest {
                api_version: API_VERSION.into(),
                node: String::new(),
                controller_csr_der: Vec::new(),
                peer_csr_der: member_key().csr,
            })
            .await
            .is_err(),
    };
    assert!(refused, "an expired node certificate asks nothing");
    // The way back for its node certificate (a renewal token), then the same call.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    std::fs::write(&path, &n2.cert_pem).unwrap();
    n2.cert_path = Some(path.clone());
    let app = torngat_apiserver::testing::both_sides(torngat_apiserver::testing::state(
        &e.store,
        dir.path(),
    ));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/platform/nodes/n2:renewalToken")
        .extension(torngat_apiserver::testing::admin())
        .header("content-type", "application/json")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = torngat_pki::RenewalToken::parse(v["token"].as_str().unwrap()).unwrap();
    torngat_agent::join::renew_with_token(&e.join, &n2, &token)
        .await
        .unwrap();
    n2.cert_pem = std::fs::read(&path).unwrap();
    assert_eq!(ask(&n2, "", &member_key()).await.unwrap().member_id, id2);
    e.store.shutdown().await.unwrap();
}

/// The controller certificate `<node>.controller.torngat`: asked for with a CSR, issued for the
/// CSR's key (made on the node, never sent) only to a member whose record is a controller's and is
/// a `learner` or `ready`; a standby, a controller still `adding` or one being removed is refused,
/// and so is a CSR whose signature does not hold. Server authentication only, 30 days. Over the
/// control connection, the answer carries it beside the peer certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_certificate_goes_only_to_a_controller_that_learns() {
    use torngat_controller::member_certs::issue;
    let e = env(Vec::new(), false).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let cert = leaf(&n1);
    let spki = torngat_pki::spki_sha256(&cert).unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let pk = member_key();
    let now = OffsetDateTime::now_utc();
    torngat_members::init_first(
        &e.store,
        NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        now,
    )
    .await
    .unwrap();
    let set = |id, from, to| {
        let store = e.store.clone();
        async move {
            torngat_members::set_state(&store, id, &[from], to, OffsetDateTime::now_utc())
                .await
                .unwrap();
        }
    };
    let refused = |r: Result<torngat_controller::member_certs::Certificates, tonic::Status>,
                   why: &str| {
        let s = r.unwrap_err();
        assert_eq!(s.code(), tonic::Code::PermissionDenied, "{why}: {s}");
    };
    // A standby, learning: no controller certificate (its peer certificate without a CSR).
    let id = member(&e, "n1", spki.clone()).await;
    set(id, MemberState::Adding, MemberState::Learner).await;
    refused(
        issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &csr, now).await,
        "a standby",
    );
    assert!(
        issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &[], now)
            .await
            .unwrap()
            .controller
            .is_none()
    );
    // A controller record still adding, then being removed: refused.
    set(id, MemberState::Learner, MemberState::Removing).await;
    set(id, MemberState::Removing, MemberState::Removed).await;
    cleared(&e, id).await;
    let id = torngat_members::create(
        &e.store,
        &NewMember {
            node: n("n1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.9:7445".parse().unwrap()),
            spki_sha256: spki.clone(),
        },
        now,
    )
    .await
    .unwrap();
    refused(
        issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &csr, now).await,
        "adding",
    );
    // Learning: issued, for the CSR's key, under the node's controller name.
    set(id, MemberState::Adding, MemberState::Learner).await;
    let got = issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &csr, now)
        .await
        .unwrap();
    assert_eq!(got.id, id);
    let c = got.controller.unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(&c.cert_der).unwrap();
    let names: Vec<String> = parsed
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|g| g.to_string())
        .collect();
    assert_eq!(names, ["DNSName(n1.controller.torngat)"]);
    let eku = parsed.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth && !eku.client_auth);
    assert_eq!(
        torngat_pki::spki_der(&c.cert_der).unwrap(),
        rcgen::PublicKeyData::subject_public_key_info(&key)
    );
    let v = Validity::of(&c.cert_der).unwrap();
    assert!(v.not_after <= now + time::Duration::days(30) + time::Duration::seconds(1));
    // A CSR whose signature does not hold: refused as malformed.
    let mut bad = csr.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let s = issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &bad, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::InvalidArgument, "{s}");
    // Ready: still issued. Being removed: refused.
    set(id, MemberState::Learner, MemberState::Ready).await;
    issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &csr, now)
        .await
        .unwrap()
        .controller
        .unwrap();
    // Over the control connection: the answer carries it.
    let mut client = torngat_agent::connect(&n1).await.unwrap();
    let answer = client
        .issue_member_certificates(MemberCertificatesRequest {
            api_version: API_VERSION.into(),
            node: String::new(),
            controller_csr_der: csr.clone(),
            peer_csr_der: pk.csr.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    let chain = torngat_pki::pem_certs(answer.controller_chain_pem.as_bytes()).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], e.ca.cert_der());
    set(id, MemberState::Ready, MemberState::Removing).await;
    refused(
        issue(&e.store, &e.ca, &n("n1"), &cert, &pk.csr, &csr, now).await,
        "removing",
    );
    e.store.shutdown().await.unwrap();
}
/// The first controller's record, so that members can be created.
async fn first(e: &common::Env) {
    torngat_members::init_first(
        &e.store,
        NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

fn invalid<T: std::fmt::Debug>(r: Result<T, tonic::Status>, why: &str) {
    let s = r.unwrap_err();
    assert_eq!(s.code(), tonic::Code::InvalidArgument, "{why}: {s}");
}

/// A CSR for a P-384 key: its signature holds, the CA signs no peer certificate for it.
fn p384_csr() -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

/// #144 S1-3, J3 and H5: a member's peer key is pinned at its first issuance; the same key is
/// served again (a member whose join was cut short, or whose certificate expired, asks again with
/// it), another key is refused and leaves the pin as it was. A request without a peer CSR, with one
/// whose signature does not hold or for a key the CA does not sign is refused and pins nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_key_is_served_again_and_no_other() {
    use torngat_controller::member_certs::issue;
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let cert = leaf(&n1);
    let id = member(&e, "n1", torngat_pki::spki_sha256(&cert).unwrap()).await;
    let now = OffsetDateTime::now_utc();
    let call = async |csr: &[u8]| issue(&e.store, &e.ca, &n("n1"), &cert, csr, &[], now).await;

    let (k1, k2) = (member_key(), member_key());
    invalid(call(&[]).await, "no peer CSR");
    let mut bad = k1.csr.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    invalid(call(&bad).await, "a signature that does not hold");
    invalid(call(&p384_csr()).await, "a key the CA does not sign");
    assert_eq!(
        pinned(&e, id).await,
        None,
        "nothing pinned by a refused request"
    );

    let got = call(&k1.csr).await.unwrap();
    assert_eq!(torngat_pki::spki_der(&got.peer.cert_der).unwrap(), k1.spki);
    assert_eq!(pinned(&e, id).await, Some(k1.hash.clone()));
    // The same key again: served.
    let again = call(&k1.csr).await.unwrap();
    assert_eq!(
        torngat_pki::spki_der(&again.peer.cert_der).unwrap(),
        k1.spki
    );
    // Another key: refused, the pin unchanged.
    let s = call(&k2.csr).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("another peer key"), "{s}");
    assert_eq!(pinned(&e, id).await, Some(k1.hash.clone()));
    call(&k1.csr).await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// #144 S1-3, H6, the limit SECURITY-NOTES states (**the member key**): at the first issuance the
/// leader cannot tell which program of the node asks over its control connection; the first peer
/// key asked for is pinned, and the member's own key, asked for after it, is refused. This pins
/// today's behaviour, so that a change of it is noticed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_key_asked_for_a_member_is_the_one_pinned() {
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let id = member(&e, "n1", torngat_pki::spki_sha256(&leaf(&n1)).unwrap()).await;
    let (first_asked, members_own) = (member_key(), member_key());
    let got = ask(&n1, "", &first_asked).await.unwrap();
    assert_eq!(peer_hash(&got.peer_chain_pem), first_asked.hash);
    let s = torngat_controller::member_certs::issue(
        &e.store,
        &e.ca,
        &n("n1"),
        &leaf(&n1),
        &members_own.csr,
        &[],
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert_eq!(pinned(&e, id).await, Some(first_asked.hash));
    e.store.shutdown().await.unwrap();
}

/// #144 S1-3, B3: the pin of an ended membership serves nothing, on the control connection or on
/// the peer connection; a new membership of the node (a new id) pins its own key afresh, and the
/// old pin stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pins_of_ended_members_issue_nothing() {
    use torngat_controller::member_certs::{issue, renew_peer};
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let cert = leaf(&n1);
    let spki = torngat_pki::spki_sha256(&cert).unwrap();
    let now = OffsetDateTime::now_utc();
    let old = member(&e, "n1", spki.clone()).await;
    let k = member_key();
    issue(&e.store, &e.ca, &n("n1"), &cert, &k.csr, &[], now)
        .await
        .unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&e.store, old, &[from], to, now)
            .await
            .unwrap();
    }
    let s = issue(&e.store, &e.ca, &n("n1"), &cert, &k.csr, &[], now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    let s = renew_peer(&e.store, &e.ca, old, &k.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");

    // Its node reported it cleared (role removal's gate): a new member may be made.
    cleared(&e, old).await;
    let new = member(&e, "n1", spki).await;
    assert_ne!(new, old);
    let k2 = member_key();
    let got = issue(&e.store, &e.ca, &n("n1"), &cert, &k2.csr, &[], now)
        .await
        .unwrap();
    assert_eq!(got.id, new);
    assert_eq!(pinned(&e, new).await, Some(k2.hash));
    assert_eq!(pinned(&e, old).await, Some(k.hash));
    e.store.shutdown().await.unwrap();
}

/// #144 S1-3: the leader's side of the renewal on the peer connection (`renew_peer`, the signer a
/// leader's listener is given): for a current member, for its pinned key only, under its record's
/// name, for 30 days, from the cluster CA; refused for a member with no pin, another key, a CSR
/// that does not hold, an unknown member, a non-voting member being removed and a removed one.
/// Nothing is pinned there. The signer takes one request a minute per member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_certificate_is_renewed_for_the_pinned_key_only() {
    use torngat_controller::member_certs::{issue, renew_peer, renewal_signer};
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let n1 = node_cfg(&e, "n1", "active").await;
    let cert = leaf(&n1);
    let id = member(&e, "n1", torngat_pki::spki_sha256(&cert).unwrap()).await;
    let now = OffsetDateTime::now_utc();
    let (k, other) = (member_key(), member_key());
    let s = renew_peer(&e.store, &e.ca, id, &k.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("no peer key"), "{s}");
    assert_eq!(pinned(&e, id).await, None, "nothing pinned on renewal");

    issue(&e.store, &e.ca, &n("n1"), &cert, &k.csr, &[], now)
        .await
        .unwrap();
    let got = renew_peer(&e.store, &e.ca, id, &k.csr, now).await.unwrap();
    assert_eq!(torngat_pki::spki_der(&got.cert_der).unwrap(), k.spki);
    assert_eq!(
        torngat_pki::member::peer_name(&got.cert_der).unwrap(),
        n("n1")
    );
    assert!(torngat_pki::issued_by(&got.cert_der, e.ca.cert_der()));
    let v = Validity::of(&got.cert_der).unwrap();
    assert!(v.not_after <= now + torngat_pki::MEMBER_LIFETIME + time::Duration::seconds(1));
    assert!(v.contains(now), "{v:?}");

    let s = renew_peer(&e.store, &e.ca, id, &other.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert_eq!(pinned(&e, id).await, Some(k.hash.clone()));
    let mut bad = k.csr.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    invalid(
        renew_peer(&e.store, &e.ca, id, &bad, now).await,
        "a signature that does not hold",
    );
    let s = renew_peer(&e.store, &e.ca, 99, &k.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");

    // The signer: one request a minute per member, whatever its answer.
    let signer = renewal_signer(e.store.clone(), e.ca.clone());
    let chain = signer(id, k.csr.clone()).await.unwrap();
    assert_eq!(peer_hash(&chain), k.hash);
    let s = signer(id, k.csr.clone()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s}");

    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Adding],
        MemberState::Removing,
        now,
    )
    .await
    .unwrap();
    let s = renew_peer(&e.store, &e.ca, id, &k.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("being removed"), "{s}");
    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        now,
    )
    .await
    .unwrap();
    let s = renew_peer(&e.store, &e.ca, id, &k.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    e.store.shutdown().await.unwrap();
}
/// #144 S1-3: the renewal on the peer connection needs, as the control connection's
/// `identity::authenticate` and the record check did, a node still enrolled, with the key its
/// member record names, and not decommissioned: its member record and pin alone do not renew it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_certificate_is_not_renewed_for_a_node_decommissioned_or_not_enrolled() {
    use torngat_controller::member_certs::{issue, renew_peer};
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let now = OffsetDateTime::now_utc();
    let mut ids = Vec::new();
    for name in ["n1", "n2", "n3"] {
        let cfg = node_cfg(&e, name, "active").await;
        let cert = leaf(&cfg);
        let id = member(&e, name, torngat_pki::spki_sha256(&cert).unwrap()).await;
        let k = member_key();
        issue(&e.store, &e.ca, &n(name), &cert, &k.csr, &[], now)
            .await
            .unwrap();
        renew_peer(&e.store, &e.ca, id, &k.csr, now).await.unwrap();
        ids.extend([(id, k)]);
    }
    common::set_phase(&e, "n1", "decommissioned").await;
    e.store
        .delete(
            torngat_controller::keys::node_identity(&n("n2")).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    // n3 enrolled again with another key: its member record names the key it had.
    let ident = torngat_controller::keys::node_identity(&n("n3")).unwrap();
    let mut v: serde_json::Value =
        serde_json::from_slice(&e.store.get(&ident).await.unwrap().unwrap().value).unwrap();
    v["spki_sha256"] = "0f".repeat(32).into();
    e.store
        .put(
            ident,
            serde_json::to_vec(&v).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    for (id, k) in &ids {
        let s = renew_peer(&e.store, &e.ca, *id, &k.csr, now)
            .await
            .unwrap_err();
        assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
        assert_eq!(pinned(&e, *id).await, Some(k.hash.clone()), "the pin stays");
    }
}

/// The CSR of the node key of `cfg` (a key file).
fn node_key_csr(cfg: &AgentConfig) -> Vec<u8> {
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        panic!("not a key file");
    };
    let key = torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

/// A member `node` of `kind` (adding), its node enrolled and active, its peer key pinned: its id,
/// the caller as the peer gate admits it (its pinned key), its node's configuration and its peer
/// key.
async fn pinned_member(
    e: &common::Env,
    node: &str,
    kind: MemberKind,
) -> (u64, torngat_peer::auth::Caller, AgentConfig, MemberKey) {
    let cfg = node_cfg(e, node, "active").await;
    let cert = leaf(&cfg);
    let id = torngat_members::create(
        &e.store,
        &NewMember {
            node: n(node),
            kind,
            address: Some("10.0.0.9:7445".parse().unwrap()),
            spki_sha256: torngat_pki::spki_sha256(&cert).unwrap(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let k = member_key();
    torngat_controller::member_certs::issue(
        &e.store,
        &e.ca,
        &n(node),
        &cert,
        &k.csr,
        &[],
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let caller = torngat_peer::auth::Caller {
        id,
        spki_sha256: k.hash.clone(),
    };
    (id, caller, cfg, k)
}

/// The names and extended key usages of a certificate: (DNS names, server auth, client auth, any
/// other usage).
fn profile(der: &[u8]) -> (Vec<String>, bool, bool, bool) {
    let (_, c) = x509_parser::parse_x509_certificate(der).unwrap();
    let names = c
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|g| match g {
            x509_parser::extensions::GeneralName::DNSName(d) => (*d).to_owned(),
            other => format!("{other:?}"),
        })
        .collect();
    let eku = c.extended_key_usage().unwrap().unwrap().value;
    let other = eku.any
        || eku.code_signing
        || eku.email_protection
        || eku.time_stamping
        || eku.ocsp_signing
        || !eku.other.is_empty();
    (names, eku.server_auth, eku.client_auth, other)
}

/// #144 8c, case 22 (`issue_api`, the leader's side of `Cluster.IssueApiCertificate`): an API
/// certificate goes only to a member whose record is `learner` or `ready`, of either kind, for the
/// key the gate admitted it with when that is the key pinned for it, for a CSR whose signature
/// holds, of a P-256 key that is neither that pinned peer key nor its node key. The leaf is
/// `platform.torngat` (#571), server authentication only, 30 days from the leader's clock, for the
/// CSR's key, from the cluster CA. `adding`, `voter`, `removing`, `removed` and no record are
/// refused, and nothing is written to the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_api_certificate_goes_only_to_a_member_for_its_own_key() {
    use torngat_controller::member_certs::issue_api;
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let now = OffsetDateTime::now_utc();
    let api = member_key();
    let set = |id, from, to| {
        let store = e.store.clone();
        async move {
            torngat_members::set_state(&store, id, &[from], to, OffsetDateTime::now_utc())
                .await
                .unwrap();
        }
    };
    for (node, kind) in [
        ("n1", MemberKind::NonVoting),
        ("n2", MemberKind::Controller),
    ] {
        let (id, caller, cfg, peer) = pinned_member(&e, node, kind).await;
        let call = async |caller: &torngat_peer::auth::Caller, csr: &[u8]| {
            issue_api(&e.store, &e.ca, caller, csr, now).await
        };
        let denied = |r: Result<torngat_pki::Issued, tonic::Status>, why: &str| {
            let s = r.unwrap_err();
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{node} {why}: {s}");
        };
        denied(call(&caller, &api.csr).await, "adding");
        set(id, MemberState::Adding, MemberState::Learner).await;
        let writes = e.store.op_counts().1;
        for state in [MemberState::Learner, MemberState::Ready] {
            let got = call(&caller, &api.csr).await.unwrap();
            assert_eq!(torngat_pki::spki_der(&got.cert_der).unwrap(), api.spki);
            assert_eq!(
                profile(&got.cert_der),
                (
                    vec![torngat_pki::PLATFORM_NAME.to_owned()],
                    true,
                    false,
                    false
                ),
                "{node} {state:?}"
            );
            assert!(torngat_pki::issued_by(&got.cert_der, e.ca.cert_der()));
            let v = Validity::of(&got.cert_der).unwrap();
            assert!(v.not_after <= now + torngat_pki::MEMBER_LIFETIME + time::Duration::seconds(1));
            assert!(v.not_after >= now + torngat_pki::MEMBER_LIFETIME - time::Duration::seconds(1));
            let chain = torngat_pki::pem_certs(got.chain_pem.as_bytes()).unwrap();
            assert_eq!(chain, [got.cert_der.clone(), e.ca.cert_der().to_vec()]);
            if state == MemberState::Learner {
                set(id, MemberState::Learner, MemberState::Ready).await;
            }
        }
        // Only the state change between the two was written.
        assert_eq!(
            e.store.op_counts().1,
            writes + 1,
            "{node}: the store was written"
        );
        // Another key than the pinned one: refused, whatever the CSR.
        let stranger = torngat_peer::auth::Caller {
            id,
            spki_sha256: member_key().hash,
        };
        denied(call(&stranger, &api.csr).await, "a key that is not the pin");
        // The CSR: its signature, its key's kind, a key the member uses already.
        let mut bad = api.csr.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        invalid(call(&caller, &bad).await, "a signature that does not hold");
        invalid(call(&caller, &p384_csr()).await, "a key that is not P-256");
        invalid(call(&caller, &peer.csr).await, "the pinned peer key");
        invalid(call(&caller, &node_key_csr(&cfg)).await, "the node key");
        // A voter signs its own; a member being removed, and removed, gets none.
        set(id, MemberState::Ready, MemberState::Voter).await;
        denied(call(&caller, &api.csr).await, "voter");
        set(id, MemberState::Voter, MemberState::Removing).await;
        denied(call(&caller, &api.csr).await, "removing");
        set(id, MemberState::Removing, MemberState::Removed).await;
        denied(call(&caller, &api.csr).await, "removed");
    }
    let nobody = torngat_peer::auth::Caller {
        id: 99,
        spki_sha256: api.hash.clone(),
    };
    let s = issue_api(&e.store, &e.ca, &nobody, &api.csr, now)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    e.store.shutdown().await.unwrap();
}

/// #144 8c: as a peer renewal, an API certificate needs a node still enrolled, with the key its
/// member record names, and not decommissioned: its record and pin alone do not get it one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_api_certificate_is_not_issued_for_a_node_decommissioned_or_not_enrolled() {
    use torngat_controller::member_certs::issue_api;
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let now = OffsetDateTime::now_utc();
    let api = member_key();
    let mut callers = Vec::new();
    for node in ["n1", "n2", "n3"] {
        let (id, caller, _, _) = pinned_member(&e, node, MemberKind::NonVoting).await;
        torngat_members::set_state(
            &e.store,
            id,
            &[MemberState::Adding],
            MemberState::Learner,
            now,
        )
        .await
        .unwrap();
        issue_api(&e.store, &e.ca, &caller, &api.csr, now)
            .await
            .unwrap();
        callers.push(caller);
    }
    common::set_phase(&e, "n1", "decommissioned").await;
    e.store
        .delete(
            torngat_controller::keys::node_identity(&n("n2")).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    // n3 enrolled again with another key: its member record names the key it had.
    let ident = torngat_controller::keys::node_identity(&n("n3")).unwrap();
    let mut v: serde_json::Value =
        serde_json::from_slice(&e.store.get(&ident).await.unwrap().unwrap().value).unwrap();
    v["spki_sha256"] = "0f".repeat(32).into();
    e.store
        .put(
            ident,
            serde_json::to_vec(&v).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    for caller in &callers {
        let s = issue_api(&e.store, &e.ca, caller, &api.csr, now)
            .await
            .unwrap_err();
        assert_eq!(
            s.code(),
            tonic::Code::PermissionDenied,
            "{}: {s}",
            caller.id
        );
    }
    e.store.shutdown().await.unwrap();
}

/// #144 8c: the leader's signer takes one API certificate request a minute per member, refused or
/// not, in a count of its own: a peer renewal in the same minute is not held back by it. A
/// request the store did not answer is given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_api_certificate_is_asked_once_a_minute_apart_from_the_peer_renewal() {
    use torngat_controller::member_certs::{api_signer, renewal_signer};
    let e = env(Vec::new(), false).await;
    first(&e).await;
    let api = member_key();
    let (id, caller, _, peer) = pinned_member(&e, "n1", MemberKind::NonVoting).await;
    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Adding],
        MemberState::Learner,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let signer = api_signer(e.store.clone(), e.ca.clone());
    let renewal = renewal_signer(e.store.clone(), e.ca.clone());
    // The store does not confirm the leadership: unavailable, and given back.
    e.store.refuse_confirmations(true);
    let s = signer(caller.clone(), api.csr.clone()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s}");
    e.store.refuse_confirmations(false);
    let chain = signer(caller.clone(), api.csr.clone()).await.unwrap();
    assert_eq!(peer_hash(&chain), api.hash);
    let s = signer(caller.clone(), api.csr.clone()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s}");
    // A refusal counts too: another member's attempt refused (still adding), then held back.
    let (_, other, _, _) = pinned_member(&e, "n2", MemberKind::NonVoting).await;
    let s = signer(other.clone(), api.csr.clone()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    let s = signer(other, api.csr.clone()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s}");
    // The peer renewal of the same member, in the same minute.
    let renewed = renewal(id, peer.csr.clone()).await.unwrap();
    assert_eq!(peer_hash(&renewed), peer.hash);
    e.store.shutdown().await.unwrap();
}

//! Member certificates over the control connection (`IssueMemberCertificates`): only to a node with
//! a member record that is not removed, recorded for the key it calls with; the key is the
//! connection's, the name its identity's, the dates the controller's. And the address a node's
//! control connection comes from, recorded at `Register` as the controller sees it.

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

async fn ask(cfg: &AgentConfig, node: &str) -> Result<MemberCertificates, tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.issue_member_certificates(MemberCertificatesRequest {
        api_version: API_VERSION.into(),
        node: node.into(),
    })
    .await
    .map(tonic::Response::into_inner)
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
    denied(ask(&n0, "").await, "no record");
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
    denied(ask(&n5, "").await, "another node's record only");

    // Its record: its peer certificate, for the key of the connection, its own name, 30 days
    // from the controller's clock, from the cluster CA; and its Raft id.
    let id = member(&e, "n1", spki.clone()).await;
    // A request naming another node is refused (before the minute's attempt is spent).
    denied(ask(&n1, "c1").await, "another node's name");
    let before = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let got = ask(&n1, "n1").await.unwrap();
    let after = OffsetDateTime::now_utc() + time::Duration::seconds(1);
    assert_eq!(got.member_id, id);
    let chain = torngat_pki::pem_certs(got.peer_chain_pem.as_bytes()).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], e.ca.cert_der());
    let peer = &chain[0];
    assert_eq!(torngat_pki::member::peer_name(peer).unwrap(), n("n1"));
    assert_eq!(
        torngat_pki::spki_sha256(peer).unwrap(),
        spki,
        "the connection's key"
    );
    assert!(torngat_pki::issued_by(peer, e.ca.cert_der()));
    let v = Validity::of(peer).unwrap();
    // 30 days from the controller's clock (and valid now: the CA dates it a little back).
    let lifetime = torngat_pki::MEMBER_LIFETIME;
    assert!(
        v.not_after >= before + lifetime && v.not_after <= after + lifetime,
        "{v:?}"
    );
    assert!(v.contains(OffsetDateTime::now_utc()), "{v:?}");
    // Renewal is the same call, at most once a minute per node.
    let s = ask(&n1, "").await.unwrap_err();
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
    let s = ask(&n2, "").await.unwrap_err();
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
    let s = ask(&n4, "n4").await.unwrap_err();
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
    assert_eq!(ask(&n7, "n7").await.unwrap().member_id, id7);

    // A record for another key than the one the node calls with (its identity's).
    let n3 = node_cfg(&e, "n3", "active").await;
    member(&e, "n3", "ab".repeat(32)).await;
    let s = ask(&n3, "").await.unwrap_err();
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
    denied(ask(&impostor, "n1").await, "another key with n1's name");
    e.store.shutdown().await.unwrap();
}

/// `Register` keeps, in the node's status, the address its control connection came from as the
/// controller saw it, and drops what the node reports of it, or of its member record.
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
    });
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
    })
    .await
    .unwrap();
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n("n1")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let node: Node = serde_json::from_slice(&v.value).unwrap();
    assert_eq!(
        node.status.control_address,
        Some("127.0.0.1".parse().unwrap())
    );
    assert_eq!(node.status.member, None);
    assert_eq!(node.status.agent_version.as_deref(), Some("x"));
    e.store.shutdown().await.unwrap();
}

/// A node that registers again with an unchanged report writes nothing, its control connection's
/// address included: reports that change nothing cost no Raft write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchanged_registration_writes_nothing() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let request = || RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&serde_json::json!({"agent_version": "x"})).unwrap(),
    };
    c.register(request()).await.unwrap();
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let first = e.store.get(&key).await.unwrap().unwrap();
    let node: Node = serde_json::from_slice(&first.value).unwrap();
    assert_eq!(
        node.status.control_address,
        Some("127.0.0.1".parse().unwrap())
    );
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
/// member certificates for its new key once the restore rewrote its record.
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
    torngat_members::restore_first(&e.store, &n("n1"), &spki, None, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let got = ask(&n1, "n1").await.unwrap();
    assert_eq!(got.member_id, 1);
    let chain = torngat_pki::pem_certs(got.peer_chain_pem.as_bytes()).unwrap();
    assert_eq!(torngat_pki::spki_sha256(&chain[0]).unwrap(), spki);
    e.store.shutdown().await.unwrap();
}

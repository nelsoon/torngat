//! Node certificate renewal over the control connection (`RenewCertificate`): only for the
//! authenticated node, its enrolled key, while it is enrolled and not decommissioned, at most one a
//! minute; and a running agent that renews before expiry, keeping its session.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{Env, env, n, node_cfg_valid, set_phase};
use time::OffsetDateTime;
use torngat_agent::AgentConfig;
use torngat_controller::identity;
use torngat_pki::Validity;
use torngat_proto::API_VERSION;
use torngat_proto::v1::{RegisterRequest, RenewCertificateRequest};

const DAY: time::Duration = time::Duration::days(1);

/// Whole seconds, as certificates hold.
fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now - time::Duration::nanoseconds(now.nanosecond().into())
}

/// Past two thirds of its lifetime, still valid.
fn late() -> Validity {
    let now = now();
    Validity {
        not_before: now - DAY * 3,
        not_after: now + DAY,
    }
}

fn key_pem(cfg: &AgentConfig) -> String {
    // Other kinds exist only with the `tpm` feature.
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    String::from_utf8(pem.clone()).unwrap()
}

fn csr_of(cfg: &AgentConfig) -> Vec<u8> {
    let key = torngat_pki::ca::parse_node_key(&key_pem(cfg)).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

fn leaf(pem: &[u8]) -> Vec<u8> {
    torngat_pki::pem_certs(pem).unwrap().remove(0)
}

async fn renew(cfg: &AgentConfig, csr: Vec<u8>) -> Result<String, tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.renew_certificate(RenewCertificateRequest {
        api_version: API_VERSION.into(),
        csr_der: csr,
    })
    .await
    .map(|r| r.into_inner().cert_chain_pem)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_renews_its_certificate_for_its_key_only() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg_valid(&e, "n1", "active", late()).await;
    let before = e.identity("n1").await;

    // Another key: refused, nothing changed. (Each node has one attempt a minute, refused or not.)
    let n3 = node_cfg_valid(&e, "n3", "active", late()).await;
    let n3_before = e.identity("n3").await;
    let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    let s = renew(&n3, other).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert_eq!(e.identity("n3").await, n3_before);
    // A malformed CSR too.
    let n2 = node_cfg_valid(&e, "n2", "active", late()).await;
    let s = renew(&n2, b"junk".to_vec()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::InvalidArgument, "{s}");

    // Its own key: a new certificate for it and its name, from the cluster CA.
    let chain = renew(&cfg, csr_of(&cfg)).await.unwrap();
    let new = leaf(chain.as_bytes());
    let old = leaf(&cfg.cert_pem);
    assert_eq!(
        torngat_pki::spki_sha256(&new).unwrap(),
        before.spki_sha256,
        "same key"
    );
    assert_eq!(
        torngat_pki::subject(&new).unwrap(),
        torngat_pki::subject(&old).unwrap()
    );
    assert!(torngat_pki::issued_by(&new, e.ca.cert_der()));
    let v = Validity::of(&new).unwrap();
    assert!(v.not_after > late().not_after);
    let after = e.identity("n1").await;
    assert_eq!(after.not_after, v.not_after, "newest expiry recorded");
    assert_eq!(after.issue_time, before.issue_time, "enrollment time kept");
    assert_eq!(after.spki_sha256, before.spki_sha256);

    // At most one a minute.
    let s = renew(&cfg, csr_of(&cfg)).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decommissioned_or_removed_nodes_get_no_certificate() {
    let e = env(Vec::new(), false).await;
    // Being removed: decommissioned first.
    let cfg = node_cfg_valid(&e, "n1", "active", late()).await;
    set_phase(&e, "n1", "decommissioned").await;
    let s = renew(&cfg, csr_of(&cfg)).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");

    // Removed: its identity is gone, so it is not even authenticated.
    let cfg = node_cfg_valid(&e, "n2", "active", late()).await;
    let ikey = torngat_controller::keys::node_identity(&n("n2")).unwrap();
    e.store
        .delete(ikey, torngat_store::Precondition::None)
        .await
        .unwrap();
    let s = renew(&cfg, csr_of(&cfg)).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");

    // Removed while the certificate is being made: no certificate.
    let cfg = node_cfg_valid(&e, "n3", "active", late()).await;
    let current = identity::identity_record(&e.store, &n("n3")).await.unwrap();
    let ikey = torngat_controller::keys::node_identity(&n("n3")).unwrap();
    e.store
        .delete(ikey.clone(), torngat_store::Precondition::None)
        .await
        .unwrap();
    let r = identity::reissue(&e.store, &e.ca, &n("n3"), &csr_of(&cfg), current, now()).await;
    assert!(matches!(r, Err(identity::ResignError::Changed)), "{r:?}");
    assert!(
        e.store.get(&ikey).await.unwrap().is_none(),
        "not made again"
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_cannot_set_its_certificate_status() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg_valid(&e, "n1", "active", late()).await;
    let status = serde_json::json!({
        "certificate": {"expire_time": "2099-01-01T00:00:00Z",
                        "renew_time": "2098-01-01T00:00:00Z", "warning": false}});
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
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
    let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    assert_eq!(node.status.certificate, None);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiring_certificates_are_warned_about() {
    let e = env(Vec::new(), false).await;
    node_cfg_valid(&e, "fresh", "active", Validity::starting(now(), DAY * 365)).await;
    node_cfg_valid(&e, "late", "active", late()).await;
    let warned = identity::warn_expiring_once(&e.store, now()).await.unwrap();
    assert_eq!(warned, 1);
    e.store.shutdown().await.unwrap();
}

/// When the node's record was last written by a registration (never: the epoch).
async fn registered(e: &Env, node: &str) -> OffsetDateTime {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    node.metadata
        .update_time
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Waits until `cond` holds, at most until `deadline`.
async fn until(what: &str, deadline: OffsetDateTime, mut cond: impl AsyncFnMut() -> bool) {
    while !cond().await {
        assert!(OffsetDateTime::now_utc() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_node_renews_before_expiry_and_keeps_its_session() {
    let e = env(Vec::new(), false).await;
    // Due after 20 s, expired after 30 s.
    let start = now();
    let v = Validity {
        not_before: start,
        not_after: start + time::Duration::seconds(30),
    };
    let mut cfg = node_cfg_valid(&e, "n1", "active", v).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    std::fs::write(&path, &cfg.cert_pem).unwrap();
    cfg.cert_path = Some(path.clone());
    let first = cfg.cert_pem.clone();
    tokio::spawn(torngat_agent::run(
        cfg,
        torngat_agent::FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    let margin = time::Duration::seconds(30);
    until("never registered", v.not_after, async || {
        registered(&e, "n1").await != OffsetDateTime::UNIX_EPOCH
    })
    .await;
    // Renewed over its connection before expiry, and kept on disk.
    until("never renewed", v.not_after, async || {
        std::fs::read(&path).unwrap() != first
    })
    .await;
    let renewed_at = OffsetDateTime::now_utc();
    assert!(renewed_at < v.not_after, "renewed before expiry");
    let new = leaf(&std::fs::read(&path).unwrap());
    assert_eq!(
        e.identity("n1").await.not_after,
        Validity::of(&new).unwrap().not_after
    );
    // The session goes on: no new registration until the old certificate expires.
    let session = registered(&e, "n1").await;
    assert!(session < renewed_at);
    tokio::time::sleep(
        Duration::try_from(v.not_after - OffsetDateTime::now_utc() - time::Duration::seconds(1))
            .unwrap_or_default(),
    )
    .await;
    assert_eq!(registered(&e, "n1").await, session, "same session");
    // Then it connects with the new one, without anything else to do.
    until(
        "never came back with the new certificate",
        v.not_after + margin,
        async || registered(&e, "n1").await > v.not_after,
    )
    .await;
    e.store.shutdown().await.unwrap();
}

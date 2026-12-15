//! The leadership guard of the actions that use the CA, against a leader just deposed: its store
//! still answers reads and writes, but refuses the leadership confirmation
//! (`Store::refuse_confirmations`). Each action is refused then, and works again once confirmed.
//! A follower is refused earlier, at its first linearizable read; these tests are what pins the
//! guard itself. (Joins: `tests/join.rs`; volume keys: `tests/storage.rs`; backups:
//! `crates/torngatd/src/backup.rs`; the scheduler: `tests/leadership.rs`.)

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{env_with, n};
use rcgen::{CertificateParams, KeyPair};
use time::OffsetDateTime;
use torngat_api::node::MemberKind;
use torngat_controller::identity::{self, ResignError};
use torngat_pki::{KeyStorage, NodeIdentity};
use torngat_store::StoreError;

fn csr(key: &KeyPair) -> Vec<u8> {
    CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(key)
        .unwrap()
        .der()
        .to_vec()
}

/// A node certificate (`RenewCertificate`, `RenewWithToken`, the controller's own node: all
/// through `identity::reissue`) is signed only once the leadership is confirmed: refused, its
/// identity unchanged, while it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_certificate_is_signed_only_by_the_confirmed_leader() {
    let e = env_with(Vec::new(), false, false).await;
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = csr(&key);
    let now = OffsetDateTime::now_utc();
    let ident = NodeIdentity {
        spki_sha256: torngat_pki::ca::csr_spki_sha256(&csr).unwrap(),
        key_storage: KeyStorage::File,
        issue_time: now,
        not_after: now + time::Duration::days(365),
        ek_sha256: None,
        ak_sha256: None,
        renewal_token: None,
        node_uid: Some(uuid::Uuid::now_v7()),
    };
    identity::enroll(&e.store, &n("n2"), &ident).await.unwrap();
    let current = identity::identity_record(&e.store, &n("n2")).await.unwrap();
    e.store.refuse_confirmations(true);
    let r = identity::reissue(&e.store, &e.ca, &n("n2"), &csr, current.clone(), now).await;
    assert!(
        matches!(r, Err(ResignError::Store(StoreError::NotLeader { .. }))),
        "{:?}",
        r.err()
    );
    let after = identity::identity_record(&e.store, &n("n2")).await.unwrap();
    assert_eq!(after.revision, current.revision, "nothing written");
    e.store.refuse_confirmations(false);
    identity::reissue(&e.store, &e.ca, &n("n2"), &csr, current, now)
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// A member's peer certificate is signed only once the leadership is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_certificate_is_signed_only_by_the_confirmed_leader() {
    let e = env_with(Vec::new(), false, false).await;
    let key = torngat_pki::ca::node_key().unwrap();
    let cert = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec();
    let now = OffsetDateTime::now_utc();
    torngat_members::init_first(
        &e.store,
        torngat_members::NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: None,
            spki_sha256: torngat_pki::spki_sha256(&cert).unwrap(),
        },
        now,
    )
    .await
    .unwrap();
    // Its own peer key's CSR (#144 S1-3): nothing is pinned while the leadership is not confirmed.
    let peer_csr = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    e.store.refuse_confirmations(true);
    let r = torngat_controller::member_certs::issue(
        &e.store,
        &e.ca,
        &n("c1"),
        &cert,
        &peer_csr,
        &[],
        now,
    )
    .await;
    assert_eq!(r.err().map(|s| s.code()), Some(tonic::Code::Unavailable));
    let pins = torngat_members::read(&e.store).await.unwrap();
    assert_eq!(pins.pin(1), None, "nothing pinned");
    e.store.refuse_confirmations(false);
    let issued = torngat_controller::member_certs::issue(
        &e.store,
        &e.ca,
        &n("c1"),
        &cert,
        &peer_csr,
        &[],
        now,
    )
    .await
    .unwrap();
    assert_eq!(issued.id, 1);
    e.store.shutdown().await.unwrap();
}

/// #144 8c: a member's API certificate (`issue_api`, the leader's side of
/// `Cluster.IssueApiCertificate`) is signed only once the leadership is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_confirmed_leader_issues_an_api_certificate() {
    let e = env_with(Vec::new(), false, false).await;
    let now = OffsetDateTime::now_utc();
    torngat_members::init_first(
        &e.store,
        torngat_members::NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        now,
    )
    .await
    .unwrap();
    let cfg = common::node_cfg(&e, "n1", "active").await;
    let cert = torngat_pki::pem_certs(&cfg.cert_pem).unwrap().remove(0);
    let id = torngat_members::create(
        &e.store,
        &torngat_members::NewMember {
            node: n("n1"),
            kind: MemberKind::NonVoting,
            address: Some("10.0.0.9:7445".parse().unwrap()),
            spki_sha256: torngat_pki::spki_sha256(&cert).unwrap(),
        },
        now,
    )
    .await
    .unwrap();
    let peer = torngat_pki::ca::node_key().unwrap();
    let peer_csr = torngat_pki::ca::node_csr(&peer).unwrap();
    torngat_controller::member_certs::issue(&e.store, &e.ca, &n("n1"), &cert, &peer_csr, &[], now)
        .await
        .unwrap();
    torngat_members::set_state(
        &e.store,
        id,
        &[torngat_api::node::MemberState::Adding],
        torngat_api::node::MemberState::Learner,
        now,
    )
    .await
    .unwrap();
    let caller = torngat_peer::auth::Caller {
        id,
        spki_sha256: torngat_pki::ca::csr_spki_sha256(&peer_csr).unwrap(),
    };
    let api_csr = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    let issue =
        || torngat_controller::member_certs::issue_api(&e.store, &e.ca, &caller, &api_csr, now);
    e.store.refuse_confirmations(true);
    assert_eq!(
        issue().await.err().map(|s| s.code()),
        Some(tonic::Code::Unavailable)
    );
    e.store.refuse_confirmations(false);
    issue().await.unwrap();
    e.store.shutdown().await.unwrap();
}

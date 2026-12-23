//! Enrollment end to end: join token → pinned CA discovery → CSR → certificate → running agent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Env, env, n, set_policy};
use torngat_agent::inventory::DiskProtection;
use torngat_agent::join::{Enrolled, JoinError};
use torngat_agent::{AgentConfig, FakeRuntime, NodeKey};
use torngat_api::Name;
use torngat_controller::keys;
use torngat_pki::{CaHash, JoinToken};
use torngat_proto::API_VERSION;
use torngat_proto::v1::{JoinRequest, RootDisk, TpmJoinRequest};
use torngat_store::Precondition;

fn fresh_key() -> String {
    torngat_pki::ca::node_key().unwrap().serialize_pem()
}

async fn join_with(
    addr: &str,
    token: &str,
    node: &Name,
    key_pem: &str,
    resume: bool,
) -> Result<Enrolled, JoinError> {
    let key = NodeKey::File(key_pem.as_bytes().to_vec());
    torngat_agent::join::join(addr, token, node, &key, resume, DiskProtection::NoMarker).await
}

/// Joins with a fresh key.
async fn join(addr: &str, token: &str, node: &Name) -> Result<Enrolled, JoinError> {
    join_with(addr, token, node, &fresh_key(), false).await
}

const DAY: time::Duration = time::Duration::hours(24);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_then_run_as_an_enrolled_node() {
    let e = env(Vec::new(), false).await;
    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    let creds = join_with(&e.join, &text, &n("n2"), &key, false)
        .await
        .unwrap();
    assert!(!e.token_exists(&text).await, "token must be consumed");
    assert!(creds.ca_pem.contains("BEGIN CERTIFICATE"));

    // The new credentials work on the control endpoint.
    tokio::spawn(torngat_agent::run(
        AgentConfig {
            controller_url: format!("https://{}", e.control),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: creds.ca_pem.into_bytes(),
            cert_pem: creds.cert_chain_pem.into_bytes(),
            key: NodeKey::File(key.into_bytes()),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy::AGENT,
            member: None,
            follow: None,
        },
        FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    e.wait_active("n2").await;

    // Single use.
    let err = join(&e.join, &text, &n("n3")).await.unwrap_err();
    assert!(matches!(err, JoinError::Refused(_)), "{err}");
    // A name is enrolled once: a fresh token cannot take over n2, and is not burned trying.
    let other = e.token(None, DAY, None).await;
    let err = join(&e.join, &other, &n("n2")).await.unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("in use")),
        "{err}"
    );
    assert!(e.token_exists(&other).await);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_tokens_are_refused_without_burning_good_ones() {
    let e = env(Vec::new(), false).await;
    let text = e.token(Some("n2"), DAY, None).await;

    // Wrong secret.
    let (t, ca) = JoinToken::parse(&text).unwrap();
    let mut parts: Vec<String> = text.split('.').map(str::to_owned).collect();
    parts[2] = "0".repeat(64);
    let forged = parts.join(".");
    assert!(matches!(
        join(&e.join, &forged, &n("n2")).await.unwrap_err(),
        JoinError::Refused(_)
    ));
    // Bound to another node.
    assert!(matches!(
        join(&e.join, &text, &n("n3")).await.unwrap_err(),
        JoinError::Refused(_)
    ));
    // Unknown id.
    let unknown = JoinToken::generate().unwrap().encode(&ca);
    assert!(matches!(
        join(&e.join, &unknown, &n("n2")).await.unwrap_err(),
        JoinError::Refused(_)
    ));
    // A CA pin that does not match: refused before anything is sent.
    let wrong_ca = t.encode(&CaHash([9; 32]));
    assert!(matches!(
        join(&e.join, &wrong_ca, &n("n2")).await.unwrap_err(),
        JoinError::CaMismatch
    ));
    // A malformed CSR does not burn the token.
    let ca_pem = e.ca.cert_pem().to_owned();
    let raw = |csr: Vec<u8>| {
        let ca_pem = ca_pem.clone();
        let addr = e.join.clone();
        let req = JoinRequest {
            api_version: API_VERSION.into(),
            token_id: t.id().into(),
            token_secret: t.secret().to_vec(),
            node_name: "n2".into(),
            csr_der: csr,
        };
        async move {
            common::join_client(&addr, ca_pem.as_bytes(), std::net::Ipv4Addr::LOCALHOST)
                .await
                .join(req)
                .await
                .unwrap_err()
                .code()
        }
    };
    assert_eq!(raw(b"junk".to_vec()).await, tonic::Code::InvalidArgument);
    assert!(e.token_exists(&text).await);

    // The real thing still works.
    join(&e.join, &text, &n("n2")).await.unwrap();

    // Expired.
    let expired = e.token(None, time::Duration::seconds(-1), None).await;
    assert!(matches!(
        join(&e.join, &expired, &n("n4")).await.unwrap_err(),
        JoinError::Refused(_)
    ));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_enrolls_exactly_one_node_under_concurrency() {
    let e = env(Vec::new(), false).await;
    let text = e.token(None, DAY, None).await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (addr, text) = (e.join.clone(), text.clone());
        tasks.push(tokio::spawn(async move {
            join(&addr, &text, &n(&format!("c{i}"))).await.is_ok()
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_tokens_are_cleaned_up() {
    let e = env(Vec::new(), false).await;
    let expired = e.token(None, time::Duration::seconds(-1), None).await;
    let live = e.token(None, DAY, None).await;
    // The controller runs this pass on a slow timer (its first run may already have caught the
    // token); call it directly.
    let removed = torngat_controller::expire_join_tokens_once(&e.store)
        .await
        .unwrap();
    assert!(removed <= 1);
    assert!(!e.token_exists(&expired).await);
    assert!(e.token_exists(&live).await);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_answer_can_be_retried_with_the_same_key() {
    let e = env(Vec::new(), false).await;
    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    let first = join_with(&e.join, &text, &n("n2"), &key, false)
        .await
        .unwrap();
    assert!(!e.token_exists(&text).await);
    // Same key, used-up token, resuming: a new certificate for the same key.
    let again = join_with(&e.join, &text, &n("n2"), &key, true)
        .await
        .unwrap();
    let spki = |c: &str| {
        let der = pem::parse_many(c).unwrap().remove(0);
        torngat_pki::spki_sha256(der.contents()).unwrap()
    };
    assert_eq!(spki(&first.cert_chain_pem), spki(&again.cert_chain_pem));
    // Another key cannot use that path.
    assert!(matches!(
        join_with(&e.join, &text, &n("n2"), &fresh_key(), true)
            .await
            .unwrap_err(),
        JoinError::Refused(_)
    ));
    // Only shortly after enrollment: it is a retry, not a token-less renewal.
    let ikey = keys::node_identity(&n("n2")).unwrap();
    let v = e.store.get(&ikey).await.unwrap().unwrap();
    let mut rec: torngat_pki::NodeIdentity = serde_json::from_slice(&v.value).unwrap();
    rec.issue_time -= torngat_controller::join::RETRY_WINDOW;
    e.store
        .put(
            ikey,
            serde_json::to_vec(&rec).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
    assert!(matches!(
        join_with(&e.join, &text, &n("n2"), &key, true)
            .await
            .unwrap_err(),
        JoinError::Refused(_)
    ));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_for_one_name_burns_only_the_winning_token() {
    let e = env(Vec::new(), false).await;
    let mut texts = Vec::new();
    for _ in 0..6 {
        texts.push(e.token(None, DAY, None).await);
    }
    let mut tasks = Vec::new();
    for t in &texts {
        let (addr, t) = (e.join.clone(), t.clone());
        tasks.push(tokio::spawn(async move {
            join(&addr, &t, &n("same")).await.is_ok()
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    let mut left = 0;
    for t in &texts {
        left += usize::from(e.token_exists(t).await);
    }
    assert_eq!(left, texts.len() - 1, "losing tokens must survive");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tpm_required_cluster_refuses_file_keys() {
    let e = env(Vec::new(), false).await;
    set_policy(&e.store, true).await;
    let text = e.token(None, DAY, None).await;
    let err = join(&e.join, &text, &n("n2")).await.unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("requires TPM")),
        "{err}"
    );
    assert!(
        e.token_exists(&text).await,
        "a refused join must not burn the token"
    );
    // No policy recorded at all means required too.
    e.store
        .delete(keys::tpm_policy().unwrap(), Precondition::None)
        .await
        .unwrap();
    assert!(join(&e.join, &text, &n("n2")).await.is_err());
    e.store.shutdown().await.unwrap();
}

/// `BeginTpmJoin` as a node sends it, with `root_disk` as given (0: a node of the release before
/// the field), a real CSR and no real TPM: a request that gets past the root disk check is then
/// refused by the attestation, which tells the two apart. The answer's code and message.
async fn begin_tpm_join(e: &Env, token: &str, root_disk: i32) -> (tonic::Code, String) {
    let (t, _) = JoinToken::parse(token).unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .der()
        .to_vec();
    let s = common::join_client(
        &e.join,
        e.ca.cert_pem().as_bytes(),
        std::net::Ipv4Addr::LOCALHOST,
    )
    .await
    .begin_tpm_join(TpmJoinRequest {
        api_version: API_VERSION.into(),
        token_id: t.id().into(),
        token_secret: t.secret().to_vec(),
        node_name: "n2".into(),
        csr_der: csr,
        ek_cert_der: b"not a certificate".to_vec(),
        ak_public: vec![],
        node_key_public: vec![],
        root_disk,
    })
    .await
    .unwrap_err();
    (s.code(), s.message().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_tpms_are_required_a_node_whose_root_is_not_sealed_is_refused() {
    let e = env(Vec::new(), true).await;
    let text = e.token(None, DAY, None).await;
    let passed = |(code, m): (tonic::Code, String)| {
        assert_eq!(code, tonic::Code::PermissionDenied, "{m}");
        assert!(m.starts_with("TPM attestation refused"), "{m}");
    };
    // Refused before the challenge, with what to do; the token is not spent.
    let (code, m) = begin_tpm_join(&e, &text, RootDisk::Provisional as i32).await;
    assert_eq!(code, tonic::Code::FailedPrecondition);
    assert_eq!(
        m,
        "this cluster requires TPMs, and the node's root file system is not sealed to its TPM \
         yet: run torngat-seal-root on the node, then join again"
    );
    let (code, m) = begin_tpm_join(&e, &text, RootDisk::Unprotected as i32).await;
    assert_eq!(code, tonic::Code::FailedPrecondition);
    assert_eq!(
        m,
        "this cluster requires TPMs, and the node's root file system has its key on the boot \
         partition, as it was made without a TPM: reinstall the node with its TPM turned on"
    );
    assert!(e.token_exists(&text).await);
    // Sealed (no marker), and a node of the previous release, which does not say: accepted.
    passed(begin_tpm_join(&e, &text, RootDisk::NoMarker as i32).await);
    passed(begin_tpm_join(&e, &text, RootDisk::Unstated as i32).await);
    // A value no release defines: refused as malformed.
    let (code, _) = begin_tpm_join(&e, &text, 42).await;
    assert_eq!(code, tonic::Code::InvalidArgument);
    // A cluster that does not require TPMs accepts every root.
    set_policy(&e.store, false).await;
    for disk in [RootDisk::Provisional, RootDisk::Unprotected] {
        passed(begin_tpm_join(&e, &text, disk as i32).await);
    }
    // And still refuses a value no release defines.
    let (code, _) = begin_tpm_join(&e, &text, 42).await;
    assert_eq!(code, tonic::Code::InvalidArgument);
    assert!(e.token_exists(&text).await);
    e.store.shutdown().await.unwrap();
}

/// The TPM vendor roots are read from the store: roots that are missing or that this version does
/// not read refuse every TPM join (fail closed: `INTERNAL`, a token pinned to the TPM too), and
/// spend no token; roots that read again are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tpm_join_fails_closed_when_the_roots_cannot_be_read() {
    let e = env(Vec::new(), false).await;
    let text = e.token(None, DAY, None).await;
    let pinned = e.token(None, DAY, Some("a".repeat(64))).await;
    let roots = torngat_controller::tpm_roots::key().unwrap();
    e.store
        .put(
            roots.clone(),
            br#"{"version":2,"roots":[]}"#.to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    for t in [&text, &pinned] {
        let (code, _) = begin_tpm_join(&e, t, RootDisk::NoMarker as i32).await;
        assert_eq!(code, tonic::Code::Internal);
        assert!(e.token_exists(t).await);
    }
    // Readable again (after the cached value's age): the join gets to the endorsement check.
    e.store
        .put(
            roots.clone(),
            torngat_controller::tpm_roots::encode(&[]).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let end = tokio::time::Instant::now() + torngat_store::cached::MAX_AGE * 3;
    loop {
        let (code, m) = begin_tpm_join(&e, &text, RootDisk::NoMarker as i32).await;
        if code == tonic::Code::PermissionDenied {
            assert!(m.starts_with("TPM attestation refused"), "{m}");
            break;
        }
        assert_eq!(code, tonic::Code::Internal);
        assert!(
            tokio::time::Instant::now() < end,
            "the roots were never read again"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    e.store.delete(roots, Precondition::None).await.unwrap();
    tokio::time::sleep(torngat_store::cached::MAX_AGE).await;
    let (code, _) = begin_tpm_join(&e, &text, RootDisk::NoMarker as i32).await;
    assert_eq!(code, tonic::Code::Internal, "no roots at all: refused");
    assert!(e.token_exists(&text).await);
    e.store.shutdown().await.unwrap();
}

/// A just-deposed leader (its store still reads and writes, but refuses the leadership
/// confirmation) signs no node certificate: a join is refused ("no controller leads now") and its
/// token kept, a resumed join too; once confirmed again both work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joins_are_signed_only_by_the_confirmed_leader() {
    let e = env(Vec::new(), false).await;
    let key = fresh_key();
    let first = e.token(None, DAY, None).await;
    join_with(&e.join, &first, &n("n2"), &key, false)
        .await
        .unwrap();
    let text = e.token(None, DAY, None).await;
    e.store.refuse_confirmations(true);
    let retry = |r: Result<Enrolled, JoinError>| match r {
        Err(JoinError::Refused(m)) => assert_eq!(
            m,
            "no controller leads now, or this one cannot reach it: run the command again"
        ),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a certificate from a leader not confirmed"),
    };
    retry(join(&e.join, &text, &n("n3")).await);
    assert!(e.token_exists(&text).await);
    retry(join_with(&e.join, &first, &n("n2"), &key, true).await);
    e.store.refuse_confirmations(false);
    join_with(&e.join, &first, &n("n2"), &key, true)
        .await
        .unwrap();
    join(&e.join, &text, &n("n3")).await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// The join endpoint's transport limit is raised for the boot log of `FinishTpmJoin` only: every
/// other join message over 16 KiB is refused before it is decoded (`INVALID_ARGUMENT`, "a message
/// of more than 16384 bytes"), and a `TpmJoinAnswer` of that size is decoded and reaches its
/// handler (here: no such challenge).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_tpm_join_answer_may_exceed_16_kib() {
    use torngat_proto::v1::{RenewWithTokenRequest, ResumeJoinRequest, TpmJoinAnswer};
    let e = env(Vec::new(), false).await;
    let mut c = common::join_client(
        &e.join,
        e.ca.cert_pem().as_bytes(),
        std::net::Ipv4Addr::LOCALHOST,
    )
    .await;
    let big = vec![0x30; 17 * 1024];
    let too_large = |s: tonic::Status| {
        assert_eq!(s.code(), tonic::Code::InvalidArgument, "{s}");
        assert!(
            s.message().contains("a message of more than 16384 bytes"),
            "{s}"
        );
    };
    too_large(
        c.join(JoinRequest {
            api_version: API_VERSION.into(),
            csr_der: big.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err(),
    );
    too_large(
        c.begin_tpm_join(TpmJoinRequest {
            api_version: API_VERSION.into(),
            ek_cert_der: big.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err(),
    );
    too_large(
        c.resume_join(ResumeJoinRequest {
            api_version: API_VERSION.into(),
            csr_der: big.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err(),
    );
    too_large(
        c.renew_with_token(RenewWithTokenRequest {
            api_version: API_VERSION.into(),
            csr_der: big.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err(),
    );
    let s = c
        .finish_tpm_join(TpmJoinAnswer {
            challenge_id: "none".into(),
            boot: Some(torngat_proto::v1::BootQuote {
                event_log: big,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s}");
    assert!(s.message().contains("unknown or expired challenge"), "{s}");
    e.store.shutdown().await.unwrap();
}

/// What a join whose write was not confirmed answers (`UNAVAILABLE`).
const NOT_CONFIRMED: &str = "the join was not confirmed: run `torngatd join` again; the same token \
                             works if the node was not enrolled";

/// The store key of the token `text`.
fn token_key(text: &str) -> torngat_store::Key {
    let (t, _) = JoinToken::parse(text).unwrap();
    keys::join_token(t.id()).unwrap()
}

/// `Join` as a node sends it, with the key `key_pem` and the token `text`, through a client of
/// this test (no deadline of its own): the controller's answer as it is.
async fn raw_join(
    e: &Env,
    text: &str,
    node: &str,
    key_pem: &str,
) -> Result<torngat_proto::v1::JoinResponse, tonic::Status> {
    let (t, _) = JoinToken::parse(text).unwrap();
    let csr = NodeKey::File(key_pem.as_bytes().to_vec()).csr().unwrap();
    common::join_client(
        &e.join,
        e.ca.cert_pem().as_bytes(),
        std::net::Ipv4Addr::LOCALHOST,
    )
    .await
    .join(JoinRequest {
        api_version: API_VERSION.into(),
        token_id: t.id().into(),
        token_secret: t.secret().to_vec(),
        node_name: node.into(),
        csr_der: csr,
    })
    .await
    .map(tonic::Response::into_inner)
}

/// Whether the token `text` is there and whether `node` is enrolled, read once the store answers
/// reads again. Both from one view: with a read of each, a join's one write that landed between
/// them showed the token still there beside the node enrolled (#139).
async fn token_and_identity(e: &Env, text: &str, node: &str) -> (bool, bool) {
    let (token, ident) = (token_key(text), keys::node_identity(&n(node)).unwrap());
    let both = [
        keys::join_tokens().unwrap(),
        keys::node_identities().unwrap(),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        match e.store.read_prefixes(&both).await {
            Ok((rows, _)) => {
                let there = |key| rows.iter().any(|(k, _)| k == key);
                return (there(&token), there(&ident));
            }
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the store never answered: {e}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One write per join (#258): a watch on the tokens and the identities sees the token's delete and
/// the identity's put as one group of changes, at one revision, and the store is asked for one
/// write. Two writes at two revisions, as before, let a cut between them (a stop, a leader change)
/// spend the token without enrolling the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_spends_its_token_and_enrolls_the_node_in_one_write() {
    // No passes: nothing else writes while the writes are counted.
    let e = common::env_with(Vec::new(), false, false).await;
    let text = e.token(None, DAY, None).await;
    let mut watch = e.store.watch_any(vec![
        keys::join_tokens().unwrap(),
        keys::node_identities().unwrap(),
    ]);
    let (_, before) = e.store.op_counts();
    join(&e.join, &text, &n("n2")).await.unwrap();
    let (_, after) = e.store.op_counts();
    assert_eq!(after - before, 1, "one write");
    let group = tokio::time::timeout(Duration::from_secs(10), watch.next_group())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.len(), 2, "{group:?}");
    let ikey = keys::node_identity(&n("n2")).unwrap();
    let delete = group.iter().find(|ev| ev.key == token_key(&text)).unwrap();
    let put = group.iter().find(|ev| ev.key == ikey).unwrap();
    assert!(delete.value.is_none() && put.value.is_some(), "{group:?}");
    assert_eq!(delete.revision, put.revision, "one revision");
    e.store.shutdown().await.unwrap();
}

/// A join whose write gets no answer in time (the leader's disk stalls: the entry commits but is
/// not applied within the store's bound) is answered `UNAVAILABLE`, saying to join again with the
/// same token, and naming no token. Once the disk is back, the token is there exactly when the
/// node is not enrolled; joining again with the same key and token succeeds either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_not_confirmed_says_to_join_again_with_the_same_token() {
    let e = common::env_with(Vec::new(), false, false).await;
    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    let back = tokio::time::Instant::now() + torngat_store::WRITE_TIMEOUT + Duration::from_secs(2);
    e.store.stall_apply_until(back).unwrap();
    let s = raw_join(&e, &text, "n2", &key).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
    assert_eq!(s.message(), NOT_CONFIRMED);
    tokio::time::sleep_until(back).await;
    let (token, enrolled) = token_and_identity(&e, &text, "n2").await;
    assert_ne!(token, enrolled, "token {token}, enrolled {enrolled}");
    join_with(&e.join, &text, &n("n2"), &key, true)
        .await
        .unwrap();
    assert!(!e.token_exists(&text).await);
    e.store.shutdown().await.unwrap();
}

/// A node that drops its call while the join's write waits on a stalled disk, once the write's
/// entry is committed (not applied): once the disk is back, the write is there whole (the node
/// enrolled, the token gone), and joining again with the same key and token succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_dropped_during_its_write_leaves_the_token_or_the_node() {
    use openraft::async_runtime::WatchReceiver;
    let e = Arc::new(common::env_with(Vec::new(), false, false).await);
    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    // The index this store has committed; nothing else writes to it here (no passes).
    let committed = || {
        let m = e.store.raft().metrics();
        let m = m.borrow_watched();
        m.cluster_committed.as_ref().map_or(0, |l| l.index)
    };
    let back = tokio::time::Instant::now() + Duration::from_secs(8);
    e.store.stall_apply_until(back).unwrap();
    let before = committed();
    let call = tokio::spawn({
        let (e, text, key) = (e.clone(), text.clone(), key.clone());
        async move { raw_join(&e, &text, "n2", &key).await }
    });
    // Dropped once the join's entry is committed: its apply waits for the disk.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while committed() == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the join's entry was never committed"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    tokio::time::sleep_until(back).await;
    let (token, enrolled) = token_and_identity(&e, &text, "n2").await;
    assert_ne!(token, enrolled, "token {token}, enrolled {enrolled}");
    assert!(enrolled, "the committed write was lost");
    assert_eq!(
        record(&e, "n2").await.is_some(),
        enrolled,
        "the node record and the identity"
    );
    join_with(&e.join, &text, &n("n2"), &key, true)
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// Six tokens race for one name: one node is enrolled, and every losing token is still at the
/// revision it was written at (never deleted and put back).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_tokens_keep_their_first_revision() {
    let e = env(Vec::new(), false).await;
    let mut texts = Vec::new();
    for _ in 0..6 {
        let t = e.token(None, DAY, None).await;
        let revision = e.store.get(&token_key(&t)).await.unwrap().unwrap().revision;
        texts.push((t, revision));
    }
    let mut tasks = Vec::new();
    for (t, _) in &texts {
        let (addr, t) = (e.join.clone(), t.clone());
        tasks.push(tokio::spawn(async move {
            join(&addr, &t, &n("same")).await.is_ok()
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    let mut kept = 0;
    for (t, revision) in &texts {
        if let Some(v) = e.store.get(&token_key(t)).await.unwrap() {
            assert_eq!(v.revision, *revision, "a losing token was written again");
            kept += 1;
        }
    }
    assert_eq!(kept, texts.len() - 1);
    e.store.shutdown().await.unwrap();
}

/// The node `node`'s record, if it has one.
async fn record(e: &Env, node: &str) -> Option<torngat_api::node::Node> {
    let v = e.store.get(&keys::node(&n(node)).unwrap()).await.unwrap()?;
    Some(serde_json::from_slice(&v.value).unwrap())
}

/// The join's one write makes the node record too (#167, owner's decision Q263 a): a watch on the
/// tokens, the identities and the node records sees the token's delete, the identity's put and
/// the record's put as one group, at one revision, from one write. The record has no role and is
/// `joining` until the node's first `Register`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_makes_the_node_record_in_its_one_write() {
    // No passes: nothing else writes while the writes are counted.
    let e = common::env_with(Vec::new(), false, false).await;
    let text = e.token(None, DAY, None).await;
    let mut watch = e.store.watch_any(vec![
        keys::join_tokens().unwrap(),
        keys::node_identities().unwrap(),
        keys::nodes().unwrap(),
    ]);
    let (_, before) = e.store.op_counts();
    join(&e.join, &text, &n("n2")).await.unwrap();
    let (_, after) = e.store.op_counts();
    assert_eq!(after - before, 1, "one write");
    let group = tokio::time::timeout(Duration::from_secs(10), watch.next_group())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.len(), 3, "{group:?}");
    let at = |key: &torngat_store::Key| group.iter().find(|ev| ev.key == *key).unwrap();
    let delete = at(&token_key(&text));
    let identity = at(&keys::node_identity(&n("n2")).unwrap());
    let put = at(&keys::node(&n("n2")).unwrap());
    assert!(delete.value.is_none(), "{group:?}");
    assert!(identity.value.is_some() && put.value.is_some(), "{group:?}");
    assert_eq!(delete.revision, identity.revision, "one revision");
    assert_eq!(delete.revision, put.revision, "one revision");
    let node: torngat_api::node::Node =
        serde_json::from_slice(put.value.as_ref().unwrap()).unwrap();
    assert_eq!(node.metadata.name, n("n2"));
    assert_eq!(node.status.phase, torngat_api::node::NodePhase::Joining);
    assert!(node.spec.roles.is_empty(), "{:?}", node.spec.roles);
    e.store.shutdown().await.unwrap();
}

/// The node's id (#181): the join makes one, written in the identity and in the record by its one
/// write; the same name removed and joined again is a new node, with a new id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_gives_the_identity_and_the_record_one_uid() {
    let e = common::env_with(Vec::new(), false, false).await;
    let identity_uid = async || {
        let v = e
            .store
            .get(&keys::node_identity(&n("n2")).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value)
            .unwrap()
            .node_uid
    };
    let text = e.token(None, DAY, None).await;
    join(&e.join, &text, &n("n2")).await.unwrap();
    let first = record(&e, "n2").await.unwrap().metadata.uid;
    assert_eq!(identity_uid().await, Some(first));
    assert_ne!(first, uuid::Uuid::nil());
    // Removed, joined again: another id, the same in both.
    assert_eq!(delete_node(&e, "n2").await, axum::http::StatusCode::OK);
    let text = e.token(None, DAY, None).await;
    join(&e.join, &text, &n("n2")).await.unwrap();
    let second = record(&e, "n2").await.unwrap().metadata.uid;
    assert_eq!(identity_uid().await, Some(second));
    assert_ne!(first, second);
    e.store.shutdown().await.unwrap();
}

/// #181 (owner's decision Q185 a): a join token bound to a node's name, made before that node
/// joined and never used, does not outlive the node's removal: a machine that joins under the name
/// afterwards is refused with it ("invalid join token"), and joins with a token made after the
/// removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_an_old_name_is_not_admitted_by_the_old_node_s_join_token() {
    let e = common::env_with(Vec::new(), false, false).await;
    // Two tokens for n2: one joins it, the other is left over (stored as made before the join).
    let used = e.token(Some("n2"), DAY, None).await;
    let old = e.token(Some("n2"), DAY, None).await;
    join(&e.join, &used, &n("n2")).await.unwrap();
    assert!(e.token_exists(&old).await);
    assert_eq!(delete_node(&e, "n2").await, axum::http::StatusCode::OK);
    assert!(!e.token_exists(&old).await, "deleted with its node");
    let err = join(&e.join, &old, &n("n2")).await.unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("invalid join token")),
        "{err}"
    );
    assert!(record(&e, "n2").await.is_none(), "no node made");
    let new = e.token(Some("n2"), DAY, None).await;
    join(&e.join, &new, &n("n2")).await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// A join of a name racing that name's removal (#181, window D1, closed in the join's write): the
/// join is refused while the identity or the record of the name is there, and once both are gone
/// it makes a new enrollment, whose identity and record share a new id. Nothing of the removed
/// enrollment is served: its credentials are refused, and the new record is left untouched.
/// Passes before #181 too (a guard, as the spec says).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_racing_a_removal_gets_a_new_record() {
    let e = common::env_with(Vec::new(), false, false).await;
    let identity_uid = async || {
        let v = e.store.get(&keys::node_identity(&n("n2")).unwrap()).await;
        let v = v.unwrap()?;
        serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value)
            .unwrap()
            .node_uid
    };
    let text = e.token(None, DAY, None).await;
    let old_key = fresh_key();
    let old = join_with(&e.join, &text, &n("n2"), &old_key, false)
        .await
        .unwrap();
    let first = record(&e, "n2").await.unwrap().metadata.uid;
    assert_eq!(identity_uid().await, Some(first));
    let old_cfg = AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: old.ca_pem.into_bytes(),
        cert_pem: old.cert_chain_pem.into_bytes(),
        key: NodeKey::File(old_key.into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    };

    // The removal and a join of the name at once: the join lands before the removal (refused,
    // the name in use, its token kept) or after it.
    let text = e.token(None, DAY, None).await;
    let n2 = n("n2");
    let (removed, joined) = tokio::join!(delete_node(&e, "n2"), join(&e.join, &text, &n2));
    assert_eq!(removed, axum::http::StatusCode::OK);
    match joined {
        Ok(_) => {}
        Err(JoinError::Refused(m)) if m.contains("in use") => {
            assert!(
                e.token_exists(&text).await,
                "a refused join keeps its token"
            );
            join(&e.join, &text, &n("n2")).await.unwrap();
        }
        Err(other) => panic!("{other}"),
    }
    let second = record(&e, "n2").await.unwrap();
    assert_eq!(identity_uid().await, Some(second.metadata.uid));
    assert_ne!(second.metadata.uid, first);
    assert_eq!(second.status.phase, torngat_api::node::NodePhase::Joining);

    // The removed enrollment is not served: refused, and nothing written.
    let at = e
        .store
        .get(&keys::node(&n("n2")).unwrap())
        .await
        .unwrap()
        .unwrap()
        .revision;
    let s = register(&old_cfg).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s:?}");
    let now = e.store.get(&keys::node(&n("n2")).unwrap()).await.unwrap();
    assert_eq!(now.unwrap().revision, at, "nothing written");
    e.store.shutdown().await.unwrap();
}

/// A `Register` of an earlier enrollment of the name, still on its way when the name was removed
/// and joined again (#181): its identity holds one id and the new `joining` record another. It
/// is refused "node is not enrolled" and the record stays `joining`, untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_register_of_another_enrollment_leaves_the_new_record_joining() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = enrolled_without_a_record(&e, "n2").await;
    let record_of_another = serde_json::json!({
        "metadata": {"name": "n2", "scope": torngat_api::Scope::Platform,
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"roles": []}, "status": {"phase": "joining"}});
    let key = keys::node(&n("n2")).unwrap();
    let revision = e
        .store
        .put(
            key.clone(),
            serde_json::to_vec(&record_of_another).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let s = register(&cfg).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s:?}");
    assert_eq!(s.message(), "node is not enrolled");
    let v = e.store.get(&key).await.unwrap().unwrap();
    assert_eq!(v.revision, revision, "nothing written");
    assert_eq!(
        record(&e, "n2").await.unwrap().status.phase,
        torngat_api::node::NodePhase::Joining
    );
    e.store.shutdown().await.unwrap();
}

/// The record the join's write now makes (#167), once that write is committed and its call
/// dropped: once the disk is back, all of the write is there, the token spent, the identity and
/// the record in phase `joining`. That the record is there exactly when the identity is (all or
/// nothing, case 15) is asserted by
/// [`a_join_dropped_during_its_write_leaves_the_token_or_the_node`] and, for the side where nothing
/// is written (a join cut before its entry commits, which one replica cannot show), by
/// `a_leader_change_during_a_join_leaves_the_token_or_the_node_on_every_member` (`join_pass.rs`,
/// three controllers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_dropped_once_its_write_committed_leaves_all_of_it() {
    use openraft::async_runtime::WatchReceiver;
    let e = Arc::new(common::env_with(Vec::new(), false, false).await);
    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    let committed = || {
        let m = e.store.raft().metrics();
        let m = m.borrow_watched();
        m.cluster_committed.as_ref().map_or(0, |l| l.index)
    };
    let back = tokio::time::Instant::now() + Duration::from_secs(8);
    e.store.stall_apply_until(back).unwrap();
    let before = committed();
    let call = tokio::spawn({
        let (e, text, key) = (e.clone(), text.clone(), key.clone());
        async move { raw_join(&e, &text, "n2", &key).await }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while committed() == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the join's entry was never committed"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    tokio::time::sleep_until(back).await;
    let (token, enrolled) = token_and_identity(&e, &text, "n2").await;
    let recorded = record(&e, "n2").await;
    assert!(enrolled, "the committed write was lost");
    assert!(!token, "the token was not spent");
    assert_eq!(
        recorded.map(|r| r.status.phase),
        Some(torngat_api::node::NodePhase::Joining),
        "the identity without its record"
    );
    join_with(&e.join, &text, &n("n2"), &key, true)
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// Credentials of `node`, enrolled with an identity and no record, as no path of this release
/// leaves a node (#167): a release before it did, for a node that had joined and not registered
/// yet, and a backup of such a store, restored, does.
async fn enrolled_without_a_record(e: &Env, node: &str) -> AgentConfig {
    let issued = e.ca.issue_node(&n(node)).unwrap();
    torngat_controller::identity::enroll(
        &e.store,
        &n(node),
        &issued
            .identity(torngat_pki::KeyStorage::File, uuid::Uuid::now_v7())
            .unwrap(),
    )
    .await
    .unwrap();
    AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    }
}

/// `Register` of `cfg`'s node with an empty report.
async fn register(cfg: &AgentConfig) -> Result<(), tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(torngat_proto::v1::RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: b"{}".to_vec(),
        ..Default::default()
    })
    .await
    .map(drop)
}

/// `Register` never makes a node record (#167, owner's decision Q263 a): the join's write does. A
/// node with an identity and no record is refused "node is not enrolled", and no record is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_never_makes_a_node_record() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = enrolled_without_a_record(&e, "n2").await;
    for _ in 0..3 {
        let s = register(&cfg).await.unwrap_err();
        assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s:?}");
        assert_eq!(s.message(), "node is not enrolled");
        assert!(record(&e, "n2").await.is_none(), "a record was made");
    }
    e.store.shutdown().await.unwrap();
}

/// `DELETE /v1/platform/nodes/{node}` as an administrator: its status.
async fn delete_node(e: &Env, node: &str) -> axum::http::StatusCode {
    use tower::ServiceExt;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(torngat_apiserver::testing::state(
        &e.store,
        dir.path(),
    ));
    let req = axum::http::Request::builder()
        .method("DELETE")
        .uri(format!("/v1/platform/nodes/{node}"))
        .extension(torngat_apiserver::testing::admin())
        .body(axum::body::Body::empty())
        .unwrap();
    api.oneshot(req).await.unwrap().status()
}

/// Cases 60 and 61 of #167: a node that an earlier release enrolled and that never registered has
/// an identity and no record (so has the same node in a backup of that release, restored). It
/// cannot register, nor heartbeat; an administrator deletes it (identity alone), and the name
/// joins again with a new token, which makes its record. A node that joined and never registers
/// (case 16) stays `joining` and is deleted the same way, identity and record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_enrolled_before_this_release_without_a_record_is_refused_and_can_be_deleted() {
    let e = env(Vec::new(), false).await;
    let cfg = enrolled_without_a_record(&e, "n2").await;
    let s = register(&cfg).await.unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (tonic::Code::PermissionDenied, "node is not enrolled")
    );
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let s = c
        .heartbeat(torngat_proto::v1::HeartbeatRequest::default())
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s:?}");
    assert!(record(&e, "n2").await.is_none());

    assert_eq!(delete_node(&e, "n2").await, axum::http::StatusCode::OK);
    let identity = keys::node_identity(&n("n2")).unwrap();
    assert!(e.store.get(&identity).await.unwrap().is_none());
    let text = e.token(None, DAY, None).await;
    join(&e.join, &text, &n("n2")).await.unwrap();
    assert_eq!(
        record(&e, "n2").await.map(|r| r.status.phase),
        Some(torngat_api::node::NodePhase::Joining)
    );

    // Joined, never registered: deleted whole.
    assert_eq!(delete_node(&e, "n2").await, axum::http::StatusCode::OK);
    assert!(record(&e, "n2").await.is_none());
    assert!(e.store.get(&identity).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

/// #144 S2-3a-2: the join endpoint answers a request that is wrong in two ways with the refusal
/// it gave before the join's split into a serving half and the controller program's operations:
/// the order of its checks, over the endpoint, as a node sees it. Version before name, name
/// before CSR, CSR before the TPM requirement, the TPM requirement before the token; for
/// `BeginTpmJoin` the token before the root disk's value; for `RenewWithToken` the version
/// before the attempt limit, the limit before the token, the token's parse before the CSR, the
/// CSR before the token's record; `FinishTpmJoin` checks no version. Passed on the base before
/// the split (it pins, it does not drive).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_wrong_in_two_ways_gets_the_first_refusal_of_today() {
    use torngat_proto::v1::{RenewWithTokenRequest, ResumeJoinRequest, TpmJoinAnswer};
    let e = env(Vec::new(), false).await;
    let text = e.token(None, DAY, None).await;
    let (t, _) = JoinToken::parse(&text).unwrap();
    let good_csr = NodeKey::File(fresh_key().into_bytes()).csr().unwrap();
    let client = |source: u8| {
        common::join_client(
            &e.join,
            e.ca.cert_pem().as_bytes(),
            std::net::Ipv4Addr::new(127, 0, 0, source),
        )
    };
    fn refused<T>(r: Result<tonic::Response<T>, tonic::Status>) -> (tonic::Code, String) {
        let s = r.map(drop).unwrap_err();
        (s.code(), s.message().to_owned())
    }
    let join = |version: &str, node: &str, csr: Vec<u8>, secret: Vec<u8>| JoinRequest {
        api_version: version.into(),
        token_id: t.id().into(),
        token_secret: secret,
        node_name: node.into(),
        csr_der: csr,
    };
    let mut c = client(1).await;
    let good = t.secret().to_vec();

    // Join: the version first, then the name, then the CSR.
    let (code, m) = refused(
        c.join(join("v0", "Not A Name", b"junk".to_vec(), good.clone()))
            .await,
    );
    assert_eq!(code, tonic::Code::FailedPrecondition, "{m}");
    assert!(m.starts_with("unsupported api_version"), "{m}");
    let (code, m) = refused(
        c.join(join(
            API_VERSION,
            "Not A Name",
            b"junk".to_vec(),
            good.clone(),
        ))
        .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, "invalid node name")
    );
    let (code, csr_refusal) = refused(
        c.join(join(API_VERSION, "n2", b"junk".to_vec(), b"wrong".to_vec()))
            .await,
    );
    assert_eq!(code, tonic::Code::InvalidArgument, "{csr_refusal}");
    assert_ne!(csr_refusal, "invalid node name");
    // The CSR before the TPM requirement, the TPM requirement before the token.
    set_policy(&e.store, true).await;
    let (code, m) = refused(
        c.join(join(API_VERSION, "n2", b"junk".to_vec(), b"wrong".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, csr_refusal.as_str())
    );
    let (code, m) = refused(
        c.join(join(API_VERSION, "n2", good_csr.clone(), b"wrong".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (
            tonic::Code::FailedPrecondition,
            "this cluster requires TPM-held node keys"
        )
    );
    set_policy(&e.store, false).await;
    // With the TPM requirement gone, the token: wrong, it is the one answer of every token.
    let (code, m) = refused(
        c.join(join(API_VERSION, "n2", good_csr.clone(), b"wrong".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::PermissionDenied, "invalid join token")
    );

    // ResumeJoin: the version, the name, the CSR, then the enrollment.
    let resume = |version: &str, node: &str, csr: Vec<u8>| ResumeJoinRequest {
        api_version: version.into(),
        node_name: node.into(),
        csr_der: csr,
    };
    let (code, _) = refused(
        c.resume_join(resume("v0", "Not A Name", b"junk".to_vec()))
            .await,
    );
    assert_eq!(code, tonic::Code::FailedPrecondition);
    let (code, m) = refused(
        c.resume_join(resume(API_VERSION, "Not A Name", b"junk".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, "invalid node name")
    );
    let (code, m) = refused(
        c.resume_join(resume(API_VERSION, "n9", b"junk".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, csr_refusal.as_str())
    );
    let (code, m) = refused(
        c.resume_join(resume(API_VERSION, "n9", good_csr.clone()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::NotFound, "no recent enrollment for this key")
    );

    // BeginTpmJoin: the version, the name, the CSR, the token, then the root disk's value.
    let begin = |version: &str, node: &str, csr: Vec<u8>, secret: Vec<u8>| TpmJoinRequest {
        api_version: version.into(),
        token_id: t.id().into(),
        token_secret: secret,
        node_name: node.into(),
        csr_der: csr,
        ek_cert_der: b"not a certificate".to_vec(),
        ak_public: vec![],
        node_key_public: vec![],
        root_disk: 99,
    };
    let (code, _) = refused(
        c.begin_tpm_join(begin("v0", "Not A Name", b"junk".to_vec(), good.clone()))
            .await,
    );
    assert_eq!(code, tonic::Code::FailedPrecondition);
    let (code, m) = refused(
        c.begin_tpm_join(begin(
            API_VERSION,
            "Not A Name",
            b"junk".to_vec(),
            good.clone(),
        ))
        .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, "invalid node name")
    );
    let (code, m) = refused(
        c.begin_tpm_join(begin(
            API_VERSION,
            "n2",
            b"junk".to_vec(),
            b"wrong".to_vec(),
        ))
        .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, csr_refusal.as_str())
    );
    let (code, m) = refused(
        c.begin_tpm_join(begin(
            API_VERSION,
            "n2",
            good_csr.clone(),
            b"wrong".to_vec(),
        ))
        .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::PermissionDenied, "invalid join token")
    );
    let (code, m) = refused(
        c.begin_tpm_join(begin(API_VERSION, "n2", good_csr.clone(), good.clone()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, "unknown root_disk value")
    );
    assert!(e.token_exists(&text).await, "no refusal spent the token");

    // FinishTpmJoin: no version to check; a challenge this controller did not give.
    let (code, m) = refused(
        c.finish_tpm_join(TpmJoinAnswer {
            challenge_id: "none".into(),
            activated_secret: b"secret".to_vec(),
            certify_attest: vec![],
            certify_signature: vec![],
            boot: None,
        })
        .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (
            tonic::Code::PermissionDenied,
            "unknown or expired challenge"
        )
    );

    // RenewWithToken: the version before the attempt limit (a refused version spends no
    // attempt); then a token that does not parse is refused before its CSR, a well-formed one
    // is not; then a second attempt from the same address within the minute is refused,
    // whatever it carries.
    let renew = |version: &str, token: &str, csr: Vec<u8>| RenewWithTokenRequest {
        api_version: version.into(),
        token: token.into(),
        csr_der: csr,
    };
    let wellformed = torngat_pki::RenewalToken::generate(n("n9"))
        .unwrap()
        .encode()
        .to_string();
    let mut r21 = client(21).await;
    let (code, _) = refused(
        r21.renew_with_token(renew("v0", "junk", b"junk".to_vec()))
            .await,
    );
    assert_eq!(code, tonic::Code::FailedPrecondition);
    let (code, m) = refused(
        r21.renew_with_token(renew(API_VERSION, "junk", b"junk".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::PermissionDenied, "invalid renewal token")
    );
    let mut r22 = client(22).await;
    let (code, m) = refused(
        r22.renew_with_token(renew(API_VERSION, &wellformed, b"junk".to_vec()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::InvalidArgument, csr_refusal.as_str())
    );
    let (code, m) = refused(
        r22.renew_with_token(renew(API_VERSION, &wellformed, good_csr.clone()))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (
            tonic::Code::ResourceExhausted,
            "too many renewal attempts from this address, retry in a minute"
        )
    );
    let (code, _) = refused(
        r21.renew_with_token(renew(API_VERSION, "junk", b"junk".to_vec()))
            .await,
    );
    assert_eq!(code, tonic::Code::ResourceExhausted);
    let (code, _) = refused(
        r21.renew_with_token(renew("v0", "junk", b"junk".to_vec()))
            .await,
    );
    assert_eq!(code, tonic::Code::FailedPrecondition, "the version first");
    let mut r23 = client(23).await;
    let (code, m) = refused(
        r23.renew_with_token(renew(API_VERSION, &wellformed, good_csr))
            .await,
    );
    assert_eq!(
        (code, m.as_str()),
        (tonic::Code::PermissionDenied, "invalid renewal token")
    );
    e.store.shutdown().await.unwrap();
}

/// No read index across this test's seam: its join reads the store through the handle.
struct NoReadIndex;

impl torngat_members::leader::ReadIndexed for NoReadIndex {
    fn apply_read_index(
        &self,
        _: tokio::time::Instant,
    ) -> torngat_members::leader::Answer<'_, u64> {
        Box::pin(async { Err(torngat_store::StoreError::Unavailable.into()) })
    }

    fn read_prefixes(
        &self,
        _: Vec<torngat_store::Prefix>,
        _: tokio::time::Instant,
    ) -> torngat_members::leader::Answer<'_, torngat_members::leader::Read> {
        Box::pin(async { Err(torngat_store::StoreError::Unavailable.into()) })
    }
}

/// #144 S2-5c (spec test 19, owner's decision Q413 a): a join asked of the controller program
/// across the seam's socket (`Join.FileKey`) by a caller that goes away before the join has
/// proposed its write (its stream reset while the join waits at its token's read): the controller
/// program runs the operation to its end all the same, so the token is spent, the identity and
/// the record are there, and joining again succeeds. Without the run to its end, the join would
/// stop at that read and write nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_dropped_across_the_socket_leaves_all_of_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use openraft::async_runtime::WatchReceiver;
    use torngat_proto::seam::{
        SEAM_PROTOCOL, SEAM_PROTOCOL_HEADER, SEAM_RUN_HEADER, SEAM_STORE_HEADER, run_header,
        store_header, v1,
    };
    use torngat_seam::server::{DIRECTORY_MODE, Program, Server, Socket};

    let e = Arc::new(common::env_with(Vec::new(), false, false).await);
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("serve");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
    let me = std::fs::metadata(&dir).unwrap();
    let socket = Socket::bind(&dir, me.gid(), me.uid()).unwrap();
    let path = socket.path().to_owned();
    let cluster = [1; 16];
    // The store as `Describe` names it (#144 S2-5d), which every other call carries.
    let store = store_header(&cluster, e.ctl.seam.view().id());
    // The run of the controller program the server is (#144 S2-6b), which every call names too.
    let program = Program::new(torngat_seam::Mode::Services);
    let run = run_header(program.run.as_bytes());
    let server = Server::new(
        e.ctl.seam.clone(),
        Arc::new(NoReadIndex),
        Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes(cluster),
        e.ca.cert_pem().to_owned(),
        program,
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(server.serve(socket, async {
        let _ = stopped.await;
    }));
    // A caller of the generated code: the seam's client never goes away from an operation.
    let channel = tonic::transport::Endpoint::from_static("http://seam.invalid")
        .connect_with_connector_lazy(tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let path = path.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    tokio::net::UnixStream::connect(path).await?,
                ))
            }
        }));
    let mut ops = v1::operations_client::OperationsClient::new(channel);

    let text = e.token(None, DAY, None).await;
    let key = fresh_key();
    let (t, _) = JoinToken::parse(&text).unwrap();
    let mut request = tonic::Request::new(v1::FileKeyJoinRequest {
        node: "n2".into(),
        token_id: t.id().into(),
        token_secret: t.secret().to_vec(),
        csr_der: NodeKey::File(key.as_bytes().to_vec()).csr().unwrap(),
        peer: None,
    });
    request.metadata_mut().insert(
        SEAM_PROTOCOL_HEADER,
        SEAM_PROTOCOL.to_string().parse().unwrap(),
    );
    request
        .metadata_mut()
        .insert(SEAM_STORE_HEADER, store.parse().unwrap());
    request
        .metadata_mut()
        .insert(SEAM_RUN_HEADER, run.parse().unwrap());
    let committed = || {
        let m = e.store.raft().metrics();
        let m = m.borrow_watched();
        m.cluster_committed.as_ref().map_or(0, |l| l.index)
    };
    let (reached, release) = e.store.pause_next_get(keys::join_token(t.id()).unwrap());
    let call = tokio::spawn(async move { ops.join_file_key(request).await });
    tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .expect("the join reads its token")
        .unwrap();
    let before = committed();
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    // Time for the reset to reach the server: a join that stopped with its caller is gone by the
    // time the read goes on.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        committed(),
        before,
        "the join wrote before its caller went away"
    );
    drop(release);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let (token, enrolled) = loop {
        let (token, enrolled) = token_and_identity(&e, &text, "n2").await;
        if enrolled || tokio::time::Instant::now() >= deadline {
            break (token, enrolled);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let recorded = record(&e, "n2").await;
    assert!(enrolled, "the join stopped with its caller");
    assert!(!token, "the token was not spent");
    assert_eq!(
        recorded.map(|r| r.status.phase),
        Some(torngat_api::node::NodePhase::Joining),
        "the identity without its record"
    );
    join_with(&e.join, &text, &n("n2"), &key, true)
        .await
        .unwrap();
    let _ = stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(40), served).await;
    e.store.shutdown().await.unwrap();
}

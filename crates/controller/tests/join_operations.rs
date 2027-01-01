//! The join's operations (#144 S2-3a-2, owner's decisions Q371 a, Q372 a): `Join.FileKey`,
//! `Join.Begin`, `Join.Finish`, `Join.Resume` and `Join.RenewWithToken`, called on the serving
//! program's handle (`Controller.seam`, given the operations by `Controller::with_ca`) with no
//! join endpoint in front. Each checks its evidence on its own reads: the token against its
//! record, the name, the enrolled key, the leadership before it signs. Over the endpoint, as a
//! node sees it: `tests/join.rs`, `tests/join_tpm.rs`, `tests/renewal_token.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env_with, n, node_cfg};
use torngat_controller::keys;
use torngat_pki::JoinToken;
use torngat_seam::{FileKeyJoin, OpError, Secret};
use torngat_store::Precondition;

const DAY: time::Duration = time::Duration::hours(24);

fn fresh_key() -> rcgen::KeyPair {
    torngat_pki::ca::node_key().unwrap()
}

fn csr(key: &rcgen::KeyPair) -> Vec<u8> {
    torngat_pki::ca::node_csr(key).unwrap()
}

/// The CSR of `cfg`'s node key.
fn csr_of(cfg: &torngat_agent::AgentConfig) -> Vec<u8> {
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    csr(&torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap())
}

/// `Join.FileKey`'s arguments for `node`, with the token `text` and its secret replaced by
/// `secret` when given.
fn file_key(text: &str, node: &str, csr_der: Vec<u8>, secret: Option<&[u8]>) -> FileKeyJoin {
    let (t, _) = JoinToken::parse(text).unwrap();
    FileKeyJoin {
        node: n(node),
        token_id: t.id().into(),
        token_secret: Secret::new(secret.unwrap_or(t.secret()).to_vec()),
        csr_der,
        peer: None,
    }
}

/// The revision of the token `text`, if it is there.
async fn token_revision(e: &Env, text: &str) -> Option<u64> {
    let (t, _) = JoinToken::parse(text).unwrap();
    let k = keys::join_token(t.id()).unwrap();
    e.store.get(&k).await.unwrap().map(|v| v.revision)
}

/// Whether `node` has an identity, and whether it has a node record.
async fn enrolled(e: &Env, node: &str) -> (bool, bool) {
    let i = keys::node_identity(&n(node)).unwrap();
    let r = keys::node(&n(node)).unwrap();
    (
        e.store.get(&i).await.unwrap().is_some(),
        e.store.get(&r).await.unwrap().is_some(),
    )
}

fn refused(r: Result<impl std::fmt::Debug, OpError>) -> OpError {
    r.expect_err("refused")
}

fn denied(r: Result<impl std::fmt::Debug, OpError>, message: &str) {
    match refused(r) {
        OpError::Denied(m) => assert_eq!(m, message),
        e => panic!("not denied ({message}): {e:?}"),
    }
}

/// `Join.FileKey` checks the token itself, on its own reads: a wrong secret and an expired token
/// are refused with the one answer of every token problem, a taken name with its own; nothing is
/// written (the token at its revision, no identity, no node record). The right token enrolls,
/// and spends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_join_checks_its_token_itself() {
    let e = env_with(Vec::new(), false, false).await;
    let seam = &e.ctl.seam;
    let text = e.token(None, DAY, None).await;
    let revision = token_revision(&e, &text).await;
    let key = fresh_key();

    let r = seam
        .join_file_key(file_key(&text, "n2", csr(&key), Some(b"wrong")))
        .await;
    denied(r, "invalid join token");
    let expired = e.token(None, -time::Duration::hours(1), None).await;
    let r = seam
        .join_file_key(file_key(&expired, "n2", csr(&key), None))
        .await;
    denied(r, "invalid join token");
    // A name already enrolled.
    node_cfg(&e, "n1", "active").await;
    let r = seam
        .join_file_key(file_key(&text, "n1", csr(&key), None))
        .await;
    match refused(r) {
        OpError::Exists(m) => assert_eq!(m, "node name is already in use"),
        e => panic!("{e:?}"),
    }
    assert_eq!(token_revision(&e, &text).await, revision, "the token kept");
    assert_eq!(enrolled(&e, "n2").await, (false, false), "nothing written");

    let got = seam
        .join_file_key(file_key(&text, "n2", csr(&key), None))
        .await
        .unwrap();
    assert_eq!(token_revision(&e, &text).await, None, "spent");
    assert_eq!(enrolled(&e, "n2").await, (true, true));
    let leaf = torngat_pki::pem_certs(got.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    assert!(torngat_pki::issued_by(&leaf, e.ca.cert_der()));
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        e.identity("n2").await.spki_sha256
    );
    e.store.shutdown().await.unwrap();
}

/// The leadership guard through the join's operations, as `the_operations_sign_only_for_the_
/// confirmed_leader` pins it for the others: while the leadership is not confirmed (a leader just
/// deposed), neither `Join.FileKey` nor `Join.Resume` signs; the token is kept, nothing is
/// written, and the refusal is the store's (`UNAVAILABLE`, "no controller leads now", to the
/// node). Confirmed again, both sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_join_signs_only_for_the_confirmed_leader_through_the_operation() {
    let e = env_with(Vec::new(), false, false).await;
    let seam = &e.ctl.seam;
    let enrolled_key = fresh_key();
    let first = e.token(None, DAY, None).await;
    seam.join_file_key(file_key(&first, "n1", csr(&enrolled_key), None))
        .await
        .unwrap();
    let ident = e
        .store
        .get(&keys::node_identity(&n("n1")).unwrap())
        .await
        .unwrap()
        .unwrap()
        .revision;
    let text = e.token(None, DAY, None).await;
    let revision = token_revision(&e, &text).await;
    let key = fresh_key();

    e.store.refuse_confirmations(true);
    let unavailable = |r: Result<torngat_seam::Certificate, OpError>| match refused(r) {
        OpError::Unavailable(m) => assert_eq!(
            m,
            "no controller leads now, or this one cannot reach it: run the command again"
        ),
        e => panic!("{e:?}"),
    };
    unavailable(
        seam.join_file_key(file_key(&text, "n2", csr(&key), None))
            .await,
    );
    unavailable(seam.join_resume(n("n1"), csr(&enrolled_key), None).await);
    assert_eq!(token_revision(&e, &text).await, revision, "the token kept");
    assert_eq!(enrolled(&e, "n2").await, (false, false), "nothing written");
    let now = e
        .store
        .get(&keys::node_identity(&n("n1")).unwrap())
        .await
        .unwrap()
        .unwrap()
        .revision;
    assert_eq!(now, ident, "the identity as it was");

    e.store.refuse_confirmations(false);
    seam.join_file_key(file_key(&text, "n2", csr(&key), None))
        .await
        .unwrap();
    seam.join_resume(n("n1"), csr(&enrolled_key), None)
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// `Join.Resume` gives a certificate again only for the key a node enrolled with, and only within
/// `RETRY_WINDOW` of its enrollment: another key, a name with no identity, and an enrollment older
/// than that are refused alike, with today's text (`NOT_FOUND` to the node).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_is_only_for_the_enrolled_key_and_only_recently() {
    let e = env_with(Vec::new(), false, false).await;
    let seam = &e.ctl.seam;
    let key = fresh_key();
    let text = e.token(None, DAY, None).await;
    seam.join_file_key(file_key(&text, "n2", csr(&key), None))
        .await
        .unwrap();
    let not_found = |r: Result<torngat_seam::Certificate, OpError>| match refused(r) {
        OpError::NotFound(m) => assert_eq!(m, "no recent enrollment for this key"),
        e => panic!("{e:?}"),
    };
    let got = seam.join_resume(n("n2"), csr(&key), None).await.unwrap();
    let leaf = torngat_pki::pem_certs(got.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        e.identity("n2").await.spki_sha256
    );
    not_found(seam.join_resume(n("n2"), csr(&fresh_key()), None).await);
    not_found(seam.join_resume(n("n9"), csr(&key), None).await);
    // Enrolled longer ago than the window.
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
    not_found(seam.join_resume(n("n2"), csr(&key), None).await);
    e.store.shutdown().await.unwrap();
}

/// The limit of one `RenewWithToken` attempt a minute per address is the join endpoint's (the
/// serving program's), not the operation's (a stated limit, S2-N7): two calls of
/// `Join.RenewWithToken` within the minute both reach the token's check and are refused as a
/// wrong token, never as too many; and a refused attempt spends nothing: the node's token still
/// gives its certificate after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_renewal_token_s_attempts_are_not_limited_by_the_operation() {
    let e = env_with(Vec::new(), false, false).await;
    let seam = &e.ctl.seam;
    let cfg = node_cfg(&e, "n1", "active").await;
    let token = torngat_pki::RenewalToken::generate(n("n1")).unwrap();
    let now = time::OffsetDateTime::now_utc();
    // An administrator makes it, by the operators' program.
    let record = token.record(now, DAY);
    let made = seam.clone().for_operators();
    made.renewal_token(&n("n1"), record, torngat_seam::Proof::default())
        .await
        .unwrap();
    for _ in 0..2 {
        let wrong = torngat_pki::RenewalToken::generate(n("n1")).unwrap();
        let r = seam
            .join_renew_with_token(Secret::from(wrong.encode().to_string()), csr_of(&cfg), None)
            .await;
        denied(r, "invalid renewal token");
    }
    let got = seam
        .join_renew_with_token(Secret::from(token.encode().to_string()), csr_of(&cfg), None)
        .await
        .unwrap();
    let leaf = torngat_pki::pem_certs(got.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        e.identity("n1").await.spki_sha256
    );
    // Spent: once.
    let r = seam
        .join_renew_with_token(Secret::from(token.encode().to_string()), csr_of(&cfg), None)
        .await;
    denied(r, "invalid renewal token");
    e.store.shutdown().await.unwrap();
}

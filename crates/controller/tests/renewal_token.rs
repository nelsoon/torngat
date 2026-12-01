//! The way back for a node whose certificate has expired: a renewal token an admin makes through
//! the API (`POST /v1/platform/nodes/{node}:renewalToken`), spent once on the join endpoint
//! (`Join.RenewWithToken`) for a certificate for the node's enrolled key and name.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Env, env, n, node_cfg_valid, set_phase};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_agent::AgentConfig;
use torngat_controller::{identity, keys};
use torngat_pki::{RenewalToken, Validity};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RenewWithTokenRequest;
use torngat_proto::v1::join_client::JoinClient;
use torngat_store::Precondition;
use tower::ServiceExt;

const DAY: time::Duration = time::Duration::days(1);

/// Whole seconds, as certificates hold.
fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now - time::Duration::nanoseconds(now.nanosecond().into())
}

/// Expired a month ago.
fn expired() -> Validity {
    let now = now();
    Validity {
        not_before: now - DAY * 400,
        not_after: now - DAY * 35,
    }
}

/// Valid, not due for renewal.
fn fresh() -> Validity {
    Validity::starting(now() - DAY, DAY * 365)
}

fn csr_of(cfg: &AgentConfig) -> Vec<u8> {
    // Other kinds exist only with the `tpm` feature.
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    let key = torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

fn other_csr() -> Vec<u8> {
    torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap()
}

fn leaf(pem: &[u8]) -> Vec<u8> {
    torngat_pki::pem_certs(pem).unwrap().remove(0)
}

/// `POST /v1/platform/nodes/{node}:renewalToken` on the API, over the controller's store.
async fn api_token(e: &Env, node: &str, body: Value) -> (StatusCode, Value) {
    let dir = tempfile::tempdir().unwrap();
    let app = torngat_apiserver::router(torngat_apiserver::testing::state(&e.store, dir.path()));
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/platform/nodes/{node}:renewalToken"))
        .header(
            "authorization",
            format!("Bearer {}", torngat_apiserver::testing::TOKEN),
        )
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A token for `node` made through the API: its text.
async fn make_token(e: &Env, node: &str) -> String {
    let (s, v) = api_token(e, node, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["token"].as_str().unwrap().to_owned()
}

/// A token for `node` made at `created`, valid for `ttl`, written as the API does.
async fn token_made_at(
    e: &Env,
    node: &str,
    created: OffsetDateTime,
    ttl: time::Duration,
) -> String {
    let t = RenewalToken::generate(n(node)).unwrap();
    let key = keys::node_identity(&n(node)).unwrap();
    let cur = e.store.get(&key).await.unwrap().unwrap();
    let mut ident: torngat_pki::NodeIdentity = serde_json::from_slice(&cur.value).unwrap();
    ident.renewal_token = Some(t.record(created, ttl));
    e.store
        .put(
            key,
            serde_json::to_vec(&ident).unwrap(),
            Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
    t.encode().to_string()
}

/// A join endpoint client from source address 127.0.0.`source`, trusting the cluster CA.
async fn client(e: &Env, source: u8) -> JoinClient<tonic::transport::Channel> {
    use tonic::transport::{Certificate, Channel, ClientTlsConfig};
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(e.ca.cert_pem()))
        .domain_name(torngat_pki::CONTROLLER_NAME);
    let channel = Channel::from_shared(format!("https://{}", e.join))
        .unwrap()
        .local_address(Some(std::net::IpAddr::from([127, 0, 0, source])))
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    JoinClient::new(channel)
}

/// `RenewWithToken` from source address 127.0.0.`source`.
async fn rpc(e: &Env, source: u8, token: &str, csr: Vec<u8>) -> Result<String, tonic::Status> {
    client(e, source)
        .await
        .renew_with_token(RenewWithTokenRequest {
            api_version: API_VERSION.into(),
            token: token.into(),
            csr_der: csr,
        })
        .await
        .map(|r| r.into_inner().cert_chain_pem)
}

fn assert_denied(r: Result<String, tonic::Status>, what: &str) {
    let s = r.expect_err(what);
    assert_eq!(s.code(), tonic::Code::PermissionDenied, "{what}: {s}");
    // One answer for all: nothing tells which tokens or nodes exist.
    assert_eq!(s.message(), "invalid renewal token", "{what}");
}

/// Waits until `cond` holds, at most until `deadline`.
async fn until(what: &str, deadline: OffsetDateTime, mut cond: impl AsyncFnMut() -> bool) {
    while !cond().await {
        assert!(OffsetDateTime::now_utc() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_node_comes_back_with_a_renewal_token() {
    let e = env(Vec::new(), false).await;
    let mut cfg = node_cfg_valid(&e, "n1", "active", expired()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    std::fs::write(&path, &cfg.cert_pem).unwrap();
    cfg.cert_path = Some(path.clone());
    // It fails to connect until it has its new certificate, so its waits grow meanwhile: capped
    // at 10 s here, it is back well within the 30 s below whatever its draws (the agent's cap of
    // 60 s could make it miss them).
    cfg.reconnect.max = Duration::from_secs(10);
    let before = e.identity("n1").await;
    tokio::spawn(torngat_agent::run(
        cfg.clone(),
        torngat_agent::FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    // Expired: it cannot connect.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(e.links.stream_of(&n("n1")), None);

    // An admin makes a token; the node gets a certificate with it.
    let text = make_token(&e, "n1").await;
    let token = RenewalToken::parse(&text).unwrap();
    let renewed = torngat_agent::join::renew_with_token(&e.join, &cfg, &token)
        .await
        .unwrap();
    assert!(renewed.written);
    let new = leaf(&std::fs::read(&path).unwrap());
    let v = Validity::of(&new).unwrap();
    assert_eq!(v.not_after, renewed.not_after);
    assert!(v.contains(OffsetDateTime::now_utc()));
    // For its key and name, from the cluster CA.
    assert_eq!(torngat_pki::spki_sha256(&new).unwrap(), before.spki_sha256);
    assert_eq!(
        torngat_pki::subject(&new).unwrap(),
        torngat_pki::subject(&leaf(&cfg.cert_pem)).unwrap()
    );
    assert!(torngat_pki::issued_by(&new, e.ca.cert_der()));
    // Recorded, the token spent, the enrollment time kept.
    let after = e.identity("n1").await;
    assert_eq!(after.not_after, v.not_after);
    assert_eq!(after.issue_time, before.issue_time);
    assert_eq!(after.renewal_token, None);

    // The running agent takes it from the file, connects and registers what it holds.
    let n1 = n("n1");
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(30);
    until("never connected", deadline, async || {
        e.links.stream_of(&n1).is_some()
    })
    .await;
    until(
        "never registered the new certificate",
        deadline,
        async || {
            let v = e
                .store
                .get(&keys::node(&n1).unwrap())
                .await
                .unwrap()
                .unwrap();
            let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
            node.status.held_certificate_expire_time == Some(renewed.not_after)
        },
    )
    .await;

    // Used up.
    let again = identity::redeem(&e.store, &e.ca, &token, &csr_of(&cfg), now()).await;
    assert!(
        matches!(again, Err(identity::ResignError::BadToken)),
        "{again:?}"
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_tokens_are_refused_alike_and_a_refusal_spends_nothing() {
    let e = env(Vec::new(), false).await;
    // Each case from an address of its own (one attempt a minute per address), most on a node of
    // their own.
    let mut source = 10u8;
    let mut next = || {
        source += 1;
        source
    };

    // Wrong secret, and another node's secret under this node's name.
    let a = node_cfg_valid(&e, "a", "active", expired()).await;
    let b = node_cfg_valid(&e, "b", "active", expired()).await;
    let ta = make_token(&e, "a").await;
    let tb = make_token(&e, "b").await;
    let a_before = e.identity("a").await;
    let wrong = format!("torngatr1.a.{}", "00".repeat(32));
    assert_denied(rpc(&e, next(), &wrong, csr_of(&a)).await, "wrong secret");
    let b_secret = tb.rsplit('.').next().unwrap();
    let c = node_cfg_valid(&e, "c", "active", expired()).await;
    let tc = make_token(&e, "c").await;
    assert_denied(
        rpc(&e, next(), &format!("torngatr1.c.{b_secret}"), csr_of(&c)).await,
        "another node's secret",
    );
    // Another node's token with this node's key: for b, which is enrolled with another key.
    assert_denied(
        rpc(&e, next(), &tb, csr_of(&a)).await,
        "another node's token",
    );
    // This node's token with another key.
    let d = node_cfg_valid(&e, "d", "active", expired()).await;
    let td = make_token(&e, "d").await;
    let d_before = e.identity("d").await;
    assert_denied(rpc(&e, next(), &td, other_csr()).await, "another key");
    assert_eq!(e.identity("d").await, d_before, "not spent");

    // Expired token.
    let f = node_cfg_valid(&e, "f", "active", expired()).await;
    let tf = token_made_at(&e, "f", now() - DAY * 2, DAY).await;
    assert_denied(rpc(&e, next(), &tf, csr_of(&f)).await, "expired token");
    // No token made.
    let g = node_cfg_valid(&e, "g", "active", expired()).await;
    let fake = RenewalToken::generate(n("g")).unwrap().encode().to_string();
    assert_denied(rpc(&e, next(), &fake, csr_of(&g)).await, "no token");
    // A node that does not exist; a malformed token.
    let ghost = RenewalToken::generate(n("ghost"))
        .unwrap()
        .encode()
        .to_string();
    assert_denied(rpc(&e, next(), &ghost, other_csr()).await, "no node");
    assert_denied(
        rpc(&e, next(), "torngatr1.a.xyz", csr_of(&a)).await,
        "malformed",
    );

    // Decommissioned (being removed): refused.
    let h = node_cfg_valid(&e, "h", "active", expired()).await;
    let th = make_token(&e, "h").await;
    set_phase(&e, "h", "decommissioned").await;
    assert_denied(rpc(&e, next(), &th, csr_of(&h)).await, "decommissioned");
    // Removed: its identity (and the token in it) is gone.
    let i = node_cfg_valid(&e, "i", "active", expired()).await;
    let ti = make_token(&e, "i").await;
    let ikey = keys::node_identity(&n("i")).unwrap();
    e.store
        .delete(ikey.clone(), Precondition::None)
        .await
        .unwrap();
    assert_denied(rpc(&e, next(), &ti, csr_of(&i)).await, "removed");
    assert!(
        e.store.get(&ikey).await.unwrap().is_none(),
        "not made again"
    );
    // A node record gone with its identity left: refused too.
    let j = node_cfg_valid(&e, "j", "active", expired()).await;
    let tj = make_token(&e, "j").await;
    e.store
        .delete(keys::node(&n("j")).unwrap(), Precondition::None)
        .await
        .unwrap();
    assert_denied(rpc(&e, next(), &tj, csr_of(&j)).await, "no node record");

    // Another API version.
    let s = client(&e, next())
        .await
        .renew_with_token(RenewWithTokenRequest {
            api_version: "v0".into(),
            token: ta.clone(),
            csr_der: csr_of(&a),
        })
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s}");

    // None of the refusals spent a token or gave a certificate: each still works once for its own
    // node and key (directly, past the attempt limit).
    assert_eq!(e.identity("a").await, a_before);
    for (t, cfg) in [(&ta, &a), (&tb, &b), (&tc, &c), (&td, &d)] {
        let token = RenewalToken::parse(t).unwrap();
        identity::redeem(&e.store, &e.ca, &token, &csr_of(cfg), now())
            .await
            .unwrap_or_else(|err| panic!("{}: {err}", token.node()));
    }
    // Except where the node is not there to renew.
    let token = RenewalToken::parse(&th).unwrap();
    let r = identity::redeem(&e.store, &e.ca, &token, &csr_of(&h), now()).await;
    assert!(
        matches!(r, Err(identity::ResignError::Decommissioned)),
        "{r:?}"
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_gives_one_certificate_whether_the_certificate_expired_or_not() {
    // Without the controller's passes: its sweep would remove the expired token used below.
    let e = common::env_with(Vec::new(), false, false).await;
    // Not expired: it works too.
    let cfg = node_cfg_valid(&e, "n1", "active", fresh()).await;
    let before = e.identity("n1").await;
    let text = make_token(&e, "n1").await;
    let chain = rpc(&e, 20, &text, csr_of(&cfg)).await.unwrap();
    let new = leaf(chain.as_bytes());
    assert!(Validity::of(&new).unwrap().not_after > fresh().not_after);
    assert_eq!(torngat_pki::spki_sha256(&new).unwrap(), before.spki_sha256);
    // Used: refused, directly as over the endpoint.
    let token = RenewalToken::parse(&text).unwrap();
    let r = identity::redeem(&e.store, &e.ca, &token, &csr_of(&cfg), now()).await;
    assert!(matches!(r, Err(identity::ResignError::BadToken)), "{r:?}");

    // Expired at `now`, in time just before.
    let text = token_made_at(&e, "n1", now() - DAY, DAY).await;
    let token = RenewalToken::parse(&text).unwrap();
    let r = identity::redeem(&e.store, &e.ca, &token, &csr_of(&cfg), now()).await;
    assert!(matches!(r, Err(identity::ResignError::BadToken)), "{r:?}");
    let just_before = now() - time::Duration::seconds(1);
    identity::redeem(&e.store, &e.ca, &token, &csr_of(&cfg), just_before)
        .await
        .unwrap();

    // Two requests at once with one token: one certificate.
    let text = make_token(&e, "n1").await;
    let token = RenewalToken::parse(&text).unwrap();
    let csr = csr_of(&cfg);
    let (r1, r2) = tokio::join!(
        identity::redeem(&e.store, &e.ca, &token, &csr, now()),
        identity::redeem(&e.store, &e.ca, &token, &csr, now()),
    );
    assert_eq!(
        [r1.is_ok(), r2.is_ok()].iter().filter(|ok| **ok).count(),
        1,
        "{r1:?} {r2:?}"
    );
    let r = identity::redeem(&e.store, &e.ca, &token, &csr, now()).await;
    assert!(matches!(r, Err(identity::ResignError::BadToken)), "{r:?}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_token_replaces_the_older_one() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg_valid(&e, "n1", "active", expired()).await;
    let old = RenewalToken::parse(&make_token(&e, "n1").await).unwrap();
    let new = RenewalToken::parse(&make_token(&e, "n1").await).unwrap();
    let r = identity::redeem(&e.store, &e.ca, &old, &csr_of(&cfg), now()).await;
    assert!(matches!(r, Err(identity::ResignError::BadToken)), "{r:?}");
    identity::redeem(&e.store, &e.ca, &new, &csr_of(&cfg), now())
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempts_are_limited_per_source_and_a_stranger_cannot_hold_a_node_back() {
    let e = env(Vec::new(), false).await;
    let n1 = node_cfg_valid(&e, "n1", "active", expired()).await;
    let n2 = node_cfg_valid(&e, "n2", "active", expired()).await;
    let t1 = make_token(&e, "n1").await;
    let t2 = make_token(&e, "n2").await;
    let bogus = format!("torngatr1.n1.{}", "00".repeat(32));
    let exhausted = |r: Result<String, tonic::Status>, what: &str| {
        let s = r.expect_err(what);
        assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{what}: {s}");
    };
    // A stranger hammers n1 with wrong secrets: its first attempt is refused, the next ones are
    // stopped by its address's limit, whatever node they name or token they hold.
    assert_denied(rpc(&e, 30, &bogus, csr_of(&n1)).await, "bogus");
    for _ in 0..3 {
        exhausted(rpc(&e, 30, &bogus, csr_of(&n1)).await, "same source");
    }
    exhausted(
        rpc(&e, 30, &t2, csr_of(&n2)).await,
        "same source, good token",
    );
    // n1 itself, from another address, is not held back: at once, with its good token.
    let chain = rpc(&e, 31, &t1, csr_of(&n1)).await.unwrap();
    assert!(torngat_pki::issued_by(
        &leaf(chain.as_bytes()),
        e.ca.cert_der()
    ));
    // n2, whose attempt above was stopped by the stranger's address, from its own: the attempt
    // refused for its number spent nothing.
    rpc(&e, 32, &t2, csr_of(&n2)).await.unwrap();
    e.store.shutdown().await.unwrap();
}

async fn identity_bytes(e: &Env, node: &str) -> Vec<u8> {
    let key = keys::node_identity(&n(node)).unwrap();
    e.store.get(&key).await.unwrap().unwrap().value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_tokens_are_swept_and_leave_the_identity_as_it_was() {
    // Without the controller's passes: its own sweep would race the one under test.
    let e = common::env_with(Vec::new(), false, false).await;
    let now = now();
    // a and c: tokens that expired a day ago; b: one still valid.
    node_cfg_valid(&e, "a", "active", expired()).await;
    node_cfg_valid(&e, "b", "active", expired()).await;
    node_cfg_valid(&e, "c", "active", expired()).await;
    let a_before = identity_bytes(&e, "a").await;
    let c_before = identity_bytes(&e, "c").await;
    token_made_at(&e, "a", now - DAY * 2, DAY).await;
    let b_token = token_made_at(&e, "b", now, DAY).await;
    token_made_at(&e, "c", now - DAY * 2, DAY).await;
    assert_ne!(identity_bytes(&e, "a").await, a_before);

    // Before they expire (injected time), nothing goes.
    let r = identity::expire_renewal_tokens_once(&e.store, now - DAY - DAY / 2, 10).await;
    assert_eq!(r.unwrap(), 0);
    // At most `max` a pass: the rest at the next.
    let r = identity::expire_renewal_tokens_once(&e.store, now, 1).await;
    assert_eq!(r.unwrap(), 1);
    let r = identity::expire_renewal_tokens_once(&e.store, now, 1).await;
    assert_eq!(r.unwrap(), 1);
    let r = identity::expire_renewal_tokens_once(&e.store, now, 1).await;
    assert_eq!(r.unwrap(), 0);
    // Byte for byte as before the token: what the previous version reads.
    assert_eq!(identity_bytes(&e, "a").await, a_before);
    assert_eq!(identity_bytes(&e, "c").await, c_before);
    // The valid one is kept, and still works.
    let b = e.identity("b").await;
    let rec = b.renewal_token.unwrap();
    assert!(rec.admits(RenewalToken::parse(&b_token).unwrap().secret(), now));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_that_meets_a_change_leaves_it() {
    // Without the controller's passes: its own sweep would race the one under test.
    let e = common::env_with(Vec::new(), false, false).await;
    let now = now();
    node_cfg_valid(&e, "d", "active", expired()).await;
    token_made_at(&e, "d", now - DAY * 2, DAY).await;
    let key = keys::node_identity(&n("d")).unwrap();
    let read = e.store.get(&key).await.unwrap().unwrap();
    // Meanwhile, an admin makes a new token.
    let text = make_token(&e, "d").await;
    let r = identity::expire_renewal_token(&e.store, key, read, now).await;
    assert!(!r.unwrap(), "left alone");
    let rec = e.identity("d").await.renewal_token.unwrap();
    assert!(rec.admits(RenewalToken::parse(&text).unwrap().secret(), now));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_drops_an_expired_token_and_keeps_a_valid_one() {
    // Without the controller's passes: its own sweep would race the one under test.
    let e = common::env_with(Vec::new(), false, false).await;
    let now = now();
    let old = node_cfg_valid(&e, "e", "active", fresh()).await;
    token_made_at(&e, "e", now - DAY * 2, DAY).await;
    let current = identity::identity_record(&e.store, &n("e")).await.unwrap();
    identity::reissue(&e.store, &e.ca, &n("e"), &csr_of(&old), current, now)
        .await
        .unwrap();
    assert_eq!(
        e.identity("e").await.renewal_token,
        None,
        "expired: dropped"
    );

    let live = node_cfg_valid(&e, "f", "active", fresh()).await;
    token_made_at(&e, "f", now, DAY).await;
    let current = identity::identity_record(&e.store, &n("f")).await.unwrap();
    identity::reissue(&e.store, &e.ca, &n("f"), &csr_of(&live), current, now)
        .await
        .unwrap();
    assert!(e.identity("f").await.renewal_token.is_some(), "valid: kept");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_removes_expired_tokens_by_itself() {
    // The passes are started below, once the token is stored: their first housekeeping pass runs
    // at once, the next ones a minute apart. Nothing else writes the identity meanwhile (no agent
    // runs, no token is made).
    let e = common::env_with(Vec::new(), false, false).await;
    let now = now();
    node_cfg_valid(&e, "a", "active", expired()).await;
    let before = identity_bytes(&e, "a").await;
    token_made_at(&e, "a", now - DAY * 2, DAY).await;
    assert!(e.identity("a").await.renewal_token.is_some());
    tokio::spawn(e.ctl.clone().run_scheduler(Duration::from_millis(100)));
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(30);
    until(
        "the expired token was never removed",
        deadline,
        async || e.identity("a").await.renewal_token.is_none(),
    )
    .await;
    // As it was before the token: what the previous version reads.
    assert_eq!(identity_bytes(&e, "a").await, before);
    e.store.shutdown().await.unwrap();
}

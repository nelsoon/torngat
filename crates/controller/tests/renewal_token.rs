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

/// `RenewWithToken` from source address 127.0.0.`source`, trusting the cluster CA.
async fn rpc(e: &Env, source: u8, token: &str, csr: Vec<u8>) -> Result<String, tonic::Status> {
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
    // Each case on a node of its own and from an address of its own (one attempt a minute each).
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
    let s = {
        use tonic::transport::{Certificate, Channel, ClientTlsConfig};
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(e.ca.cert_pem()))
            .domain_name(torngat_pki::CONTROLLER_NAME);
        let ch = Channel::from_shared(format!("https://{}", e.join))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
        JoinClient::new(ch)
            .renew_with_token(RenewWithTokenRequest {
                api_version: "v0".into(),
                token: ta.clone(),
                csr_der: csr_of(&a),
            })
            .await
            .unwrap_err()
    };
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
    let e = env(Vec::new(), false).await;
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
async fn renewal_attempts_are_limited_per_source_and_per_node() {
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
    // A refused attempt from 127.0.0.30 for n1 ...
    assert_denied(rpc(&e, 30, &bogus, csr_of(&n1)).await, "bogus");
    // ... costs that address its minute, whatever the node ...
    exhausted(rpc(&e, 30, &t2, csr_of(&n2)).await, "same source");
    // ... and n1 its minute, whatever the address, even with its good token.
    exhausted(rpc(&e, 31, &t1, csr_of(&n1)).await, "same node");
    // Others go on: n2, whose attempt above was stopped by its address, from another one.
    rpc(&e, 32, &t2, csr_of(&n2)).await.unwrap();
    // The attempts refused for their number spent nothing: n1's token still works.
    let token = RenewalToken::parse(&t1).unwrap();
    identity::redeem(&e.store, &e.ca, &token, &csr_of(&n1), now())
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

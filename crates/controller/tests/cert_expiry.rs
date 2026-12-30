//! Expired node certificates are refused on the controller's clock, also on a resumed TLS session
//! (which carries the certificate of the session it resumes, never checked again by TLS) and on
//! streams opened before the certificate expired.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{env, node_cfg_valid};
use time::OffsetDateTime;
use torngat_agent::Connector;
use torngat_pki::Validity;
use torngat_proto::v1::HeartbeatRequest;

/// A certificate valid from now for `secs` seconds, in whole seconds as X.509 holds them (so that
/// this is exactly the certificate's validity).
fn short(secs: i64) -> Validity {
    let now = OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    Validity::starting(now, time::Duration::seconds(secs))
}

/// Lifetime of the certificates that expire during a test: long enough for its first calls on a
/// loaded machine (they are made right after it is issued, setup is done before).
const LIFETIME: i64 = 15;

/// How long from now until `t` (zero if it has passed).
fn until(t: OffsetDateTime) -> Duration {
    (t - OffsetDateTime::now_utc())
        .try_into()
        .unwrap_or(Duration::ZERO)
}

async fn heartbeat(c: &Connector) -> Result<tonic::Code, String> {
    let mut client = c.connect().await.map_err(|e| e.to_string())?;
    Ok(match client.heartbeat(HeartbeatRequest::default()).await {
        Ok(_) => tonic::Code::Ok,
        Err(s) => s.code(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_certificate_is_refused_after_tls_resumption() {
    let e = env(Vec::new(), false).await;
    let v = short(LIFETIME);
    let cfg = node_cfg_valid(&e, "n1", "active", v).await;
    // One connector: the second connection resumes the first one's TLS session.
    let c = Connector::new(&cfg).unwrap();
    assert_eq!(heartbeat(&c).await, Ok(tonic::Code::Ok));
    assert!(v.contains(OffsetDateTime::now_utc()), "made while valid");
    // Past its end, whole seconds included.
    tokio::time::sleep(until(v.not_after) + Duration::from_secs(2)).await;
    // A full handshake refuses the expired certificate (in TLS 1.3 the client may only learn it
    // on its first request)...
    let fresh = Connector::new(&cfg).unwrap();
    let r = heartbeat(&fresh).await;
    // Refused by TLS, not by the controller's check below.
    assert!(
        !matches!(r, Ok(tonic::Code::Ok | tonic::Code::Unauthenticated)),
        "full handshake must fail: {r:?}"
    );
    // ...and a resumed one, which TLS does not check again, is refused by the controller.
    assert_eq!(heartbeat(&c).await, Ok(tonic::Code::Unauthenticated));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_once_its_certificate_expires() {
    let e = env(Vec::new(), false).await;
    let v = short(LIFETIME);
    let cfg = node_cfg_valid(&e, "n1", "active", v).await;
    let mut client = torngat_agent::connect(&cfg).await.unwrap();
    let (_answers, rx) = tokio::sync::mpsc::channel(1);
    let mut requests = client
        .requests(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    // Open while the certificate is valid...
    let early = until(v.not_after - time::Duration::seconds(1));
    assert!(
        tokio::time::timeout(early, requests.message())
            .await
            .is_err(),
        "the stream must stay open while its certificate is valid"
    );
    // ...and ended after, at the next re-check (every 5 seconds), with room for a loaded machine.
    let end = tokio::time::timeout(
        until(v.not_after) + Duration::from_secs(15),
        requests.message(),
    )
    .await
    .expect("the stream must end");
    let status = end.expect_err("ends with an error");
    assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status}");
    e.store.shutdown().await.unwrap();
}

/// The controller's requests to a node (console output, console sessions, boot attestations) end with
/// its enrollment: its open stream ends at the next re-check (every 5 seconds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_stream_ends_once_its_node_is_revoked() {
    let e = env(Vec::new(), false).await;
    let cfg = common::node_cfg(&e, "n1", "active").await;
    let mut client = torngat_agent::connect(&cfg).await.unwrap();
    let (_answers, rx) = tokio::sync::mpsc::channel(1);
    let mut requests = client
        .requests(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let identity = torngat_controller::keys::node_identity(&common::n("n1")).unwrap();
    e.store
        .delete(identity, torngat_store::Precondition::None)
        .await
        .unwrap();
    // With room for a loaded machine.
    let end = tokio::time::timeout(Duration::from_secs(15), requests.message())
        .await
        .expect("the stream must end");
    assert_eq!(end.unwrap_err().code(), tonic::Code::PermissionDenied);
    e.store.shutdown().await.unwrap();
}

fn csr_of(cfg: &torngat_agent::AgentConfig) -> Vec<u8> {
    // Other kinds exist only with the `tpm` feature.
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    let key = torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

fn leaf(cfg: &torngat_agent::AgentConfig) -> Vec<u8> {
    torngat_pki::pem_certs(&cfg.cert_pem).unwrap().remove(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_node_re_signs_its_due_or_expired_certificate_for_its_key_only() {
    use torngat_controller::identity::{ResignError, resign_due};
    let e = env(Vec::new(), false).await;
    let now = OffsetDateTime::now_utc();
    let day = time::Duration::days(1);
    let past = Validity {
        not_before: now - day * 2,
        not_after: now - day,
    };
    let mut cfg = node_cfg_valid(&e, "n1", "active", past).await;
    let n1 = common::n("n1");
    // Not due yet: nothing to do.
    let valid = node_cfg_valid(&e, "n2", "active", short(3600)).await;
    let r = resign_due(
        &e.store,
        &e.ca,
        &common::n("n2"),
        &leaf(&valid),
        &csr_of(&valid),
        now,
    )
    .await;
    assert!(r.unwrap().is_none());

    // Another key is refused, and the identity is left as it was.
    let before = e.identity("n1").await;
    let other = node_cfg_valid(&e, "n3", "active", short(3600)).await;
    let r = resign_due(&e.store, &e.ca, &n1, &leaf(&cfg), &csr_of(&other), now).await;
    assert!(matches!(r, Err(ResignError::OtherKey)), "{r:?}");
    assert_eq!(e.identity("n1").await, before);
    // A name that is not enrolled is refused.
    let r = resign_due(
        &e.store,
        &e.ca,
        &common::n("n9"),
        &leaf(&cfg),
        &csr_of(&cfg),
        now,
    )
    .await;
    assert!(matches!(r, Err(ResignError::NotEnrolled)), "{r:?}");

    // The expired certificate is refused by the controller...
    assert!(
        torngat_agent::connect(&cfg)
            .await
            .unwrap()
            .heartbeat(HeartbeatRequest::default())
            .await
            .is_err()
    );
    // ...and its node gets a new one for the same key.
    let issued = resign_due(&e.store, &e.ca, &n1, &leaf(&cfg), &csr_of(&cfg), now)
        .await
        .unwrap()
        .expect("re-signed");
    assert!(Validity::of(&issued.cert_der).unwrap().contains(now));
    assert_eq!(
        torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
        before.spki_sha256
    );
    let after = e.identity("n1").await;
    assert_eq!(after.not_after, issued.not_after);
    assert_eq!(
        after.issue_time, before.issue_time,
        "enrollment time is kept"
    );
    cfg.cert_pem = issued.chain_pem.into_bytes();
    torngat_agent::connect(&cfg)
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();

    // Still valid but past two thirds of its lifetime: due, re-signed for the same key.
    let late = Validity {
        not_before: now - day * 3,
        not_after: now + day,
    };
    let cfg = node_cfg_valid(&e, "n4", "active", late).await;
    let n4 = common::n("n4");
    let issued = resign_due(&e.store, &e.ca, &n4, &leaf(&cfg), &csr_of(&cfg), now)
        .await
        .unwrap()
        .expect("due");
    assert!(Validity::of(&issued.cert_der).unwrap().not_after > late.not_after);
    assert_eq!(
        torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
        torngat_pki::spki_sha256(&leaf(&cfg)).unwrap()
    );
    assert_eq!(e.identity("n4").await.not_after, issued.not_after);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_agent_moves_to_its_renewed_certificate() {
    let e = env(Vec::new(), false).await;
    let v = short(LIFETIME);
    let mut cfg = node_cfg_valid(&e, "n1", "active", v).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    std::fs::write(&path, &cfg.cert_pem).unwrap();
    cfg.cert_path = Some(path.clone());
    let csr = csr_of(&cfg);
    tokio::spawn(torngat_agent::run(
        cfg,
        torngat_agent::FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    // Connected and registered with the first certificate: its session has a stream, one id per
    // session (opened after the session's registration)...
    let n1 = common::n("n1");
    // Its link is kept by its id (#181).
    let uid = e.uid("n1").await;
    let deadline = tokio::time::Instant::now() + until(v.not_after);
    let first = loop {
        if let Some(s) = e.links.stream_of(uid) {
            break s;
        }
        assert!(tokio::time::Instant::now() < deadline, "never registered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // ...then renewed (same key) while the agent runs, as the controller's renewer writes it.
    let renewed = Validity::starting(OffsetDateTime::now_utc(), time::Duration::days(1));
    let issued = e.ca.sign_node_csr_with(&csr, &n1, renewed).unwrap();
    std::fs::write(&path, issued.chain_pem.as_bytes()).unwrap();
    // Its connection ends once the old certificate expires; it connects again with the new one
    // and registers: a new session, whose stream follows its registration. Not the node record's
    // update time: a registration that reports nothing new writes nothing, and the renewed
    // certificate may already have been reported by the first session's inventory.
    let deadline = tokio::time::Instant::now() + until(v.not_after) + Duration::from_secs(30);
    loop {
        let stream = e.links.stream_of(uid);
        // Read after the stream: a new one seen before the old certificate expired was opened
        // before then.
        let now = OffsetDateTime::now_utc();
        if stream.is_some_and(|s| s != first) {
            assert!(
                now > v.not_after,
                "a new session before the old certificate expired"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the agent never came back with its renewed certificate"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    e.store.shutdown().await.unwrap();
}

//! Joins through any controller (spec PR 8b, edge cases of section 5, file keys; the TPM cases are
//! in `join_tpm.rs`): a controller that does not lead passes the join endpoint's connections on,
//! unread, to the leader's, where the joining node's TLS session ends; a connection from a
//! member's address, one that finds no leader or cannot reach it, and any connection to an
//! endpoint of the version before are served where they came, as before. Waits are bounded and on
//! conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/joins.rs"]
mod joins;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use joins::{Joins, Options, ip};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;
use torngat_agent::NodeKey;
use torngat_agent::inventory::DiskProtection;
use torngat_agent::join::{Enrolled, JoinError};
use torngat_api::Name;
use torngat_controller::join_pass::{PASS_BOUNDS, PassBounds};
use torngat_controller::keys;
use torngat_pki::{JoinToken, RenewalToken};
use torngat_proto::API_VERSION;
use torngat_proto::v1::join_client::JoinClient;
use torngat_proto::v1::{
    JoinRequest, RenewWithTokenRequest, ResumeJoinRequest, TpmJoinAnswer, TpmJoinRequest,
};
use torngat_store::Precondition;

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn fresh_key() -> String {
    torngat_pki::ca::node_key().unwrap().serialize_pem()
}

/// `torngatd join` with a file key, at `addr`.
async fn join_with(
    addr: &str,
    token: &str,
    node: &str,
    key_pem: &str,
    resume: bool,
) -> Result<Enrolled, JoinError> {
    let key = NodeKey::File(key_pem.as_bytes().to_vec());
    torngat_agent::join::join(
        addr,
        token,
        &n(node),
        &key,
        resume,
        DiskProtection::NoMarker,
    )
    .await
}

/// A join endpoint client from 127.0.0.`source`, trusting the cluster CA.
async fn client(j: &Joins, addr: &str, source: u8) -> JoinClient<tonic::transport::Channel> {
    common::join_client(
        addr,
        j.ca.cert_pem().as_bytes(),
        Ipv4Addr::new(127, 0, 0, source),
    )
    .await
}

/// What tells a controller apart in an answer: its address, its port, its node name, and the
/// metadata of a control endpoint's refusal.
fn names(j: &Joins) -> Vec<String> {
    let mut names = vec![format!(":{}", j.port), "torngat-".into()];
    for id in 1..=3 {
        names.push(ip(id).to_string());
        names.push(format!("m{id}"));
    }
    names
}

/// Checks that `s` names no controller, in its message or its metadata.
fn names_none(j: &Joins, what: &str, s: &tonic::Status) {
    let md = format!("{:?}", s.metadata());
    for name in names(j) {
        assert!(
            !s.message().contains(&name) && !md.contains(&name),
            "{what} names {name}: {s:?}"
        );
    }
}

/// Every line the program logs from its own crates, from the first call on (one subscriber for
/// the whole program).
fn logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("torngat=trace"))
            .with_ansi(false)
            .with_writer(move || Writer(writer.clone()))
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        buf
    })
    .clone()
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logged() -> String {
    String::from_utf8_lossy(&logs().lock().unwrap()).into_owned()
}

/// Case 1, 8 and 17, and the log of case 14: a file-key join at a controller that does not lead is
/// enrolled once, by the leader; the certificate the joining node sees there is the leader's; the
/// controller it reached neither read nor wrote its store (its join service had no call); and what
/// is logged during the join holds neither the token nor its secret. The leader's path is today's:
/// a leader of the version before serves a passed connection the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_through_a_follower() {
    let logs = logs();
    let j = Joins::form().await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let text = j.token(None).await;
    let before = j.store(follower).op_counts();

    // TLS at the follower's address ends at the leader.
    let seen = j.certificate_at(follower).await;
    assert_eq!(
        seen, j.members[&leader].cert,
        "not the leader's certificate"
    );
    assert_ne!(seen, j.members[&follower].cert);

    let enrolled = join_with(&j.addr(follower), &text, "n1", &fresh_key(), false)
        .await
        .unwrap();
    assert!(enrolled.cert_chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(j.identity_revision("n1").await.is_some(), "enrolled");
    assert_eq!(j.token_revision(&text).await, None, "spent");
    assert_eq!(
        j.store(follower).op_counts(),
        before,
        "the follower asked its store something"
    );
    // Once: the same token again, through the follower, is refused.
    let err = join_with(&j.addr(follower), &text, "n2", &fresh_key(), false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m == "invalid join token"),
        "{err}"
    );
    let log = logged();
    assert!(
        log.contains("join connection passed on to the leader"),
        "{log}"
    );
    let secret = text.split('.').nth(2).unwrap();
    assert_eq!(secret.len(), 64, "the secret's hex");
    let (t, _) = JoinToken::parse(&text).unwrap();
    assert!(!log.contains(secret) && !log.contains(&text), "{log}");
    assert!(
        log.contains(t.id()),
        "the leader logs the token's id: {log}"
    );
    drop(logs);
    j.shutdown().await;
}

/// Case 4, as the node sees a lost answer: a join through a follower completes (its answer is
/// then taken as lost: the test does not cut it), the lead moves, and `torngatd join` run again
/// resumes (`resume`), through the former leader, now a follower, at the new leader, which gives
/// a certificate for the enrolled key without the token; the identity is the one written once,
/// and the spent token, not resumed, enrolls nothing. The answer itself is not dropped on the
/// wire here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_whose_answer_was_lost_resumes_at_the_new_leader() {
    let j = Joins::form().await;
    let first = j.leader_id().await;
    let text = j.token(None).await;
    let key = fresh_key();
    // The answer of this join is the one lost.
    join_with(&j.addr(j.others(first)[0]), &text, "n1", &key, false)
        .await
        .unwrap();
    let written = j.identity_revision("n1").await.unwrap();
    let next = j.others(first)[1];
    j.hand(first, next).await;
    // Through the former leader, now a follower.
    let again = join_with(&j.addr(first), &text, "n1", &key, true)
        .await
        .unwrap();
    assert!(again.cert_chain_pem.contains("BEGIN CERTIFICATE"));
    assert_eq!(
        j.identity_revision("n1").await,
        Some(written),
        "one identity"
    );
    // Without resuming, the spent token enrolls nothing.
    let err = join_with(&j.addr(first), &text, "n1", &key, false)
        .await
        .unwrap_err();
    assert!(matches!(err, JoinError::Refused(_)), "{err}");
    j.shutdown().await;
}

/// Cases 6 and 7: one token used twice at once, at the leader and through a follower, enrolls one
/// node; the other is refused `invalid join token`. Tried again through a follower, it gets the
/// same answer as at the leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_spent_once_through_two_controllers() {
    let j = Joins::form().await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    for round in 0..3 {
        let text = j.token(None).await;
        let (a, b) = (format!("a{round}"), format!("b{round}"));
        let (at, via) = (j.addr(leader), j.addr(follower));
        let (ka, kb) = (fresh_key(), fresh_key());
        let (at_leader, through) = tokio::join!(
            join_with(&at, &text, &a, &ka, false),
            join_with(&via, &text, &b, &kb, false),
        );
        let enrolled = [&a, &b]
            .into_iter()
            .zip([&at_leader, &through])
            .filter(|(_, r)| r.is_ok())
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        assert_eq!(enrolled.len(), 1, "{at_leader:?} {through:?}");
        for r in [&at_leader, &through] {
            if let Err(e) = r {
                assert!(
                    matches!(e, JoinError::Refused(m) if m == "invalid join token"),
                    "{e}"
                );
            }
        }
        for name in [&a, &b] {
            assert_eq!(
                j.identity_revision(name).await.is_some(),
                enrolled.contains(name),
                "{name}"
            );
        }
        // Case 7: used, then tried again through the follower and at the leader.
        let mut answers = Vec::new();
        for id in [follower, leader] {
            let err = join_with(&j.addr(id), &text, "c", &fresh_key(), false)
                .await
                .unwrap_err();
            answers.push(err.to_string());
        }
        assert_eq!(answers[0], answers[1]);
        assert!(answers[0].contains("invalid join token"), "{answers:?}");
    }
    j.shutdown().await;
}

/// A CSR of a fresh key.
fn csr() -> Vec<u8> {
    torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap()
}

/// The five join calls, each made at `addr` from 127.0.0.`source` on a connection of its own;
/// their refusals, by name.
async fn five_calls(
    j: &Joins,
    addr: &str,
    source: u8,
    token: &str,
) -> Vec<(&'static str, tonic::Status)> {
    let (t, _) = JoinToken::parse(token).unwrap();
    let renewal = RenewalToken::generate(n("n1"))
        .unwrap()
        .encode()
        .to_string();
    let mut out = Vec::new();
    let s = client(j, addr, source)
        .await
        .join(JoinRequest {
            api_version: API_VERSION.into(),
            token_id: t.id().into(),
            token_secret: t.secret().to_vec(),
            node_name: "n1".into(),
            csr_der: csr(),
        })
        .await
        .unwrap_err();
    out.push(("Join", s));
    let s = client(j, addr, source)
        .await
        .resume_join(ResumeJoinRequest {
            api_version: API_VERSION.into(),
            node_name: "n1".into(),
            csr_der: csr(),
        })
        .await
        .unwrap_err();
    out.push(("ResumeJoin", s));
    let s = client(j, addr, source)
        .await
        .begin_tpm_join(TpmJoinRequest {
            api_version: API_VERSION.into(),
            token_id: t.id().into(),
            token_secret: t.secret().to_vec(),
            node_name: "n1".into(),
            csr_der: csr(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    out.push(("BeginTpmJoin", s));
    let s = client(j, addr, source)
        .await
        .finish_tpm_join(TpmJoinAnswer {
            challenge_id: "unknown".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    out.push(("FinishTpmJoin", s));
    let s = client(j, addr, source)
        .await
        .renew_with_token(RenewWithTokenRequest {
            api_version: API_VERSION.into(),
            token: renewal,
            csr_der: csr(),
        })
        .await
        .unwrap_err();
    out.push(("RenewWithToken", s));
    out
}

/// Checks the answers of [`five_calls`] at a controller that serves them without a leader: each
/// call that needs the store is `UNAVAILABLE`; `FinishTpmJoin` of a challenge this controller does
/// not hold is refused before (`unknown or expired challenge`); none names a controller.
fn served_here_without_a_leader(j: &Joins, answers: &[(&'static str, tonic::Status)]) {
    for (call, s) in answers {
        if *call == "FinishTpmJoin" {
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{call}: {s:?}");
            assert_eq!(s.message(), "unknown or expired challenge");
        } else {
            assert_eq!(s.code(), tonic::Code::Unavailable, "{call}: {s:?}");
        }
        names_none(j, call, s);
    }
}

/// Case 9: a controller that knows no leader (cut off, it started an election) serves the join
/// endpoint itself, and no answer to any of the five calls names a controller, in its text or its
/// metadata; nothing is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_join_endpoint_names_no_controller() {
    let j = Joins::form().await;
    let leader = j.leader_id().await;
    let cut = j.others(leader)[0];
    let text = j.token(None).await;
    let revision = j.token_revision(&text).await;
    j.net.isolate(cut);
    j.store(cut).raft().trigger().elect(false).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while j.store(cut).known_leader().is_some() {
        assert!(Instant::now() < deadline, "still names a leader");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let answers = five_calls(&j, &j.addr(cut), 1, &text).await;
    served_here_without_a_leader(&j, &answers);
    j.net.heal();
    assert_eq!(j.token_revision(&text).await, revision, "nothing spent");
    j.shutdown().await;
}

/// Case 10: a controller that knows the leader but cannot connect to its join endpoint serves the
/// connection itself within its connect bound, as in case 9: `UNAVAILABLE`, no controller named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_that_cannot_reach_the_leader_answers_itself() {
    let j = Joins::form_with(Options {
        bounds: PassBounds {
            connect: Duration::from_millis(500),
            ..PASS_BOUNDS
        },
        ..Options::default()
    })
    .await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let text = j.token(None).await;
    j.stop_endpoint(leader).await;
    let started = Instant::now();
    let answers = five_calls(&j, &j.addr(follower), 1, &text).await;
    // Five connections, each served within the connect bound and the store's read bound.
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    served_here_without_a_leader(&j, &answers);
    assert!(j.token_revision(&text).await.is_some(), "nothing spent");
    j.shutdown().await;
}

/// Case 11, and case 12 on the second hop: a follower behind (cut off, it starts no election)
/// still names the leader it last knew and passes on to it; that controller, which no longer
/// leads, gets the connection from a member's address, so it serves it itself rather than pass it
/// again: `UNAVAILABLE`, nothing spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_behind_passes_to_the_leader_it_last_knew() {
    let j = Joins::form().await;
    let old = j.leader_id().await;
    let [behind, next] = j.others(old)[..] else {
        panic!()
    };
    let text = j.token(None).await;
    let revision = j.token_revision(&text).await;
    j.store(behind).raft().runtime_config().elect(false);
    j.net.isolate(behind);
    j.store(old)
        .transfer_leader(next, Duration::from_secs(10))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(j.store(next).believes_leader() && j.store(old).known_leader() == Some(next)) {
        assert!(Instant::now() < deadline, "leadership did not move");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(j.store(behind).known_leader(), Some(old), "behind");
    // The joining node's connection reaches the controller that led: it is served there.
    let seen = j.certificate_at(behind).await;
    assert_eq!(seen, j.members[&old].cert);
    let next_before = j.store(next).op_counts();
    let err = join_with(&j.addr(behind), &text, "n1", &fresh_key(), false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m == "no controller leads now, or this one cannot reach it: run the command again"),
        "{err}"
    );
    assert_eq!(
        j.store(next).op_counts().1,
        next_before.1,
        "nothing written"
    );
    j.net.heal();
    assert_eq!(j.token_revision(&text).await, revision, "nothing spent");
    // Once it knows the new leader, the same token works through it.
    let deadline = Instant::now() + Duration::from_secs(20);
    while j.store(behind).known_leader() != Some(next) {
        assert!(Instant::now() < deadline, "never learns the new leader");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    join_with(&j.addr(behind), &text, "n1", &fresh_key(), false)
        .await
        .unwrap();
    j.shutdown().await;
}

/// Case 12: a connection from a member's address is served where it came, never passed on: two
/// controllers that each took the other for the leader could not send a connection back and
/// forth. Here a follower that knows the leader serves it, and nothing reaches the leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passed_connection_is_not_passed_again() {
    let j = Joins::form().await;
    let leader = j.leader_id().await;
    let [follower, other] = j.others(leader)[..] else {
        panic!()
    };
    let text = j.token(None).await;
    let leader_before = j.store(leader).op_counts();
    let member = 10 + u8::try_from(other).unwrap();
    let answers = five_calls(&j, &j.addr(follower), member, &text).await;
    served_here_without_a_leader(&j, &answers);
    assert_eq!(
        j.store(leader).op_counts(),
        leader_before,
        "reached the leader"
    );
    // The same from an address that is no member's: passed on, and answered by the leader.
    let s = client(&j, &j.addr(follower), 1)
        .await
        .resume_join(ResumeJoinRequest {
            api_version: API_VERSION.into(),
            node_name: "n1".into(),
            csr_der: csr(),
        })
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::NotFound, "{s:?}");
    j.shutdown().await;
}

/// Whether the other end closes `c` within `within` (or has already).
async fn closed(c: &mut TcpStream, within: Duration) -> bool {
    let mut b = [0u8; 64];
    let deadline = Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, c.read(&mut b)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
}

/// Case 13: connections passed on are bounded: past the number, one more is closed at once; the
/// idle ones are closed at their idle bound; and a join beside them, at the leader, still works.
/// The bounds on bytes and on the total time: `join_pass::tests`, where the far end does not close
/// first (here the leader's TLS would refuse junk before a byte bound is reached).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passed_connections_are_bounded() {
    let bounds = PassBounds {
        max: 2,
        connect: Duration::from_secs(1),
        idle: Duration::from_secs(2),
        total: Duration::from_secs(30),
        up: 64 << 10,
        down: 64 << 10,
    };
    let j = Joins::form_with(Options {
        bounds,
        ..Options::default()
    })
    .await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let at = j.addr(follower);
    // Two silent ones fill the places.
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(TcpStream::connect(&at).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut third = TcpStream::connect(&at).await.unwrap();
    assert!(
        closed(&mut third, Duration::from_millis(500)).await,
        "a third was taken"
    );
    // A join beside them, at the leader.
    let text = j.token(None).await;
    join_with(&j.addr(leader), &text, "n1", &fresh_key(), false)
        .await
        .unwrap();
    // The idle ones are closed at their bound (the leader's handshake bound is longer).
    let started = Instant::now();
    for c in &mut held {
        assert!(closed(c, Duration::from_secs(5)).await, "idle, still open");
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    j.shutdown().await;
}

/// A renewal token for `node`, written at the leader as the API writes it; its text.
async fn renewal_token(j: &Joins, node: &str) -> String {
    let t = RenewalToken::generate(n(node)).unwrap();
    let ikey = keys::node_identity(&n(node)).unwrap();
    let record = t.record(time::OffsetDateTime::now_utc(), time::Duration::hours(1));
    j.at_leader(|s| {
        let (ikey, record) = (ikey.clone(), record.clone());
        async move {
            let cur = s.get(&ikey).await.map_err(|e| e.to_string())?.unwrap();
            let mut ident: torngat_pki::NodeIdentity = serde_json::from_slice(&cur.value).unwrap();
            ident.renewal_token = Some(record);
            s.put(
                ikey,
                serde_json::to_vec(&ident).unwrap(),
                Precondition::Revision(cur.revision),
            )
            .await
            .map_err(|e| e.to_string())
        }
    })
    .await;
    t.encode().to_string()
}

/// `RenewWithToken` at `addr` from 127.0.0.`source`, with `token` and a CSR for `key`.
async fn renew(
    j: &Joins,
    addr: &str,
    source: u8,
    token: String,
    key: &rcgen::KeyPair,
) -> Result<tonic::Response<torngat_proto::v1::JoinResponse>, tonic::Status> {
    client(j, addr, source)
        .await
        .renew_with_token(RenewWithTokenRequest {
            api_version: API_VERSION.into(),
            token,
            csr_der: torngat_pki::ca::node_csr(key).unwrap(),
        })
        .await
}

/// Case 15 (decision 3 a): a renewal token passed on by a follower is counted by the leader under
/// the follower's address: it works once; another attempt through the same follower within a
/// minute, from another address, is refused `RESOURCE_EXHAUSTED`; sent to the leader, from yet
/// another address, it is not (`torngatd renew --controller`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_through_a_follower_shares_its_minute() {
    let j = Joins::form().await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let key = torngat_pki::ca::node_key().unwrap();
    let text = j.token(None).await;
    join_with(&j.addr(leader), &text, "n1", &key.serialize_pem(), false)
        .await
        .unwrap();
    // Its node record, as the node's first `Register` leaves it (the join made it `joining`).
    let node = serde_json::json!({
        "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform,
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
    j.write(
        &keys::node(&n("n1")).unwrap(),
        serde_json::to_vec(&node).unwrap(),
    )
    .await;
    let first = renewal_token(&j, "n1").await;
    renew(&j, &j.addr(follower), 1, first, &key).await.unwrap();
    let second = renewal_token(&j, "n1").await;
    let s = renew(&j, &j.addr(follower), 2, second.clone(), &key)
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s:?}");
    renew(&j, &j.addr(leader), 3, second, &key).await.unwrap();
    j.shutdown().await;
}

/// Case 16: an endpoint that passes nothing on answers itself off the leader: `UNAVAILABLE`,
/// today's no-leader answer (a real controller of the version before says "retry"), and spends
/// nothing; the node joins at another controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_that_does_not_pass_on_refuses_as_before() {
    let j = Joins::form_with(Options {
        passes: |_| false,
        ..Options::default()
    })
    .await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let text = j.token(None).await;
    let revision = j.token_revision(&text).await;
    let (t, _) = JoinToken::parse(&text).unwrap();
    let s = client(&j, &j.addr(follower), 1)
        .await
        .join(JoinRequest {
            api_version: API_VERSION.into(),
            token_id: t.id().into(),
            token_secret: t.secret().to_vec(),
            node_name: "n1".into(),
            csr_der: csr(),
        })
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
    assert_eq!(
        s.message(),
        "no controller leads now, or this one cannot reach it: run the command again"
    );
    // Its own certificate: nothing was passed on.
    assert_eq!(j.certificate_at(follower).await, j.members[&follower].cert);
    assert_eq!(j.token_revision(&text).await, revision, "nothing spent");
    join_with(&j.addr(leader), &text, "n1", &fresh_key(), false)
        .await
        .unwrap();
    j.shutdown().await;
}

/// What a join's answer says of the store, once every member has applied what was committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Enrolled: the token gone, the identity there.
    Enrolled,
    /// "no controller leads now": nothing written, the token there and no identity.
    NotEnrolled,
    /// Not confirmed: either of the two.
    Either,
}

fn outcome(r: &Result<Enrolled, JoinError>) -> Outcome {
    match r {
        Ok(_) => Outcome::Enrolled,
        Err(JoinError::Refused(m))
            if m == "no controller leads now, or this one cannot reach it: run the command again" =>
        {
            Outcome::NotEnrolled
        }
        Err(JoinError::Refused(m))
            if m == "the join was not confirmed: run `torngatd join` again; the same token \
                    works if the node was not enrolled" =>
        {
            Outcome::Either
        }
        Err(e) => panic!("unexpected answer: {e}"),
    }
}

/// One write per join (#258) across leader changes: leadership moves while a join's write is in
/// flight (the leader's disk stalls, so the write waits there; the handover starts once the
/// leader's store was asked for the write), repeated, and once before the join. On every member,
/// once it has applied what was committed: the token is there exactly when the node is not
/// enrolled, and the state is the one the answer says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_change_during_a_join_leaves_the_token_or_the_node_on_every_member() {
    let j = Joins::form().await;
    // Rounds whose write was proposed before the handover met it: answered not confirmed, or
    // enrolled although leadership moved after the write was asked.
    // The first handover of a round is asked while its write is in flight. One that failed is asked
    // again (`Joins::hand`), and leadership may then move only after the stall, the write answered:
    // such a round is counted too, so nothing here proves that a move met a write in flight. What
    // is checked on every member holds either way.
    let mut proposed = 0;
    for round in 0..6 {
        let node = format!("r{round}");
        let text = j.token(None).await;
        let (token, _) = JoinToken::parse(&text).unwrap();
        let tkey = keys::join_token(token.id()).unwrap();
        let ikey = keys::node_identity(&n(&node)).unwrap();
        let leader = j.leader_id().await;
        let next = j.others(leader)[0];
        // Round 0: the handover comes before the join, which the old leader passes on to the new
        // one; the stall below (on the old leader, now a follower) is not exercised there.
        if round == 0 {
            j.hand(leader, next).await;
        }
        j.store(leader)
            .stall_apply_until(Instant::now() + Duration::from_secs(3))
            .unwrap();
        let before = j.store(leader).op_counts().1;
        let call = tokio::spawn({
            let (addr, text, node) = (j.addr(leader), text.clone(), node.clone());
            async move { join_with(&addr, &text, &node, &fresh_key(), false).await }
        });
        if round > 0 {
            let deadline = Instant::now() + Duration::from_secs(10);
            while j.store(leader).op_counts().1 == before {
                assert!(Instant::now() < deadline, "round {round}: no write asked");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            j.hand(leader, next).await;
        }
        let answer = call.await.unwrap();
        let expected = outcome(&answer);
        let mut enrolled_here = false;
        // Written after the join: a member that has it has applied whatever the join committed.
        let marker = torngat_store::Key::new("test", ["marker", &round.to_string()]).unwrap();
        j.write(&marker, Vec::new()).await;
        for id in 1..=3 {
            let deadline = Instant::now() + Duration::from_secs(20);
            let rows = loop {
                let rows = j.store(id).local_dump().unwrap();
                if rows.iter().any(|(k, _)| *k == marker) {
                    break rows;
                }
                assert!(Instant::now() < deadline, "m{id} never applied the marker");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let has = |key: &torngat_store::Key| rows.iter().any(|(k, _)| k == key);
            let (token, enrolled) = (has(&tkey), has(&ikey));
            let what =
                format!("round {round}, m{id}: {expected:?}, token {token}, enrolled {enrolled}");
            assert_ne!(token, enrolled, "{what}");
            assert_eq!(
                has(&keys::node(&n(&node)).unwrap()),
                enrolled,
                "{what}: the node record"
            );
            enrolled_here = enrolled;
            match expected {
                Outcome::Enrolled => assert!(enrolled, "{what}"),
                Outcome::NotEnrolled => assert!(token, "{what}"),
                Outcome::Either => {}
            }
        }
        if round > 0 && (expected == Outcome::Either || enrolled_here) {
            proposed += 1;
        }
    }
    assert!(
        proposed > 0,
        "no round had its write proposed before the handover (every one was answered retry, \
         nothing written): the handover never met a proposed write"
    );
    j.shutdown().await;
}

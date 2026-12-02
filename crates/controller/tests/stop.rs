//! A controller that stops: its endpoints stop accepting at once, end within their grace, and
//! calls that meet the stopping store answer `UNAVAILABLE` (try again), not `INTERNAL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{Env, env, node_cfg};
use torngat_controller::{STOP_GRACE, Stop, TlsConfig};
use torngat_proto::API_VERSION;
use torngat_proto::v1::{AssignmentsRequest, RegisterRequest};

fn register() -> RegisterRequest {
    RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: b"{}".to_vec(),
    }
}

/// The environment's controller on a listener of its own, until the stop the caller requests.
async fn served(
    e: &Env,
) -> (
    std::net::SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), torngat_controller::ServeError>>,
) {
    let l = torngat_controller::tls::listen("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, stop) = Stop::new();
    let tls = TlsConfig {
        cert: e.cert.clone(),
        client_ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
    };
    let server = tokio::spawn(torngat_controller::serve(e.ctl.clone(), l, tls, stop));
    (addr, tx, server)
}

/// Calls made while Raft stops (the store's own shutdown, which `torngatd run` does last) and
/// after the store has shut down are answered `UNAVAILABLE`: the node tries again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_meet_a_stopping_store_answer_unavailable() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    c.register(register()).await.unwrap();
    // Raft stopped, the store not shut down yet.
    e.store.raft().shutdown().await.unwrap();
    let s = c.register(register()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s}");
    e.store.shutdown().await.unwrap();
    let s = c.register(register()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s}");
}

/// Once the stop is requested, the control and join endpoints refuse new connections (their
/// listening sockets are closed): a node sees a refused connection at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_endpoints_refuse_new_connections() {
    let e = env(Vec::new(), false).await;
    let (control, stop_control, _server) = served(&e).await;
    let jl = torngat_controller::tls::listen("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let join = jl.local_addr().unwrap();
    let (stop_join, stop) = Stop::new();
    let _joiner = tokio::spawn(torngat_controller::serve_join(
        torngat_controller::JoinService::new(e.store.clone(), e.ca.clone(), Vec::new()),
        jl,
        e.cert.clone(),
        stop,
    ));
    for addr in [control, join] {
        tokio::net::TcpStream::connect(addr).await.unwrap();
    }
    stop_control.send(true).unwrap();
    stop_join.send(true).unwrap();
    for addr in [control, join] {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                r => assert!(
                    tokio::time::Instant::now() < deadline,
                    "{addr} still accepts: {r:?}"
                ),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A stop ends the server within its grace: with no connection, and with connections that never
/// close (one in its TLS handshake, one idle, one with its assignment stream open).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_ends_within_its_grace_with_idle_and_busy_connections() {
    let e = env(Vec::new(), false).await;
    let within = STOP_GRACE + Duration::from_secs(2);

    let (_, stop, server) = served(&e).await;
    stop.send(true).unwrap();
    let r = tokio::time::timeout(within, server).await;
    assert!(matches!(r, Ok(Ok(Ok(())))), "no connection: {r:?}");

    let (addr, stop, server) = served(&e).await;
    let mut cfg = node_cfg(&e, "n1", "active").await;
    cfg.controller_url = format!("https://{addr}");
    // Connected, nothing sent.
    let _handshake = tokio::net::TcpStream::connect(addr).await.unwrap();
    // TLS done, no call.
    let _idle = torngat_agent::connect(&cfg).await.unwrap();
    // A node's assignment stream, which stays open.
    let mut busy = torngat_agent::connect(&cfg).await.unwrap();
    busy.register(register()).await.unwrap();
    let _stream = busy
        .assignments(AssignmentsRequest {})
        .await
        .unwrap()
        .into_inner();
    let start = std::time::Instant::now();
    stop.send(true).unwrap();
    let r = tokio::time::timeout(within, server).await;
    assert!(matches!(r, Ok(Ok(Ok(())))), "busy: {r:?}");
    assert!(start.elapsed() >= STOP_GRACE, "{:?}", start.elapsed());
    e.store.shutdown().await.unwrap();
}

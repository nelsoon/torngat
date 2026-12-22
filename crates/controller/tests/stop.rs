//! A controller that stops: its endpoints stop accepting at once, end within their grace, and
//! calls that meet the stopping store answer `UNAVAILABLE` (try again), not `INTERNAL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{Env, env, node_cfg};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use torngat_controller::{STOP_GRACE, STOP_HANDSHAKES, Stop, TlsConfig};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RegisterRequest;

fn register() -> RegisterRequest {
    RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: b"{}".to_vec(),
        ..Default::default()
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

/// Calls made while the store stops (Raft stopped by its shutdown, the store not released yet:
/// what `torngatd run` does last) and after the store has shut down are answered `UNAVAILABLE`:
/// the node tries again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_meet_a_stopping_store_answer_unavailable() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    c.register(register()).await.unwrap();
    e.store.stop_raft_as_shutdown_does().await.unwrap();
    let s = c.register(register()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s}");
    e.store.shutdown().await.unwrap();
    let s = c.register(register()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s}");
}

/// Raft stopped by itself (not by the store's shutdown: a panic, a storage error) is a fault:
/// calls answer `INTERNAL`, as before, not "try again".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_meet_a_raft_stop_nobody_asked_for_answer_internal() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    c.register(register()).await.unwrap();
    e.store.raft().shutdown().await.unwrap();
    let s = c.register(register()).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Internal, "{s}");
    e.store.shutdown().await.unwrap();
}

/// Once the stop is requested, the control and join endpoints refuse new connections at once
/// (their listening sockets are closed), well before the grace ends: while a node's sync
/// stream still keeps the control endpoint's server running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_endpoints_refuse_new_connections_at_once() {
    let e = env(Vec::new(), false).await;
    let (control, stop_control, server) = served(&e).await;
    let jl = torngat_controller::tls::listen("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let join = jl.local_addr().unwrap();
    let (stop_join, stop) = Stop::new();
    let _joiner = tokio::spawn(torngat_controller::serve_join(
        torngat_controller::JoinService::new(e.ctl.seam.clone()),
        jl,
        e.cert.clone(),
        None,
        stop,
    ));
    // A node's sync stream, which stays open through the grace.
    let mut cfg = node_cfg(&e, "n1", "active").await;
    cfg.controller_url = format!("https://{control}");
    let mut busy = torngat_agent::connect(&cfg).await.unwrap();
    busy.register(register()).await.unwrap();
    let _stream = common::sync(&mut busy).await.unwrap();
    for addr in [control, join] {
        tokio::net::TcpStream::connect(addr).await.unwrap();
    }
    let at_once = Duration::from_millis(300);
    assert!(at_once < STOP_GRACE);
    let stopped = tokio::time::Instant::now();
    stop_control.send(true).unwrap();
    stop_join.send(true).unwrap();
    for addr in [control, join] {
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                r => assert!(stopped.elapsed() < at_once, "{addr} still accepts: {r:?}"),
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert!(stopped.elapsed() < at_once, "{:?}", stopped.elapsed());
    assert!(
        !server.is_finished(),
        "the control endpoint's server must still be in its grace"
    );
    e.store.shutdown().await.unwrap();
}

/// A stop ends the server within its grace: with no connection, and with connections that never
/// close (one in its TLS handshake, one idle, one with its sync stream open).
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
    // A node's sync stream, which stays open.
    let mut busy = torngat_agent::connect(&cfg).await.unwrap();
    busy.register(register()).await.unwrap();
    let _stream = common::sync(&mut busy).await.unwrap();
    let start = std::time::Instant::now();
    stop.send(true).unwrap();
    let r = tokio::time::timeout(within, server).await;
    assert!(matches!(r, Ok(Ok(Ok(())))), "busy: {r:?}");
    assert!(start.elapsed() >= STOP_GRACE, "{:?}", start.elapsed());
    e.store.shutdown().await.unwrap();
}

/// The environment's join endpoint on a listener of its own, until the stop the caller requests.
async fn served_joins(
    e: &Env,
) -> (
    std::net::SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), torngat_controller::ServeError>>,
) {
    let l = torngat_controller::tls::listen("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, stop) = Stop::new();
    let joins = torngat_controller::JoinService::new(e.ctl.seam.clone());
    let server = torngat_controller::serve_join(joins, l, e.cert.clone(), None, stop);
    (addr, tx, tokio::spawn(server))
}

/// A connection of the node of `cfg` to `addr`, its TLS handshake done but for the client's last
/// flight, which the next write sends: the server's handshake is in progress until then.
fn begun(
    addr: std::net::SocketAddr,
    cfg: &torngat_agent::AgentConfig,
) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    let torngat_agent::NodeKey::File(key) = &cfg.key else {
        panic!("a key file");
    };
    let certs = |pem: &[u8]| {
        CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(certs(&cfg.ca_pem));
    let mut config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs(&cfg.cert_pem),
            PrivateKeyDer::from_pem_slice(key).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let name = ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap();
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    while conn.is_handshaking() {
        while conn.wants_write() {
            conn.write_tls(&mut tcp).unwrap();
        }
        assert!(conn.read_tls(&mut tcp).unwrap() > 0, "closed");
        conn.process_new_packets().unwrap();
    }
    rustls::StreamOwned::new(conn, tcp)
}

/// Ends the client's handshake and opens HTTP/2: the type of the first frame the server sends.
fn first_frame(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
) -> std::io::Result<u8> {
    use std::io::{Read, Write};
    // The client's preface and its empty SETTINGS frame.
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")?;
    let mut head = [0u8; 9];
    tls.read_exact(&mut head)?;
    Ok(head[3])
}

/// A connection whose TLS handshake is under way at the stop is served, on the control and on the
/// join endpoint: the server opens HTTP/2 on it (its SETTINGS frame). The time given is short
/// ([`STOP_HANDSHAKES`]) and a loaded machine may be late: one of several rounds must be served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_under_way_at_the_stop_is_served() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    for joins in [false, true] {
        let mut rounds = Vec::new();
        while !rounds.iter().any(|r| matches!(r, Ok(4))) {
            assert!(rounds.len() < 10, "joins: {joins}, {rounds:?}");
            let (addr, stop, server) = if joins {
                served_joins(&e).await
            } else {
                served(&e).await
            };
            let mut tls = begun(addr, &cfg);
            stop.send(true).unwrap();
            while TcpStream::connect(addr).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            rounds.push(first_frame(&mut tls));
            let r = tokio::time::timeout(STOP_GRACE + Duration::from_secs(5), server).await;
            assert!(matches!(r, Ok(Ok(Ok(())))), "{r:?}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A client silent in its handshake holds the stop for [`STOP_HANDSHAKES`], not for the grace, and
/// is closed then. (A loaded machine may be late: one of several rounds must be in time.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_silent_in_its_handshake_holds_the_stop_for_its_own_limit() {
    let e = env(Vec::new(), false).await;
    let mut took = Vec::new();
    while took.iter().all(|t| *t >= STOP_GRACE) {
        assert!(took.len() < 20, "held for the grace: {took:?}");
        let (addr, stop, server) = served_joins(&e).await;
        let mut silent = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let told = std::time::Instant::now();
        stop.send(true).unwrap();
        server.await.unwrap().unwrap();
        took.push(told.elapsed());
        assert!(told.elapsed() >= STOP_HANDSHAKES, "{took:?}");
        let end = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut [0u8; 1])).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "{end:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// Clients that connect without a pause do not keep the port open past the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_does_not_keep_the_port_open() {
    let e = env(Vec::new(), false).await;
    let (addr, stop, server) = served_joins(&e).await;
    let floods: Vec<_> = (0..4)
        .map(|_| {
            tokio::task::spawn_blocking(move || {
                let end = std::time::Instant::now() + Duration::from_secs(30);
                let mut made = 0u32;
                while std::net::TcpStream::connect(addr).is_ok() {
                    assert!(std::time::Instant::now() < end, "still accepting");
                    made += 1;
                }
                made
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let told = std::time::Instant::now();
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    for f in floods {
        assert!(f.await.unwrap() > 0);
    }
    assert!(
        told.elapsed() < Duration::from_secs(5),
        "{:?}",
        told.elapsed()
    );
    e.store.shutdown().await.unwrap();
}

/// The limits of a stop leave time to answer what they let in.
#[test]
fn the_limits_of_a_stop_are_pinned() {
    assert_eq!(STOP_GRACE, Duration::from_secs(1));
    assert_eq!(STOP_HANDSHAKES, Duration::from_millis(500));
    let first = torngat_apiserver::STOP_FIRST_REQUEST;
    assert_eq!(first, Duration::from_millis(250));
    assert!(STOP_HANDSHAKES + first < STOP_GRACE);
}

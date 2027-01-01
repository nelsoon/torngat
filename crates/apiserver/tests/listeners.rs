//! The API's listeners: TLS only ([`serve_tls`]), the administrator known by the key its client
//! certificate proves, on the network with a limit on refused requests and on loopback without
//! one, and the limits on what a caller that is not authenticated can make the server hold.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use torngat_apiserver::admin_keys::{AdminKey, AdminKeys};
use torngat_apiserver::auth::{MAX_CHECKS_IN_FLIGHT, MAX_REFUSALS};
use torngat_apiserver::routes::Side;
use torngat_apiserver::{
    HEAD_TIMEOUT, Listener, MAX_HEAD, STOP_FIRST_REQUEST, serve_tls, serve_tls_until, testing,
};
use torngat_pki::admin::AdminFingerprint;
use torngat_pki::{Ca, ServerRole};

/// The key file of the administrator the test store holds.
fn admin() -> Option<&'static str> {
    Some(&testing::admin_key().0)
}

/// A key file of a key the store does not hold, its client certificate self-signed.
static OTHER: LazyLock<(String, AdminFingerprint)> = LazyLock::new(|| {
    let (file, fp) = torngat_pki::admin::new_admin_key("other").unwrap();
    (file.to_string(), fp)
});

fn other() -> Option<&'static str> {
    Some(&OTHER.0)
}

struct Server {
    addr: SocketAddr,
    ca: Ca,
    store: torngat_store::Store,
    places: torngat_apiserver::places::Places,
    _dir: tempfile::TempDir,
}

/// The operators' API's `listener` over TLS with its certificate from a new cluster CA. Handshakes
/// are done one at a time here (the daemon bounds them with the controller's TLS listener).
async fn server(listener: Listener) -> Server {
    server_until(listener, None).await.0
}

/// [`server`], until the stop given and with that grace after it; and its end.
async fn server_until(
    listener: Listener,
    until: Option<(tokio::sync::oneshot::Receiver<()>, Duration)>,
) -> (
    Server,
    tokio::task::JoinHandle<Result<(), torngat_apiserver::ServeError>>,
) {
    let dir = tempfile::TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let state = testing::state(&store, dir.path());
    let places = state.places.clone();
    let ca = Ca::generate().unwrap();
    let api = ca.issue_server(ServerRole::Platform).unwrap();
    let config = testing::server_config(&api.chain_pem, &api.key_pem.unwrap());
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let incoming = futures_util::stream::unfold((l, acceptor), |(l, a)| async move {
        let (tcp, _) = l.accept().await.ok()?;
        let tls = a.accept(tcp).await;
        Some((tls, (l, a)))
    });
    let ended = match until {
        None => tokio::spawn(serve_tls(incoming, Side::Platform, state, listener)),
        Some((stop, grace)) => {
            let stop = async { stop.await.unwrap() };
            let side = Side::Platform;
            tokio::spawn(serve_tls_until(
                incoming, side, state, listener, stop, grace,
            ))
        }
    };
    let server = Server {
        addr,
        ca,
        store,
        places,
        _dir: dir,
    };
    (server, ended)
}

/// A server told to stop refuses new connections at once and answers what is under way: a request
/// whose head has begun to come. It closes a connection that waits for its next request, and ends
/// once none is left, before its grace; a request that never comes to its end holds it for the
/// grace and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_answers_the_requests_under_way_within_its_grace() {
    for (grace, whole) in [(30_000, true), (700, false)] {
        let grace = Duration::from_millis(grace);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (s, ended) = server_until(Listener::Network, Some((stopped, grace))).await;
        let mut idle = s.connect(admin()).await;
        idle.write_all(&keep()).await.unwrap();
        assert_eq!(read_answer(&mut idle).await, "HTTP/1.1 200 OK");
        let mut begun = s.connect(admin()).await;
        let (head, rest) = GET.split_at(GET.len() - 2);
        begun.write_all(head).await.unwrap();
        // Read by the server.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let told = Instant::now();
        stop.send(()).unwrap();
        while TcpStream::connect(s.addr).await.is_ok() {
            assert!(told.elapsed() < Duration::from_millis(500), "accepting");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(status_line(&mut idle).await, None, "an idle one is kept");
        if whole {
            begun.write_all(rest).await.unwrap();
            assert_eq!(status_line(&mut begun).await.unwrap(), "HTTP/1.1 200 OK");
        }
        let within = Duration::from_secs(10);
        let r = tokio::time::timeout(within, ended).await.unwrap().unwrap();
        assert!(r.is_ok(), "{r:?}");
        assert!(whole || told.elapsed() >= grace);
        s.store.shutdown().await.unwrap();
    }
}

/// A stop gives a connection that had no request yet, its handshake done, a short time for its
/// first one: sent then, it is answered; a connection that stays silent is closed at the end of
/// that time and holds the stop no longer (here, far less than the grace).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_a_short_time_for_a_connection_s_first_request() {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let grace = Duration::from_secs(60);
    let (s, ended) = server_until(Listener::Network, Some((stopped, grace))).await;
    let mut asks = s.connect(admin()).await;
    let mut silent = s.connect(admin()).await;
    // Taken by the server.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let told = Instant::now();
    stop.send(()).unwrap();
    // Told. (No probe of the port: one that meets the listener as it closes is retried by the
    // kernel after a second, past the time this request has.)
    tokio::time::sleep(Duration::from_millis(50)).await;
    asks.write_all(GET).await.unwrap();
    assert_eq!(status_line(&mut asks).await.unwrap(), "HTTP/1.1 200 OK");
    // Well before the time a request's head has at any time, which would close it too.
    let r = tokio::time::timeout(HEAD_TIMEOUT / 2, ended).await;
    assert!(r.unwrap().unwrap().is_ok());
    assert!(told.elapsed() >= STOP_FIRST_REQUEST);
    assert_eq!(status_line(&mut silent).await, None);
    s.store.shutdown().await.unwrap();
}

impl Server {
    /// A TLS connection that verifies the server as the CLI does, made with the key file `key`
    /// (none: no client certificate).
    async fn connect(&self, key: Option<&str>) -> tokio_rustls::client::TlsStream<TcpStream> {
        self.connect_with(testing::client_config(self.ca.cert_der(), key))
            .await
    }

    /// [`Server::connect`] with the client configuration `config` (and its session cache).
    async fn connect_with(
        &self,
        config: Arc<rustls::ClientConfig>,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        tokio_rustls::TlsConnector::from(config)
            .connect(
                ServerName::try_from(torngat_pki::PLATFORM_NAME).unwrap(),
                tcp,
            )
            .await
            .unwrap()
    }

    /// Sends `head` (and nothing after it) on a new connection made with `key`; the answer's
    /// status line, or `None` if the server closed the connection without one.
    async fn send(&self, key: Option<&str>, head: &[u8]) -> Option<String> {
        let mut c = self.connect(key).await;
        c.write_all(head).await.unwrap();
        status_line(&mut c).await
    }
}

/// The status line of the answer read on `c`, `None` if it closes first. Within 5 seconds.
async fn status_line(c: &mut (impl AsyncReadExt + Unpin)) -> Option<String> {
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !got.windows(2).any(|w| w == b"\r\n") {
            match c.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&b[..n]),
            }
        }
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&got).into_owned();
    text.split("\r\n")
        .next()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
}

const GET: &[u8] = b"GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_is_served_over_tls_and_authenticates_every_request() {
    let s = server(Listener::Network).await;
    assert_eq!(s.send(admin(), GET).await.unwrap(), "HTTP/1.1 200 OK");
    assert_eq!(
        s.send(None, GET).await.unwrap(),
        "HTTP/1.1 401 Unauthorized"
    );
    s.store.shutdown().await.unwrap();
}

/// Any certificate whose key the store does not hold passes the handshake and is refused at every
/// request: one self-signed by someone else, and a node's certificate of the cluster CA (its leaf
/// alone: the verifier takes no chain) (edge 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_stored_key_is_the_administrator_over_tls() {
    let s = server(Listener::Loopback).await;
    let node =
        s.ca.issue_node(&torngat_api::Name::new("n1").unwrap())
            .unwrap();
    let node_file = torngat_pki::cert_pem(&node.cert_der) + &node.key_pem.unwrap();
    for key in [other(), Some(node_file.as_str())] {
        assert_eq!(s.send(key, GET).await.unwrap(), "HTTP/1.1 401 Unauthorized");
    }
    assert_eq!(s.send(admin(), GET).await.unwrap(), "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

/// The same key in a new certificate (other names, other dates, even ones not reached yet) is the
/// same administrator: the fingerprint is of the public key (edge 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_certificate_of_the_same_key_is_accepted() {
    let s = server(Listener::Network).await;
    let file = &testing::admin_key().0;
    let key_pem = &file[file.find("-----BEGIN PRIVATE KEY-----").unwrap()..];
    let k = rcgen::KeyPair::from_pem(key_pem).unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["other.example".into()]).unwrap();
    p.not_before = rcgen::date_time_ymd(2030, 1, 1);
    p.not_after = rcgen::date_time_ymd(2031, 1, 1);
    let renewed = p.self_signed(&k).unwrap();
    assert_ne!(
        renewed.der().as_ref(),
        rustls::pki_types::CertificateDer::from_pem_slice(file.as_bytes())
            .unwrap()
            .as_ref()
    );
    let renewed_file = format!("{}{key_pem}", renewed.pem());
    assert_eq!(
        s.send(Some(&renewed_file), GET).await.unwrap(),
        "HTTP/1.1 200 OK"
    );
    s.store.shutdown().await.unwrap();
}

/// A key removed while its connection is open: its next request on that connection is refused,
/// nothing of the handshake or of an earlier request kept (edge 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_key_is_refused_on_its_open_connection() {
    let s = server(Listener::Loopback).await;
    let mut c = s.connect(admin()).await;
    c.write_all(&keep()).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 200 OK");
    let name = |n: &str| torngat_api::Name::new(n).unwrap();
    testing::write_keys(
        &s.store,
        &AdminKeys::new(vec![AdminKey {
            name: name("other"),
            fingerprint: OTHER.1,
        }])
        .unwrap(),
    )
    .await;
    c.write_all(&keep()).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 401 Unauthorized");
    // A key written by another than this server is taken once the list of refused keys has aged.
    tokio::time::sleep(torngat_apiserver::admin_keys::CACHE_MAX_AGE).await;
    assert_eq!(s.send(other(), GET).await.unwrap(), "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

/// A resumed session is the key of the handshake that made it, checked at each request as any
/// other: while that key is stored, a connection that resumes its session is let in; once it is
/// removed, one is refused. rustls has no renegotiation, so a client cannot change its
/// certificate on a connection (edge 12).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resumed_session_is_checked_as_its_first_key() {
    let s = server(Listener::Loopback).await;
    let config = testing::client_config(s.ca.cert_der(), admin());
    for kind in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
        let mut c = s.connect_with(config.clone()).await;
        assert_eq!(c.get_ref().1.handshake_kind(), Some(kind));
        c.write_all(GET).await.unwrap();
        assert_eq!(
            status_line(&mut c).await.unwrap(),
            "HTTP/1.1 200 OK",
            "{kind:?}"
        );
    }
    testing::write_keys(
        &s.store,
        &AdminKeys::one(torngat_api::Name::new("other").unwrap(), OTHER.1),
    )
    .await;
    let mut c = s.connect_with(config).await;
    assert_eq!(
        c.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "the session resumed"
    );
    c.write_all(GET).await.unwrap();
    assert_eq!(
        status_line(&mut c).await.unwrap(),
        "HTTP/1.1 401 Unauthorized"
    );
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_requests_are_limited_per_address() {
    let s = server(Listener::Network).await;
    for i in 0..MAX_REFUSALS {
        // Without a certificate, and with a key not stored.
        let key = if i % 2 == 0 { None } else { other() };
        assert_eq!(
            s.send(key, GET).await.unwrap(),
            "HTTP/1.1 401 Unauthorized",
            "refusal {i}"
        );
    }
    // From now on the address is not looked at further, the administrator's key included.
    for key in [None, other(), admin()] {
        assert_eq!(
            s.send(key, GET).await.unwrap(),
            "HTTP/1.1 429 Too Many Requests"
        );
    }
    s.store.shutdown().await.unwrap();
}

/// #442 (Q370 a): while the store cannot answer, a key cannot be checked (`503`), and such a
/// request is not a failed authentication: it does not count against its address, so the
/// administrator retrying is never held back by it (before, the eleventh request was `429`). A
/// real refusal still counts as before, in the same outage: a caller without a certificate is
/// refused `401` [`MAX_REFUSALS`] times, then the address gets `429`, the administrator included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unchecked_keys_do_not_count_against_the_address_while_the_store_cannot_answer() {
    let s = server(Listener::Network).await;
    s.store.shutdown().await.unwrap();
    for i in 0..3 * MAX_REFUSALS {
        let key = if i % 2 == 0 { other() } else { admin() };
        assert_eq!(
            s.send(key, GET).await.unwrap(),
            "HTTP/1.1 503 Service Unavailable",
            "request {i}"
        );
    }
    for i in 0..MAX_REFUSALS {
        assert_eq!(
            s.send(None, GET).await.unwrap(),
            "HTTP/1.1 401 Unauthorized",
            "refusal {i}"
        );
    }
    assert_eq!(
        s.send(admin(), GET).await.unwrap(),
        "HTTP/1.1 429 Too Many Requests"
    );
}

/// The loopback listener (TLS too) has no refusal limit: it stays the way in from the controller
/// itself, and every user of an SSH tunnel arrives there as 127.0.0.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loopback_listener_has_no_refusal_limit() {
    let s = server(Listener::Loopback).await;
    for i in 0..=2 * MAX_REFUSALS {
        let key = if i % 2 == 0 { None } else { other() };
        assert_eq!(
            s.send(key, GET).await.unwrap(),
            "HTTP/1.1 401 Unauthorized",
            "refusal {i}"
        );
    }
    assert_eq!(s.send(admin(), GET).await.unwrap(), "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

/// #157: nor a cap on key checks in flight. More than [`MAX_CHECKS_IN_FLIGHT`] requests with the
/// administrator's key, held in their check at once (the administrator keys' read waits), are
/// all served once it ends; on the network listener the one past the cap would get `429`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loopback_listener_has_no_in_flight_cap() {
    let s = server(Listener::Loopback).await;
    let key = torngat_apiserver::admin_keys::admin_keys_key().unwrap();
    let (reached, release) = s.store.pause_next_get(key);
    let mut conns = Vec::new();
    for _ in 0..=MAX_CHECKS_IN_FLIGHT {
        let mut c = s.connect(admin()).await;
        c.write_all(GET).await.unwrap();
        conns.push(c);
    }
    reached.await.unwrap();
    // Time for the server to take every request: a slow one can only make this pass without
    // proving it, never fail it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    release.send(()).unwrap();
    for (i, c) in conns.iter_mut().enumerate() {
        assert_eq!(
            status_line(c).await.unwrap(),
            "HTTP/1.1 200 OK",
            "request {i}"
        );
    }
    s.store.shutdown().await.unwrap();
}

/// On the wire, with every place the network can take taken: a write is answered `429` once its
/// head was sent, before its body; the connection then takes the body, dropped, and the next
/// requests, the version served among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_held_back_is_answered_before_its_body_and_keeps_its_connection() {
    let s = server(Listener::Network).await;
    let _held = testing::hold_network_places(&s.places);
    let (_, writes) = s.store.op_counts();
    let mut c = s.connect(admin()).await;
    let body = br#"{"ttl_seconds": 3600}"#;
    let head = format!(
        "POST /v1/platform/joinTokens HTTP/1.1\r\nHost: api\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    for _ in 0..2 {
        c.write_all(head.as_bytes()).await.unwrap();
        assert_eq!(read_answer(&mut c).await, "HTTP/1.1 429 Too Many Requests");
        c.write_all(body).await.unwrap();
    }
    assert_eq!(s.store.op_counts().1, writes, "nothing written");
    let version = b"GET /v1/version HTTP/1.1\r\nHost: api\r\n\r\n";
    c.write_all(version).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

/// On the wire: a client that says nothing more in the middle of its body, as one that vanished,
/// is answered `408` once the bound on the body has passed (30 s, waited for here), its connection
/// is closed and its place is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_silent_in_its_body_loses_its_connection_and_its_place() {
    let s = server(Listener::Network).await;
    let all = testing::hold_network_places(&s.places).len();
    let mut c = s.connect(admin()).await;
    c.write_all(
        b"POST /v1/platform/joinTokens HTTP/1.1\r\nHost: api\r\n\
          Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
    )
    .await
    .unwrap();
    let mut told = Vec::new();
    let to_the_end = c.read_to_end(&mut told);
    let ended = tokio::time::timeout(Duration::from_secs(120), to_the_end).await;
    ended.expect("the connection was kept open").unwrap();
    let told = String::from_utf8(told).unwrap();
    assert!(told.starts_with("HTTP/1.1 408 Request Timeout"), "{told}");
    assert_eq!(testing::hold_network_places(&s.places).len(), all);
    s.store.shutdown().await.unwrap();
}

/// The loopback listener marks its requests as its own: they are served from the places kept for
/// it while the network's are all taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loopback_listener_s_requests_take_the_places_kept_for_it() {
    let s = server(Listener::Loopback).await;
    let _held = testing::hold_network_places(&s.places);
    assert_eq!(s.send(admin(), GET).await.unwrap(), "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

/// A request that keeps its connection (no `Connection: close`).
fn keep() -> Vec<u8> {
    b"GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\n\r\n".to_vec()
}

/// Reads one whole answer (head and its `Content-Length` body) on `c`; its status line.
async fn read_answer(c: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if got.len() >= end + 4 + len {
                    return;
                }
            }
            let n = c.read(&mut b).await.unwrap();
            assert!(n > 0, "closed before a whole answer");
            got.extend_from_slice(&b[..n]);
        }
    })
    .await
    .unwrap();
    String::from_utf8_lossy(&got)
        .lines()
        .next()
        .unwrap()
        .to_owned()
}

/// Whether the server ends `c` (within 5 seconds) without another request.
async fn ended(c: &mut (impl AsyncReadExt + Unpin)) -> bool {
    let mut b = [0u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// After a refused request the server ends the connection, on both listeners; an authenticated
/// caller keeps its connection for the next request.
async fn refused_connections_end(
    mut c: impl AsyncReadExt + AsyncWriteExt + Unpin,
    mut ok: impl AsyncReadExt + AsyncWriteExt + Unpin,
) {
    c.write_all(&keep()).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 401 Unauthorized");
    assert!(ended(&mut c).await, "the refused connection stays open");
    for _ in 0..2 {
        ok.write_all(&keep()).await.unwrap();
        assert_eq!(read_answer(&mut ok).await, "HTTP/1.1 200 OK");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_request_ends_its_connection() {
    // On the network, with its refusal limit.
    let s = server(Listener::Network).await;
    refused_connections_end(s.connect(other()).await, s.connect(admin()).await).await;
    // Past the limit (429) too.
    for _ in 0..MAX_REFUSALS {
        s.send(None, GET).await;
    }
    let mut c = s.connect(admin()).await;
    c.write_all(&keep()).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 429 Too Many Requests");
    assert!(ended(&mut c).await);
    s.store.shutdown().await.unwrap();
    // On loopback, without one.
    let s = server(Listener::Loopback).await;
    refused_connections_end(s.connect(None).await, s.connect(admin()).await).await;
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_body_of_a_request_is_not_read_before_it_is_authenticated() {
    let s = server(Listener::Network).await;
    // Announces 1 GiB and sends none of it: answered at once.
    let head = b"PUT /v1/platform/images/i/upload/parts/1 HTTP/1.1\r\nHost: api\r\nContent-Length: 1073741824\r\n\r\n";
    let t = Instant::now();
    assert_eq!(
        s.send(None, head).await.unwrap(),
        "HTTP/1.1 401 Unauthorized"
    );
    assert!(t.elapsed() < Duration::from_secs(2));
    s.store.shutdown().await.unwrap();
}

/// A refused caller's body is not drained (only the administrator's, sent on, is: `auth::drain`):
/// the connection ends at once while the body is still being sent, not after the drain's 64 MiB or
/// 30 s. The refusal arm is the same on a controller that leads and one that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_caller_with_a_body_in_flight_is_closed_at_once() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use torngat_apiserver::auth::DRAIN_MAX;
    for (listener, key) in [(Listener::Network, other()), (Listener::Loopback, None)] {
        let s = server(listener).await;
        let (mut rd, mut wr) = tokio::io::split(s.connect(key).await);
        let head = "PUT /v1/platform/images/i/upload/parts/1 HTTP/1.1\r\nHost: api\r\n\
                    Content-Length: 1073741824\r\n\r\n";
        wr.write_all(head.as_bytes()).await.unwrap();
        let sent = Arc::new(AtomicU64::new(0));
        let writer = tokio::spawn({
            let sent = sent.clone();
            async move {
                let chunk = vec![7u8; 1 << 20];
                while wr.write_all(&chunk).await.is_ok() {
                    sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
            }
        });
        assert_eq!(read_answer(&mut rd).await, "HTTP/1.1 401 Unauthorized");
        assert!(ended(&mut rd).await, "the refused connection stays open");
        // Closed with most of the drain's 64 MiB unsent (what the sockets hold is far less).
        let at_close = sent.load(Ordering::Relaxed);
        assert!(
            at_close < DRAIN_MAX / 2,
            "{at_close} bytes sent before the close"
        );
        writer.abort();
        s.store.shutdown().await.unwrap();
    }
}

/// The head of a write that announces `length` bytes of JSON.
fn write_of(length: usize) -> Vec<u8> {
    format!(
        "POST /v1/platform/joinTokens HTTP/1.1\r\nHost: api\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
    )
    .into_bytes()
}

/// A request whose key cannot be checked now (`503`), answered before its body has come: what then
/// comes of the body is dropped, so the connection is not reset, the client has its answer, and the
/// connection takes the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_cannot_be_checked_is_answered_to_a_client_that_still_sends() {
    let s = server(Listener::Network).await;
    s.store.shutdown().await.unwrap();
    let body = vec![b' '; 8 << 10];
    for key in [admin(), other()] {
        let mut c = s.connect(key).await;
        for i in 0..3 {
            c.write_all(&write_of(body.len())).await.unwrap();
            let answer = read_answer(&mut c).await;
            assert_eq!(answer, "HTTP/1.1 503 Service Unavailable", "{i}");
            c.write_all(&body).await.unwrap();
        }
    }
}

/// What a caller that is not known sends after that answer is read for a short time and up to a
/// small size: one that announces a body and sends none of it, and one that sends without an end,
/// both lose their connection long before a silent one does ([`HEAD_TIMEOUT`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_body_after_a_key_that_cannot_be_checked_is_bounded() {
    let s = server(Listener::Network).await;
    s.store.shutdown().await.unwrap();
    for sends in [false, true] {
        let (mut rd, mut wr) = tokio::io::split(s.connect(other()).await);
        wr.write_all(&write_of(1 << 30)).await.unwrap();
        let answer = read_answer(&mut rd).await;
        assert_eq!(answer, "HTTP/1.1 503 Service Unavailable");
        let t = Instant::now();
        let writer = tokio::spawn(async move {
            let mut sent = 0;
            while sends && wr.write_all(&[b' '; 64 << 10]).await.is_ok() {
                sent += 64 << 10;
            }
            (sent, wr)
        });
        assert!(ended(&mut rd).await, "kept open");
        assert!(t.elapsed() < HEAD_TIMEOUT / 3, "{:?}", t.elapsed());
        let (sent, _wr) = writer.await.unwrap();
        // What the sockets hold is part of it.
        assert!(sent < 32 << 20, "{sent} bytes taken");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_head_is_bounded_in_size() {
    let s = server(Listener::Network).await;
    let big = format!(
        "GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(MAX_HEAD)
    );
    assert_eq!(
        s.send(admin(), big.as_bytes()).await.unwrap(),
        "HTTP/1.1 431 Request Header Fields Too Large"
    );
    // Within the bound, the same request goes through.
    let fits = format!(
        "GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(MAX_HEAD / 2)
    );
    assert_eq!(
        s.send(admin(), fits.as_bytes()).await.unwrap(),
        "HTTP/1.1 200 OK"
    );
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_or_slow_client_is_closed_after_the_head_timeout() {
    let s = server(Listener::Network).await;
    let t = Instant::now();
    // Silent after the handshake.
    let mut silent = s.connect(None).await;
    // A head that never ends.
    let mut slow = s.connect(None).await;
    slow.write_all(b"GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\n")
        .await
        .unwrap();
    for c in [&mut silent, &mut slow] {
        let mut b = [0u8; 256];
        let r = tokio::time::timeout(HEAD_TIMEOUT + Duration::from_secs(5), async {
            loop {
                match c.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(r.is_ok(), "not closed");
    }
    assert!(t.elapsed() >= HEAD_TIMEOUT - Duration::from_secs(1));
    s.store.shutdown().await.unwrap();
}

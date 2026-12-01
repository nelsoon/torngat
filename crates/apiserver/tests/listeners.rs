//! The API's listeners: TLS only on [`serve_tls`], plain HTTP on loopback only, and the limits on
//! what a caller that is not authenticated can make the server hold.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use torngat_apiserver::auth::MAX_REFUSALS;
use torngat_apiserver::{HEAD_TIMEOUT, MAX_HEAD, ServeError, serve, serve_tls, testing};
use torngat_pki::{Ca, ServerRole};

const TOKEN: &str = testing::TOKEN;

struct Server {
    addr: SocketAddr,
    ca: Ca,
    store: torngat_store::Store,
    _dir: tempfile::TempDir,
}

fn certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The API over TLS with the API's certificate from a new cluster CA. Handshakes are done one at
/// a time here (the daemon bounds them with the controller's TLS listener).
async fn server() -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let state = testing::state(&store, dir.path());
    let ca = Ca::generate().unwrap();
    let api = ca.issue_server(ServerRole::Api).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        certs(api.chain_pem.as_bytes()),
        PrivateKeyDer::from_pem_slice(api.key_pem.unwrap().as_bytes()).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let incoming = futures_util::stream::unfold((l, acceptor), |(l, a)| async move {
        let (tcp, _) = l.accept().await.ok()?;
        let tls = a.accept(tcp).await;
        Some((tls, (l, a)))
    });
    tokio::spawn(serve_tls(incoming, state));
    Server {
        addr,
        ca,
        store,
        _dir: dir,
    }
}

impl Server {
    /// A TLS connection that verifies the server as the CLI does.
    async fn connect(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca.cert_der().to_vec()))
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(torngat_pki::API_NAME).unwrap(), tcp)
            .await
            .unwrap()
    }

    /// Sends `head` (and nothing after it) on a new connection; the answer's status line, or
    /// `None` if the server closed the connection without one.
    async fn send(&self, head: &[u8]) -> Option<String> {
        let mut c = self.connect().await;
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

fn get(token: &str) -> Vec<u8> {
    format!(
        "GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_is_served_over_tls_and_authenticates_every_request() {
    let s = server().await;
    assert_eq!(s.send(&get(TOKEN)).await.unwrap(), "HTTP/1.1 200 OK");
    let no_token = b"GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n";
    assert_eq!(s.send(no_token).await.unwrap(), "HTTP/1.1 401 Unauthorized");
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_is_refused_off_loopback() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let state = testing::state(&store, dir.path());
    for addr in ["0.0.0.0:0", "192.0.2.1:8080", "[::]:0"] {
        let r = serve(addr.parse().unwrap(), state.clone()).await;
        assert!(
            matches!(r, Err(ServeError::NotLoopback(_))),
            "{addr}: {r:?}"
        );
    }
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_requests_are_limited_per_address() {
    let s = server().await;
    for i in 0..MAX_REFUSALS {
        let bad = format!("wrong-token-{i}-wrong-token-wrong-token");
        assert_eq!(
            s.send(&get(&bad)).await.unwrap(),
            "HTTP/1.1 401 Unauthorized",
            "refusal {i}"
        );
    }
    // From now on the address is not looked at further, the right token included.
    assert_eq!(
        s.send(&get("wrong-token-again-wrong-token-wrong"))
            .await
            .unwrap(),
        "HTTP/1.1 429 Too Many Requests"
    );
    assert_eq!(
        s.send(&get(TOKEN)).await.unwrap(),
        "HTTP/1.1 429 Too Many Requests"
    );
    s.store.shutdown().await.unwrap();
}

/// The plain listener on a free loopback port (`serve` binds it itself), and a way to connect
/// once it listens.
async fn loopback(state: torngat_apiserver::AppState) -> SocketAddr {
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    tokio::spawn(serve(addr, state));
    addr
}

async fn connect_plain(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect(addr).await {
            Ok(c) => return c,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// The plain listener on loopback has no refusal limit: it stays the way in from the controller
/// itself, and every user of an SSH tunnel arrives there as 127.0.0.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loopback_listener_has_no_refusal_limit() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let addr = loopback(testing::state(&store, dir.path())).await;
    let send = |head: Vec<u8>| async move {
        let mut c = connect_plain(addr).await;
        c.write_all(&head).await.unwrap();
        status_line(&mut c).await
    };
    for i in 0..=2 * MAX_REFUSALS {
        let bad = format!("wrong-token-{i}-wrong-token-wrong-token");
        assert_eq!(
            send(get(&bad)).await.unwrap(),
            "HTTP/1.1 401 Unauthorized",
            "refusal {i}"
        );
    }
    assert_eq!(send(get(TOKEN)).await.unwrap(), "HTTP/1.1 200 OK");
    store.shutdown().await.unwrap();
}

/// A request that keeps its connection (no `Connection: close`).
fn keep(token: &str) -> Vec<u8> {
    format!("GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer {token}\r\n\r\n")
        .into_bytes()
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
    c.write_all(&keep("wrong-token-wrong-token-wrong-token-x"))
        .await
        .unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 401 Unauthorized");
    assert!(ended(&mut c).await, "the refused connection stays open");
    for _ in 0..2 {
        ok.write_all(&keep(TOKEN)).await.unwrap();
        assert_eq!(read_answer(&mut ok).await, "HTTP/1.1 200 OK");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_request_ends_its_connection() {
    // TLS, with its refusal limit.
    let s = server().await;
    refused_connections_end(s.connect().await, s.connect().await).await;
    // Past the limit (429) too.
    for i in 0..MAX_REFUSALS {
        s.send(&get(&format!("wrong-token-{i}-wrong-token-wrong-token")))
            .await;
    }
    let mut c = s.connect().await;
    c.write_all(&keep(TOKEN)).await.unwrap();
    assert_eq!(read_answer(&mut c).await, "HTTP/1.1 429 Too Many Requests");
    assert!(ended(&mut c).await);
    s.store.shutdown().await.unwrap();
    // Plain, on loopback.
    let dir = tempfile::TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let addr = loopback(testing::state(&store, dir.path())).await;
    refused_connections_end(connect_plain(addr).await, connect_plain(addr).await).await;
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_body_of_a_request_is_not_read_before_it_is_authenticated() {
    let s = server().await;
    // Announces 1 GiB and sends none of it: answered at once.
    let head = b"PUT /v1/platform/images/i/upload/parts/1 HTTP/1.1\r\nHost: api\r\nContent-Length: 1073741824\r\n\r\n";
    let t = Instant::now();
    assert_eq!(s.send(head).await.unwrap(), "HTTP/1.1 401 Unauthorized");
    assert!(t.elapsed() < Duration::from_secs(2));
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_head_is_bounded_in_size() {
    let s = server().await;
    let big = format!(
        "GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(MAX_HEAD)
    );
    assert_eq!(
        s.send(big.as_bytes()).await.unwrap(),
        "HTTP/1.1 431 Request Header Fields Too Large"
    );
    // Within the bound, the same request goes through.
    let fits = format!(
        "GET /v1/platform/nodes HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer {TOKEN}\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(MAX_HEAD / 2)
    );
    assert_eq!(s.send(fits.as_bytes()).await.unwrap(), "HTTP/1.1 200 OK");
    s.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_or_slow_client_is_closed_after_the_head_timeout() {
    let s = server().await;
    let t = Instant::now();
    // Silent after the handshake.
    let mut silent = s.connect().await;
    // A head that never ends.
    let mut slow = s.connect().await;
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

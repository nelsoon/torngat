//! The place of an answer, over real connections: held until the client's side took its last byte.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector, client};
use torngat_pki::{Ca, ServerRole};
use torngat_store::Store;

use super::*;
use crate::sending::{Answers, OnWire, UNREAD_AT_MOST, Wire};
use crate::{Backup, Connections, testing};

const NODES: &str = "/v1/platform/nodes";
/// Answered with [`LARGE`] bytes.
const BACKUP: &str = "/v1/platform/backup";
/// More than the system holds for a connection whose client reads nothing.
const LARGE: usize = 16 << 20;
const CONNECTIONS: u32 = 64;
/// [`crate::sending::UNREAD_AT_MOST`] of a test.
const UNREAD: Duration = Duration::from_secs(2);

/// The API with the bounds [`SMALL`], on a listener of its own.
struct Env {
    conns: Connections,
    places: Places,
    store: Store,
    listener: TcpListener,
    tls: (TlsAcceptor, TlsConnector),
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let mut state = testing::state(&store, dir.path());
        state.places = Places::with(SMALL);
        state.backup = Backup::new(|| async { Ok(Some(vec![b'x'; LARGE])) });
        let places = state.places.clone();
        let ca = Ca::generate().unwrap();
        let api = ca.issue_server(ServerRole::Platform).unwrap();
        let server = testing::server_config(&api.chain_pem, &api.key_pem.unwrap());
        let client = testing::client_config(ca.cert_der(), None);
        Self {
            conns: Connections::new(
                testing::both_sides(state),
                CONNECTIONS as usize,
                Listener::Network,
            ),
            places,
            store,
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            tls: (server.into(), client.into()),
            _dir: dir,
        }
    }

    /// A connection of the administrator's, whose system takes little that is not read.
    async fn connect(&self) -> Client {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 << 10).unwrap();
        let to = self.listener.local_addr().unwrap();
        let (client, served) = tokio::join!(socket.connect(to), self.listener.accept());
        let (served, peer): (TcpStream, SocketAddr) = served.unwrap();
        let name = ServerName::try_from(torngat_pki::PLATFORM_NAME).unwrap();
        let (acceptor, connector) = &self.tls;
        let (client, served) = tokio::join!(
            connector.connect(name, client.unwrap()),
            acceptor.accept(served)
        );
        self.conns.serve(served.unwrap(), peer, testing::admin());
        Client(client.unwrap())
    }

    /// A connection that asked for `uri` and has begun to get the answer, of `200`.
    async fn asked(&self, uri: &str) -> Client {
        let mut c = self.connect().await;
        c.ask("GET", uri).await;
        c.begun("200").await;
        c
    }

    /// Waits until every connection has ended, and with it the answers it had: they are dropped just
    /// after its IO.
    async fn until_closed(&self) {
        let all = self.conns.open.clone().acquire_many_owned(CONNECTIONS);
        let all = tokio::time::timeout(Duration::from_secs(20), all).await;
        drop(all.unwrap().unwrap());
        self.until_taken(0).await;
    }

    async fn until_taken(&self, n: u32) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while self.places.in_flight() != n {
            let now = tokio::time::Instant::now();
            assert!(now < deadline, "{} taken", self.places.in_flight());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

struct Client(client::TlsStream<TcpStream>);

impl Client {
    async fn ask(&mut self, method: &str, uri: &str) {
        let head = format!("{method} {uri} HTTP/1.1\r\nHost: x\r\n\r\n");
        self.0.write_all(head.as_bytes()).await.unwrap();
    }

    /// Reads the first bytes of an answer: its status is `want`.
    async fn begun(&mut self, want: &str) {
        let mut first = [0; 12];
        let read = self.0.read_exact(&mut first);
        let read = tokio::time::timeout(Duration::from_secs(20), read).await;
        read.unwrap().unwrap();
        let first = Bytes::copy_from_slice(&first);
        assert_eq!(first, format!("HTTP/1.1 {want}"), "{first:?}");
    }

    /// Reads to the end of an answer's head.
    async fn head(&mut self) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(self.0.read_u8().await.unwrap());
        }
    }

    /// Reads the rest of a large answer: all of it came.
    async fn read(&mut self) {
        self.head().await;
        let mut body = vec![0; LARGE];
        self.0.read_exact(&mut body).await.unwrap();
        assert!(body.iter().all(|b| *b == b'x'));
    }
}

/// Answers that nobody reads are counted: as many as their principal has places, and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_is_not_read_holds_its_place() {
    let e = Env::new().await;
    let mut first = e.asked(BACKUP).await;
    let second = e.asked(BACKUP).await;
    // Their handlers have ended long since.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(e.places.in_flight(), SMALL.per_principal);
    let mut third = e.connect().await;
    third.ask("GET", BACKUP).await;
    third.begun("429").await;
    // Read to its end, or its connection closed, each gives its place back.
    first.read().await;
    e.until_taken(1).await;
    drop(second);
    e.until_taken(0).await;
    assert_eq!(free(&e.places), ALL_FREE);
    // The connection goes on.
    first.ask("GET", NODES).await;
    first.begun("200").await;
    e.store.shutdown().await.unwrap();
}

/// A client that takes nothing of its answer loses its connection, and with it the place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_whose_client_reads_nothing_is_closed() {
    let mut e = Env::new().await;
    e.conns.unread_at_most = UNREAD;
    let asked = Instant::now();
    let mut c = e.asked(BACKUP).await;
    assert_eq!(e.places.in_flight(), 1);
    e.until_closed().await;
    assert!(asked.elapsed() >= UNREAD / 2, "{:?}", asked.elapsed());
    assert_eq!(free(&e.places), ALL_FREE);
    let mut left = Vec::new();
    let cut = c.0.read_to_end(&mut left).await;
    // Reset: the system of the API's side keeps nothing of it either.
    assert_eq!(cut.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    assert!(left.len() < LARGE);
    e.store.shutdown().await.unwrap();
}

/// So does one whose answers hold no place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_never_reads_the_version_is_closed() {
    let mut e = Env::new().await;
    e.conns.unread_at_most = UNREAD;
    let mut c = e.connect().await;
    let many = "GET /v1/version HTTP/1.1\r\nHost: x\r\n\r\n".repeat(1000);
    let ended = async {
        loop {
            if let Err(ended) = c.0.write_all(many.as_bytes()).await {
                return ended.kind();
            }
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(60), ended).await;
    assert_eq!(ended.unwrap(), io::ErrorKind::ConnectionReset);
    e.until_closed().await;
    e.store.shutdown().await.unwrap();
}

/// And one that does not read a refusal: one of the gate's own holds its place too, one of a caller
/// that is not known has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_does_not_read_a_refusal_is_closed() {
    let mut e = Env::new().await;
    e.conns.unread_at_most = UNREAD;
    let query = format!("{NODES}?nothing=1");
    for (key, uri, want, taken) in [
        (testing::admin(), &*query, "HTTP/1.1 400", 1),
        (testing::proved(None), NODES, "HTTP/1.1 401", 0),
    ] {
        // Less than the answer.
        let (mut c, served) = tokio::io::duplex(64);
        e.conns.serve(served, ([192, 0, 2, 1], 1).into(), key);
        let head = format!("GET {uri} HTTP/1.1\r\nHost: x\r\n\r\n");
        c.write_all(head.as_bytes()).await.unwrap();
        tokio::time::sleep(UNREAD / 4).await;
        assert_eq!(e.places.in_flight(), taken, "{want}");
        assert_eq!(e.conns.open.available_permits(), CONNECTIONS as usize - 1);
        e.until_closed().await;
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.starts_with(want.as_bytes()), "{want}");
    }
    e.store.shutdown().await.unwrap();
}

/// What a connection waits for that takes nothing: a write, a flush or a shutdown. Each ends it, by a
/// reset, at the time and not before.
#[tokio::test(start_paused = true)]
async fn whatever_a_connection_writes_is_timed() {
    type Step = fn(Pin<&mut OnWire<Stuck>>, &mut Context<'_>) -> Poll<io::Result<()>>;
    let steps: [Step; 4] = [
        |io, cx| io.poll_write(cx, b"x").map_ok(drop),
        |io, cx| {
            io.poll_write_vectored(cx, &[io::IoSlice::new(b"x")])
                .map_ok(drop)
        },
        |io, cx| io.poll_flush(cx),
        |io, cx| io.poll_shutdown(cx),
    ];
    for step in steps {
        let reset = Arc::new(AtomicBool::new(false));
        let permit = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = permit.try_acquire_owned().unwrap();
        let io = Stuck(reset.clone());
        let mut io = OnWire::new(io, Answers::default(), UNREAD_AT_MOST, permit).unwrap();
        let from = tokio::time::Instant::now();
        let ended = std::future::poll_fn(|cx| step(Pin::new(&mut io), cx)).await;
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(from.elapsed().as_secs(), 30);
        assert!(reset.load(Ordering::Relaxed));
    }
}

/// A connection that takes nothing. It says whether it was to be reset.
struct Stuck(Arc<AtomicBool>);

impl Wire for Stuck {
    fn take_ahead(&self, _: u32) -> io::Result<()> {
        Ok(())
    }

    fn reset_at_drop(&self) -> io::Result<()> {
        self.0.store(true, Ordering::Relaxed);
        Ok(())
    }
}

impl AsyncRead for Stuck {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Stuck {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// One that takes a little at a time, for much longer than that, gets all of it: also while it takes
/// so little that this program has nothing to write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_reader_is_not_cut() {
    let mut e = Env::new().await;
    e.conns.unread_at_most = UNREAD;
    let mut c = e.asked(BACKUP).await;
    let asked = Instant::now();
    c.head().await;
    let mut taken = vec![0; 32 << 10];
    let mut left = LARGE;
    while asked.elapsed() < UNREAD * 4 {
        c.0.read_exact(&mut taken).await.unwrap();
        left -= taken.len();
        tokio::time::sleep(UNREAD / 8).await;
    }
    assert_eq!(e.places.in_flight(), 1);
    c.0.read_exact(&mut vec![0; left]).await.unwrap();
    e.until_taken(0).await;
    c.ask("GET", NODES).await;
    c.begun("200").await;
    e.store.shutdown().await.unwrap();
}

/// Every small answer gives its place back though nobody reads it, as the system holds it. A request
/// that follows on its connection is not begun before the answer ahead of it was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_gives_its_place_back_once_the_system_has_it() {
    let e = Env::new().await;
    for (method, uri, want) in [
        ("GET", NODES, "200"),
        ("HEAD", NODES, "200"),
        ("HEAD", BACKUP, "200"),
        ("GET", "/v1/nothing", "404"),
        ("PUT", NODES, "405"),
    ] {
        let mut c = e.connect().await;
        c.ask(method, uri).await;
        c.begun(want).await;
        e.until_taken(0).await;
        assert_eq!(free(&e.places), ALL_FREE, "{method} {uri}");
    }
    let mut c = e.asked(BACKUP).await;
    c.ask("GET", BACKUP).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(e.places.in_flight(), 1);
    c.read().await;
    c.begun("200").await;
    assert_eq!(e.places.in_flight(), 1);
    c.read().await;
    e.until_taken(0).await;
    e.store.shutdown().await.unwrap();
}

/// A stop leaves an answer under way to its client, and what ends the connections gives the places back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_leaves_an_answer_to_its_reader() {
    let e = Env::new().await;
    let mut read = e.asked(BACKUP).await;
    let _unread = e.asked(BACKUP).await;
    e.conns.stopping.send_replace(crate::Stopping::Answering);
    read.read().await;
    e.until_taken(1).await;
    e.conns.stopping.send_replace(crate::Stopping::Closed);
    e.until_closed().await;
    assert_eq!(free(&e.places), ALL_FREE);
    e.store.shutdown().await.unwrap();
}

/// A console holds none once it is open, however long it stays so.
#[test]
fn an_upgrade_holds_no_place() {
    let p = Places::with(SMALL);
    let answers = crate::sending::Answers::default();
    for (status, held) in [(StatusCode::SWITCHING_PROTOCOLS, 0), (StatusCode::OK, 1)] {
        let place = Arc::new(p.take(Listener::Network, &key(1)).unwrap());
        let answer = (status, "x").into_response();
        let answer = answers.clone().hold(answer, place);
        assert_eq!(p.in_flight(), held, "{status}");
        drop(answer);
    }
}

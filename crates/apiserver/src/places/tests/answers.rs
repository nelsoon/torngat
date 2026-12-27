//! The place of an answer, over real connections: held until the client's side took its last byte.

use std::net::{Ipv4Addr, SocketAddr};

use axum::body::Bytes;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector, client};
use torngat_pki::{Ca, ServerRole};
use torngat_store::Store;

use super::*;
use crate::{Backup, ClientKey, Connections, testing};

const NODES: &str = "/v1/platform/nodes";
/// Answered with [`LARGE`] bytes.
const BACKUP: &str = "/v1/platform/backup";
/// More than the system holds for a connection whose client reads nothing.
const LARGE: usize = 16 << 20;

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
            conns: Connections::new(testing::both_sides(state), 64, Listener::Network),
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
        let key = ClientKey(Some(testing::admin_key().1));
        self.conns.serve(served.unwrap(), peer, key);
        Client(client.unwrap())
    }

    /// A connection that asked for `uri` and has begun to get the answer, of `200`.
    async fn asked(&self, uri: &str) -> Client {
        let mut c = self.connect().await;
        c.ask("GET", uri).await;
        c.begun("200").await;
        c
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

    /// Reads the rest of a large answer: all of it came.
    async fn read(&mut self) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(self.0.read_u8().await.unwrap());
        }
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

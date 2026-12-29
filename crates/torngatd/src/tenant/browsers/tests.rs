#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use torngat_apiserver::web::WebInterface;
use torngat_apiserver::{SignIns, testing};
use torngat_controller::STOP_GRACE;
use torngat_oidc::ProviderKeys;
use torngat_store::{Leadership, NodeId};

use super::*;
use crate::sites::Names;

const API: &str = "api.example.com";

/// Within this a listener has opened, or is closed with its connections: a look, the grace and a slow
/// machine.
const SOON: Duration = Duration::from_secs(5);

/// It opens for a leader that a quorum confirmed, and for no other; a late confirmation closes nothing.
#[test]
fn only_a_confirmed_leader_opens_and_only_a_lost_lead_closes() {
    for (now, lead, open) in [
        (false, Lead::Serving, true),
        (false, Lead::Waiting, false),
        (false, Lead::Lost, false),
        (true, Lead::Serving, true),
        (true, Lead::Waiting, true),
        (true, Lead::Lost, false),
    ] {
        assert_eq!(is_open(now, lead), open, "{now} {lead:?}");
    }
}

/// What a controller sees: who leads, which the test decides for all.
struct Sees(NodeId, Arc<AtomicU64>);

impl Leadership for Sees {
    fn id(&self) -> NodeId {
        self.0
    }
    fn known_leader(&self) -> Option<NodeId> {
        Some(self.1.load(Ordering::SeqCst))
    }
}

/// A certificate for the API's name in `dir`, with the names: what a client trusts.
fn sites(dir: &std::path::Path) -> Vec<u8> {
    let names = "SIGN_IN=https://signin.example.com\nAPPLICATION=https://console.example.com\n\
                 API=https://api.example.com:8446\n";
    std::fs::write(dir.join("names"), names).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![API.to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let tls = dir.join("tls/api");
    std::fs::create_dir_all(&tls).unwrap();
    std::fs::write(tls.join("cert.pem"), cert.pem()).unwrap();
    std::fs::write(tls.join("key.pem"), key.serialize_pem()).unwrap();
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(tls.join("key.pem"), private).unwrap();
    cert.der().to_vec()
}

struct Client(Arc<rustls::ClientConfig>);

impl Client {
    /// A connection to `at` once one is taken there.
    async fn connect(&self, at: SocketAddr) -> TlsStream<TcpStream> {
        let end = Instant::now() + SOON;
        let tcp = loop {
            match TcpStream::connect(at).await {
                Ok(tcp) => break tcp,
                Err(e) => assert!(Instant::now() < end, "{at}: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let connector = tokio_rustls::TlsConnector::from(self.0.clone());
        let name = API.try_into().unwrap();
        connector.connect(name, tcp).await.unwrap()
    }
}

/// Asks on `c`, which is kept: the status of the answer.
async fn asks(c: &mut TlsStream<TcpStream>) -> String {
    let ask = b"GET /v1/orgs/acme/whoami HTTP/1.1\r\nHost: x\r\n\r\n";
    c.write_all(ask).await.unwrap();
    let mut got = vec![0; 4096];
    let n = c.read(&mut got).await.unwrap();
    String::from_utf8_lossy(&got[..n])[9..12].to_owned()
}

/// The listener of a controller, on a port of its own, with the operator's files in `dir`.
fn one(dir: &std::path::Path, state: AppState, current: Current) -> (Browsers, SocketAddr) {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = free.local_addr().unwrap();
    let names = Names::read(dir).unwrap().unwrap();
    let certificate = Certificate::of_the_api(dir, &names);
    let keys = SignIns {
        keys: ProviderKeys::new(),
        web: Some(WebInterface::new(names.application, names.sign_in, names.api).unwrap()),
    };
    let browsers = Browsers {
        at,
        api: CustomersApi::new(state.clone(), keys),
        certificate,
        state,
        current,
    };
    (browsers, at)
}

/// Two controllers, their addresses under one name. The one that leads answers; the other refuses the
/// connection, which is what sends a browser on. As the lead changes, the first closes its listener and
/// every connection made through it, one with a request half sent too, and the second opens; and back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_listener_for_browsers_follows_the_lead() {
    let dir = tempfile::tempdir().unwrap();
    let trusted = sites(dir.path());
    let store = testing::open_store(&dir.path().join("store")).await;
    let state = testing::state(&store, dir.path());
    // One port on two addresses, kept from every other program.
    let kept = |at: &str| {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(at.parse().unwrap()).unwrap();
        socket
    };
    let first = kept("127.0.0.1:0");
    let port = first.local_addr().unwrap().port();
    let second = kept(&format!("127.0.0.2:{port}"));
    let at = [&first, &second].map(|s| s.local_addr().unwrap());

    let leads = Arc::new(AtomicU64::new(1));
    let (stop, stopped) = Stop::new();
    let mut both = Vec::new();
    let mut running = tokio::task::JoinSet::new();
    for (id, at) in (1..).zip(at) {
        let names = Names::read(dir.path()).unwrap().unwrap();
        let certificate = Certificate::of_the_api(dir.path(), &names);
        let pages = WebInterface::new(names.application, names.sign_in, names.api).unwrap();
        let keys = SignIns {
            keys: ProviderKeys::new(),
            web: Some(pages),
        };
        let current = Current::with_bounds(Sees(id, leads.clone()), SOON * 10, SOON * 20);
        both.push(current.clone());
        let browsers = Browsers {
            at,
            api: CustomersApi::new(state.clone(), keys),
            certificate,
            state: state.clone(),
            current,
        };
        running.spawn(browsers.run(stopped.clone()));
    }
    let client = Client(testing::client_config(&trusted, None));

    // Nobody is confirmed yet, the one that takes itself for the leader neither.
    tokio::time::sleep(2 * LOOK).await;
    for at in at {
        assert!(TcpStream::connect(at).await.is_err(), "{at}");
    }
    for (now, before) in [(0, 1), (1, 0), (0, 1)] {
        leads.store(now as u64 + 1, Ordering::SeqCst);
        both[now].record(Instant::now(), &Ok(()));
        let mut idle = client.connect(at[now]).await;
        assert_eq!(asks(&mut idle).await, "401");
        let mut begun = client.connect(at[now]).await;
        begun.write_all(b"GET /v1/orgs/acme").await.unwrap();
        assert!(TcpStream::connect(at[before]).await.is_err());

        leads.store(before as u64 + 1, Ordering::SeqCst);
        let lost = Instant::now();
        for mut held in [idle, begun] {
            let mut rest = Vec::new();
            let closed = held.read_to_end(&mut rest);
            let closed = tokio::time::timeout(SOON, closed).await;
            assert!(closed.is_ok(), "still open");
            assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));
        }
        let took = lost.elapsed();
        assert!(took < STOP_GRACE + SOON / 2, "{took:?}");
        assert!(TcpStream::connect(at[now]).await.is_err());
    }
    stop.send(true).unwrap();
    while running.join_next().await.is_some() {}
    store.shutdown().await.unwrap();
}

/// A request under way when the lead is lost has the whole of the grace, counted from the stop, for its
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_under_way_at_the_loss_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let trusted = sites(dir.path());
    let store = testing::open_store(&dir.path().join("store")).await;
    let leads = Arc::new(AtomicU64::new(1));
    let current = Current::with_bounds(Sees(1, leads.clone()), SOON * 10, SOON * 20);
    current.record(Instant::now(), &Ok(()));
    let (browsers, at) = one(dir.path(), testing::state(&store, dir.path()), current);
    let (stop, stopped) = Stop::new();
    let running = tokio::spawn(browsers.run(stopped));

    let client = Client(testing::client_config(&trusted, None));
    let mut c = client.connect(at).await;
    let ask = b"POST /v1/orgs/acme/emergency:signIn HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\
                Content-Type: application/json\r\nOrigin: https://signin.example.com\r\n\r\n";
    c.write_all(ask).await.unwrap();
    // It waits for its body before anything of it is judged.
    let early = tokio::time::timeout(LOOK, c.read_u8()).await;
    assert!(early.is_err(), "{early:?}");
    leads.store(2, Ordering::SeqCst);
    while TcpStream::connect(at).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(STOP_GRACE * 7 / 10).await;
    let _ = c.write_all(b"{}").await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(SOON, c.read_to_end(&mut got)).await;
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 4"), "{got:?}");
    stop.send(true).unwrap();
    running.await.unwrap();
    store.shutdown().await.unwrap();
}

/// Without a certificate that can be used the port is closed, and it opens as a good one comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_that_comes_later_opens_the_listener() {
    let dir = tempfile::tempdir().unwrap();
    let trusted = sites(dir.path());
    let chain = dir.path().join("tls/api/cert.pem");
    let good = std::fs::read(&chain).unwrap();
    std::fs::write(&chain, "damaged").unwrap();
    let store = testing::open_store(&dir.path().join("store")).await;
    let current = Current::new(store.clone());
    current.record(Instant::now(), &Ok(()));
    let (mut browsers, at) = one(dir.path(), testing::state(&store, dir.path()), current);
    browsers.certificate = browsers.certificate.read_every(LOOK);
    let (stop, stopped) = Stop::new();
    let running = tokio::spawn(browsers.run(stopped));
    tokio::time::sleep(4 * LOOK).await;
    assert!(TcpStream::connect(at).await.is_err());

    std::fs::write(&chain, good).unwrap();
    let client = Client(testing::client_config(&trusted, None));
    assert_eq!(asks(&mut client.connect(at).await).await, "401");
    stop.send(true).unwrap();
    running.await.unwrap();
    store.shutdown().await.unwrap();
}

/// A listener that cannot be opened ends nothing: the program goes on, and its other listeners.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_is_taken_stops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    sites(dir.path());
    let store = testing::open_store(&dir.path().join("store")).await;
    let state = testing::state(&store, dir.path());
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let names = Names::read(dir.path()).unwrap().unwrap();
    let current = Current::new(store.clone());
    current.record(Instant::now(), &Ok(()));
    let browsers = Browsers {
        at: taken.local_addr().unwrap(),
        api: CustomersApi::new(state.clone(), ProviderKeys::new().into()),
        certificate: Certificate::of_the_api(dir.path(), &names),
        state,
        current,
    };
    let (stop, stopped) = Stop::new();
    let running = tokio::spawn(browsers.run(stopped));
    tokio::time::sleep(4 * LOOK).await;
    assert!(!running.is_finished());
    stop.send(true).unwrap();
    tokio::time::timeout(SOON, running).await.unwrap().unwrap();
    store.shutdown().await.unwrap();
}

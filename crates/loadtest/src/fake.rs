//! A fake controller for the fake nodes' tests: the control protocol over mTLS on a loopback
//! address, serving one comparison of the objects it is given, then what a test sends; it can
//! hold reports unanswered, stop leading (every call refused with a hint naming the leader), or
//! go away (its listener closed, every call ended without a hint).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::{broadcast, watch};
use tokio_stream::Stream;
use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER, RETRY_AFTER};
use torngat_proto::v1::control_server::{Control, ControlServer};
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::*;

/// The cluster CA and what it issued for the tests.
pub struct Pki {
    ca: torngat_pki::Ca,
}

impl Pki {
    pub fn new() -> Self {
        Self {
            ca: torngat_pki::Ca::generate().unwrap(),
        }
    }

    /// The configuration of node `name`, dialing `control`.
    pub fn node(&self, name: &str, control: SocketAddr) -> torngat_agent::AgentConfig {
        let issued = self
            .ca
            .issue_node(&torngat_api::Name::new(name.to_owned()).unwrap())
            .unwrap();
        torngat_agent::AgentConfig {
            controller_url: format!("https://{control}"),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: self.ca.cert_pem().as_bytes().to_vec(),
            cert_pem: issued.chain_pem.into_bytes(),
            key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy {
                first: Duration::from_millis(50),
                max: Duration::from_millis(200),
                healthy: Duration::from_secs(120),
                refused: Duration::from_secs(1),
            },
            member: None,
            follow: None,
        }
    }

    /// Takes a client with a key that the CA vouches for, and one without.
    fn asks_for_a_key(&self) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(self.ca.cert_pem().as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let provider = torngat_pki::tls::provider();
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .unwrap()
    }

    pub fn server_config(&self, role: torngat_pki::ServerRole) -> rustls::ServerConfig {
        let issued = self.ca.issue_server(role).unwrap();
        let chain = CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(issued.key_pem.unwrap().as_bytes()).unwrap();
        let mut c = rustls::ServerConfig::builder_with_provider(torngat_pki::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(self.asks_for_a_key())
            .with_single_cert(chain, key)
            .unwrap();
        c.alpn_protocols = vec![match role {
            torngat_pki::ServerRole::Controller => b"h2".to_vec(),
            torngat_pki::ServerRole::Api | torngat_pki::ServerRole::Platform => {
                b"http/1.1".to_vec()
            }
        }];
        c
    }

    /// The CA certificate and an administrator's key file (certificate, then key) in `dir`, as
    /// the API client reads them.
    pub fn admin_files(&self, dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let admin = self
            .ca
            .issue_node(&torngat_api::Name::new("admin".to_owned()).unwrap())
            .unwrap();
        let (ca, key) = (dir.join("ca.pem"), dir.join("admin.pem"));
        std::fs::write(&ca, self.ca.cert_pem()).unwrap();
        std::fs::write(&key, admin.chain_pem + &admin.key_pem.unwrap()).unwrap();
        (ca, key)
    }
}

/// What a fake API does with each connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiFake {
    /// Answers every request `200` with `{}`.
    Serve,
    /// `200`, then closes the connection (without saying so).
    ServeAndClose,
    /// `307` with a `Location` the client must not follow (a controller that does not lead).
    Redirect,
    /// Reads the request, then closes the connection without an answer.
    Drop,
    /// Takes the TCP connection and never answers its TLS handshake.
    Hang,
    /// Reads each request and never answers it, the connection held open.
    Silent,
    /// `429` to its first requests, that many, with `Retry-After: 0`; then as [`ApiFake::Serve`].
    HeldBack(u64),
    /// `429` with `Retry-After: 3600` to its first request; then as [`ApiFake::Serve`].
    HeldBackLong,
    /// `429` without `Retry-After`: refused for a while, not held back for a moment.
    Refused,
}

/// A loopback address where nothing listens for as long as the socket is kept: that one has the port and
/// does not listen, so a connection is refused. A port picked and let go could be given to the test's own
/// next listener (#139).
pub fn closed() -> (SocketAddr, tokio::net::TcpSocket) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    (socket.local_addr().unwrap(), socket)
}

/// A fake customers' API on a loopback address, HTTP/1.1 over TLS; the requests it read.
pub async fn api(pki: &Pki, does: ApiFake) -> (SocketAddr, Arc<AtomicU64>) {
    api_of(pki, torngat_pki::ServerRole::Api, does).await
}

/// [`api`], with the certificate of `role`.
pub async fn api_of(
    pki: &Pki,
    role: torngat_pki::ServerRole,
    does: ApiFake,
) -> (SocketAddr, Arc<AtomicU64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config(role)));
    let counted = hits.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, hits) = (acceptor.clone(), counted.clone());
            tokio::spawn(async move {
                if does == ApiFake::Hang {
                    let _held = tcp;
                    return std::future::pending().await;
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                // Requests without a body, one after the other on the connection.
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = tls.read(&mut buf).await {
                    seen.extend_from_slice(&buf[..n]);
                    while let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        seen.drain(..end + 4);
                        let earlier = hits.fetch_add(1, Ordering::SeqCst);
                        let answer = match does {
                            ApiFake::HeldBack(first) if earlier < first => {
                                "HTTP/1.1 429 Too Many Requests\r\nretry-after: 0\r\ncontent-length: 0\r\n\r\n"
                            }
                            ApiFake::HeldBackLong if earlier == 0 => {
                                "HTTP/1.1 429 Too Many Requests\r\nretry-after: 3600\r\ncontent-length: 0\r\n\r\n"
                            }
                            ApiFake::Refused => {
                                "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 0\r\n\r\n"
                            }
                            ApiFake::Redirect => {
                                "HTTP/1.1 307 Temporary Redirect\r\nlocation: https://192.0.2.1:8443/\r\ncontent-length: 0\r\n\r\n"
                            }
                            ApiFake::Drop => return,
                            ApiFake::Silent => continue,
                            _ => "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}",
                        };
                        if tls.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                        if does == ApiFake::ServeAndClose {
                            let _ = tls.shutdown().await;
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, hits)
}

/// What the fake controller does with the calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Leads,
    /// It no longer leads: every call is refused, naming the leader at this address.
    Moved(SocketAddr),
    /// Gone: no new connection, every call ended with no hint.
    Gone,
    /// It leads, but refuses heartbeats naming the leader at this address (a heartbeat that
    /// reached it after it lost the lead, the rest not yet ended).
    BeatMoved(SocketAddr),
    /// It leads but cannot serve yet (just after it took over): every call `UNAVAILABLE` with
    /// this retry hint in milliseconds, without the refusal of a controller that does not lead.
    NotReady(u64),
}

impl Mode {
    /// Whether its streams go on.
    fn leads(self) -> bool {
        matches!(self, Mode::Leads | Mode::BeatMoved(_))
    }
}

#[derive(Clone)]
pub struct Fake {
    pub addr: SocketAddr,
    mode: Arc<watch::Sender<Mode>>,
    /// Reports wait while this is true.
    hold: Arc<watch::Sender<bool>>,
    /// The objects of a comparison, as `Put`s.
    objects: Arc<Mutex<Vec<Put>>>,
    changes: broadcast::Sender<Msg>,
    reports: Arc<AtomicU64>,
    answered: Arc<AtomicU64>,
    /// The instance reports that arrived, in their order.
    told: Arc<Mutex<Vec<InstanceReport>>>,
    beats_refused: Arc<AtomicU64>,
    compared: Arc<AtomicU64>,
}

/// The operator's suspensions as a controller always sends them, naming nothing (#552): a node without
/// them starts nothing.
fn nothing_suspended() -> Put {
    Put {
        kind: Kind::Holds as i32,
        id: String::new(),
        revision: 1,
        json: serde_json::to_vec(&torngat_api::node::NodeHolds::default()).unwrap(),
    }
}

impl Fake {
    /// Serves on a new loopback address.
    pub async fn start(pki: &Pki) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = Self {
            addr: listener.local_addr().unwrap(),
            mode: Arc::new(watch::channel(Mode::Leads).0),
            hold: Arc::new(watch::channel(false).0),
            objects: Arc::new(Mutex::new(vec![nothing_suspended()])),
            changes: broadcast::channel(64).0,
            reports: Arc::default(),
            answered: Arc::default(),
            told: Arc::default(),
            beats_refused: Arc::default(),
            compared: Arc::default(),
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            pki.server_config(torngat_pki::ServerRole::Controller),
        ));
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let mut mode = fake.mode.subscribe();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    a = listener.accept() => a.unwrap(),
                    // Gone: the listener is dropped, new connections are refused.
                    _ = async { mode.wait_for(|m| *m == Mode::Gone).await.map(drop) } => return,
                };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = tx.send(Ok::<_, std::io::Error>(tls)).await;
                    }
                });
            }
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(ControlServer::new(fake.clone()))
                .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx)),
        );
        fake
    }

    /// An object every comparison sends, and every stream open now.
    pub fn put(&self, kind: Kind, id: &str, revision: u64, json: Vec<u8>) {
        let put = Put {
            kind: kind as i32,
            id: id.into(),
            revision,
            json,
        };
        self.objects.lock().unwrap().push(put.clone());
        let _ = self.changes.send(Msg::Put(put));
    }

    /// Object `id` leaves the node: sent to every stream open now, and in no comparison again.
    pub fn remove(&self, kind: Kind, id: &str, revision: u64) {
        let is = |p: &Put| p.kind == kind as i32 && p.id == id;
        self.objects.lock().unwrap().retain(|p| !is(p));
        let _ = self.changes.send(Msg::Remove(Remove {
            kind: kind as i32,
            id: id.into(),
            revision,
        }));
    }

    /// Its comparisons send no object of `kind` from now on.
    pub fn forget(&self, kind: Kind) {
        let of = |p: &Put| p.kind == kind as i32;
        self.objects.lock().unwrap().retain(|p| !of(p));
    }

    pub fn set_mode(&self, mode: Mode) {
        self.mode.send_replace(mode);
    }

    pub fn hold_reports(&self, hold: bool) {
        self.hold.send_replace(hold);
    }

    /// Reports that arrived, and those answered.
    pub fn reports(&self) -> (u64, u64) {
        (
            self.reports.load(Ordering::SeqCst),
            self.answered.load(Ordering::SeqCst),
        )
    }

    /// What arrived of instance `uid`, in its order.
    pub fn told(&self, uid: uuid::Uuid) -> Vec<InstanceReport> {
        let told = self.told.lock().unwrap();
        let of = told.iter().filter(|r| r.uid == uid.to_string());
        of.cloned().collect()
    }

    /// Comparisons it completed (one per stream).
    pub fn compared(&self) -> u64 {
        self.compared.load(Ordering::SeqCst)
    }

    /// Heartbeats it refused naming a leader ([`Mode::BeatMoved`]).
    pub fn beats_refused(&self) -> u64 {
        self.beats_refused.load(Ordering::SeqCst)
    }

    /// `Ok` while it leads; the refusal of its mode otherwise.
    fn serves(&self) -> Result<(), tonic::Status> {
        refusal_of(*self.mode.borrow())
    }
}

fn refusal_of(mode: Mode) -> Result<(), tonic::Status> {
    match mode {
        Mode::Leads | Mode::BeatMoved(_) => Ok(()),
        Mode::NotReady(ms) => {
            let mut s = tonic::Status::unavailable("sync is unavailable, retry");
            s.metadata_mut()
                .insert(RETRY_AFTER, ms.to_string().parse().unwrap());
            Err(s)
        }
        Mode::Moved(leader) => {
            let mut s = tonic::Status::unavailable("this controller does not lead");
            let md = s.metadata_mut();
            md.insert(NOT_LEADER, "1".parse().unwrap());
            md.insert(LEADER, "ctl-2".parse().unwrap());
            md.insert(LEADER_ADDRESS, leader.to_string().parse().unwrap());
            Err(s)
        }
        Mode::Gone => Err(tonic::Status::unavailable("gone")),
    }
}

/// A list's JSON of the controllers at `addrs`.
pub fn controllers(addrs: &[SocketAddr]) -> Vec<u8> {
    let list: Vec<_> = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            serde_json::json!({"node": format!("ctl-{}", i + 1), "id": i + 1,
                               "kind": "controller", "address": a.to_string()})
        })
        .collect();
    serde_json::json!({"version": 1, "controllers": list})
        .to_string()
        .into_bytes()
}

/// An instance placed on `node`, as JSON.
pub fn instance(node: &str, name: &str, uid: uuid::Uuid) -> Vec<u8> {
    serde_json::json!({
        "metadata": {"name": name, "scope": {"kind": "project", "org": "acme", "project": "web"},
                     "uid": uid, "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node},
    })
    .to_string()
    .into_bytes()
}

type Out<T> = Pin<Box<dyn Stream<Item = Result<T, tonic::Status>> + Send>>;
type Answer<T> = Result<tonic::Response<T>, tonic::Status>;

fn none<T>() -> Answer<T> {
    Err(tonic::Status::unimplemented("not in the fake"))
}

/// A stream that sends what `fill` sends, and ends with the refusal of the controller's mode
/// once it no longer leads.
fn stream<T: Send + 'static, F>(fake: &Fake, fill: F) -> Out<T>
where
    F: FnOnce(
            tokio::sync::mpsc::Sender<Result<T, tonic::Status>>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let mut mode = fake.mode.subscribe();
    tokio::spawn(async move {
        let moved = async { mode.wait_for(|m| !m.leads()).await.map(|m| *m) };
        tokio::select! {
            () = fill(tx.clone()) => {}
            m = moved => {
                if let Ok(m) = m {
                    let _ = tx.send(Err(refusal_of(m).unwrap_err())).await;
                }
            }
        }
    });
    Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))
}

#[tonic::async_trait]
impl Control for Fake {
    async fn register(&self, _: tonic::Request<RegisterRequest>) -> Answer<RegisterResponse> {
        self.serves()?;
        Ok(tonic::Response::new(RegisterResponse {
            protocol: torngat_proto::CONTROL_PROTOCOL,
            protocol_oldest: torngat_proto::CONTROL_PROTOCOL_OLDEST,
            // Its nodes have no volumes.
            node_uid: String::new(),
        }))
    }

    async fn heartbeat(&self, _: tonic::Request<HeartbeatRequest>) -> Answer<HeartbeatResponse> {
        if let Mode::BeatMoved(leader) = *self.mode.borrow() {
            self.beats_refused.fetch_add(1, Ordering::SeqCst);
            return Err(refusal_of(Mode::Moved(leader)).unwrap_err());
        }
        self.serves()?;
        Ok(tonic::Response::new(HeartbeatResponse::default()))
    }

    type SyncStream = Out<SyncDown>;

    async fn sync(&self, up: tonic::Request<tonic::Streaming<SyncUp>>) -> Answer<Self::SyncStream> {
        self.serves()?;
        let up = up.into_inner();
        let fake = self.clone();
        let mut changes = self.changes.subscribe();
        let objects = self.objects.lock().unwrap().clone();
        Ok(tonic::Response::new(stream(self, move |tx| {
            Box::pin(async move {
                // Held for the stream's life.
                let _up = up;
                let start = Msg::Start(Start {
                    history: vec![1],
                    stream: 1,
                    protocol: torngat_proto::CONTROL_PROTOCOL,
                    protocol_oldest: torngat_proto::CONTROL_PROTOCOL_OLDEST,
                });
                let revision = objects.iter().map(|p| p.revision).max().unwrap_or(1);
                let first = std::iter::once(start)
                    .chain(objects.into_iter().map(Msg::Put))
                    .chain([Msg::Compared(Compared { revision })]);
                let mut seq = 0;
                for m in first {
                    seq += 1;
                    let _ = tx.send(Ok(SyncDown { seq, msg: Some(m) })).await;
                }
                fake.compared.fetch_add(1, Ordering::SeqCst);
                while let Ok(m) = changes.recv().await {
                    seq += 1;
                    let _ = tx.send(Ok(SyncDown { seq, msg: Some(m) })).await;
                }
            })
        })))
    }

    /// Counts the report as it arrives, then refuses it unless the controller leads. A report
    /// it took in while held ([`Fake::hold_reports`]) is answered once released, whatever the
    /// controller became meanwhile (a report the old leader accepted before it lost the lead).
    async fn report_instance(&self, r: tonic::Request<InstanceReport>) -> Answer<ReportResponse> {
        self.reports.fetch_add(1, Ordering::SeqCst);
        self.told.lock().unwrap().push(r.into_inner());
        self.serves()?;
        let _ = self.hold.subscribe().wait_for(|h| !h).await;
        self.answered.fetch_add(1, Ordering::SeqCst);
        Ok(tonic::Response::new(ReportResponse {}))
    }

    async fn get_volume_key(
        &self,
        _: tonic::Request<VolumeKeyRequest>,
    ) -> Answer<VolumeKeyResponse> {
        none()
    }

    async fn report_pool(&self, _: tonic::Request<PoolReport>) -> Answer<ReportResponse> {
        none()
    }

    async fn report_volume(&self, _: tonic::Request<VolumeReport>) -> Answer<ReportResponse> {
        none()
    }

    async fn report_image(&self, _: tonic::Request<ImageReport>) -> Answer<ReportResponse> {
        none()
    }

    type ReadUploadStream = Out<UploadChunk>;

    async fn read_upload(
        &self,
        _: tonic::Request<ReadUploadRequest>,
    ) -> Answer<Self::ReadUploadStream> {
        none()
    }

    async fn get_guest_config(&self, _: tonic::Request<GuestConfigRequest>) -> Answer<GuestConfig> {
        none()
    }

    async fn get_host_target(&self, _: tonic::Request<HostTargetRequest>) -> Answer<HostTarget> {
        none()
    }

    type RequestsStream = Out<NodeRequest>;

    async fn requests(
        &self,
        _: tonic::Request<tonic::Streaming<NodeAnswer>>,
    ) -> Answer<Self::RequestsStream> {
        self.serves()?;
        Ok(tonic::Response::new(stream(self, |_| {
            Box::pin(std::future::pending())
        })))
    }

    type ConsoleStream = Out<ConsoleDown>;

    async fn console(
        &self,
        _: tonic::Request<tonic::Streaming<ConsoleUp>>,
    ) -> Answer<Self::ConsoleStream> {
        none()
    }

    async fn renew_certificate(
        &self,
        _: tonic::Request<RenewCertificateRequest>,
    ) -> Answer<JoinResponse> {
        none()
    }

    async fn issue_member_certificates(
        &self,
        _: tonic::Request<MemberCertificatesRequest>,
    ) -> Answer<MemberCertificates> {
        none()
    }
}

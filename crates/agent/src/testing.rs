//! What the unit tests share: a controller played as a service on one connection like the control
//! endpoint's, an instance on a fake runtime, and a node certificate in a file.

#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::time::Duration;

use tonic::transport::Channel;
use torngat_api::compute::Instance;
use torngat_proto::v1::HeartbeatRequest;
use torngat_proto::v1::control_client::ControlClient;
use uuid::Uuid;

use crate::{AgentConfig, FakeRuntime, NodeKey, Runtime, backoff, replace_private};

pub(crate) type HttpRequest = tonic::codegen::http::Request<tonic::body::Body>;

/// What a played service answers a call with.
pub(crate) type Answered = std::pin::Pin<
    Box<
        dyn Future<
                Output = Result<
                    tonic::codegen::http::Response<tonic::body::Body>,
                    std::convert::Infallible,
                >,
            > + Send,
    >,
>;

/// A client of `service`, on one connection with as many streams as the controller's have.
pub(crate) async fn served<S>(service: S) -> ControlClient<Channel>
where
    S: tower::Service<
            HttpRequest,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
            Future: Send,
        > + tonic::server::NamedService
        + Clone
        + Send
        + Sync
        + 'static,
{
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", l.local_addr().unwrap());
    let (conns, incoming) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            if conns.send(Ok::<_, std::io::Error>(tcp)).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .max_concurrent_streams(32)
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(incoming)),
    );
    let channel = tonic::transport::Endpoint::from_shared(at)
        .unwrap()
        .connect_lazy();
    ControlClient::new(channel)
}

/// [`served`] without a socket, so that a paused clock moves on only when nothing is to be done.
pub(crate) fn near<S>(service: S) -> ControlClient<Channel>
where
    S: tower::Service<
            HttpRequest,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
            Future: Send,
        > + tonic::server::NamedService
        + Clone
        + Send
        + Sync
        + 'static,
{
    let (conns, incoming) = tokio::sync::mpsc::channel(4);
    tokio::spawn(
        tonic::transport::Server::builder()
            .max_concurrent_streams(32)
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(incoming)),
    );
    let connector = tower::service_fn(move |_: tonic::transport::Uri| {
        let conns = conns.clone();
        async move {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let taken = conns.send(Ok::<_, std::io::Error>(theirs)).await;
            taken.map_err(|_| std::io::Error::other("no controller"))?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(ours))
        }
    });
    let channel = tonic::transport::Endpoint::from_static("http://controller.test")
        .connect_with_connector_lazy(connector);
    ControlClient::new(channel)
}

/// Whether a heartbeat on the connection of `client` is answered within 5 s: `ABORTED`, as a played
/// service answers what it does not know.
pub(crate) async fn beats(client: &ControlClient<Channel>) -> bool {
    let mut client = client.clone();
    let beat = client.heartbeat(HeartbeatRequest::default());
    let answered = tokio::time::timeout(Duration::from_secs(5), beat).await;
    matches!(answered, Ok(Err(s)) if s.code() == tonic::Code::Aborted)
}

/// An instance for the tests of the guest paths, started on `runtime`.
pub(crate) async fn started(runtime: &FakeRuntime) -> Instance {
    let inst: Instance = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "vm-1", "uid": Uuid::now_v7(), "generation": 1,
            "scope": {"kind": "project", "org": "acme", "project": "web"}},
        "spec": {"vcpus": 1, "memory_mib": 256},
    }))
    .unwrap();
    runtime.start(&inst, &[]).await.unwrap();
    inst
}

/// A node with its certificate in a file, and the certificates its CA would renew it with.
pub(crate) struct Renewing {
    pub(crate) cfg: AgentConfig,
    pub(crate) path: std::path::PathBuf,
    ca: torngat_pki::Ca,
    pub(crate) csr: Vec<u8>,
    pub(crate) now: time::OffsetDateTime,
    _dir: tempfile::TempDir,
}

impl Renewing {
    pub(crate) fn new() -> Self {
        let ca = torngat_pki::Ca::generate().unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        let mut r = Self {
            cfg: AgentConfig {
                controller_url: "https://127.0.0.1:1".into(),
                controller_name: "controller.torngat".into(),
                ca_pem: ca.cert_pem().as_bytes().to_vec(),
                cert_pem: vec![],
                key: NodeKey::File(key.serialize_pem().into_bytes()),
                cert_path: Some(path.clone()),
                reconnect: backoff::Policy::AGENT,
                member: None,
                follow: None,
            },
            path,
            ca,
            csr,
            now: time::OffsetDateTime::now_utc(),
            _dir: dir,
        };
        r.cfg.cert_pem = r.issued(0);
        replace_private(&r.path, &r.cfg.cert_pem).unwrap();
        r
    }

    /// Issued `secs` seconds from now: a later one expires later.
    pub(crate) fn issued(&self, secs: i64) -> Vec<u8> {
        let n1 = torngat_api::Name::new("n1").unwrap();
        let v = torngat_pki::Validity::starting(
            self.now + time::Duration::seconds(secs),
            torngat_pki::LEAF_LIFETIME,
        );
        self.ca
            .sign_node_csr_with(&self.csr, &n1, v)
            .unwrap()
            .chain_pem
            .into_bytes()
    }

    /// Writes `pem` to the file as the renewal does, after `after`.
    pub(crate) fn write_after(&self, after: Duration, pem: Vec<u8>) -> tokio::task::JoinHandle<()> {
        let path = self.path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            replace_private(&path, &pem).unwrap();
        })
    }
}

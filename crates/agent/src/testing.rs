//! A controller played in the unit tests: a service on one connection like the control endpoint's.

#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::time::Duration;

use tonic::transport::Channel;
use torngat_proto::v1::HeartbeatRequest;
use torngat_proto::v1::control_client::ControlClient;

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

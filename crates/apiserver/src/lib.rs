//! Torngat API server.
//!
//! REST/JSON following Google's API Improvement Proposals (AIP): resource-oriented paths, standard
//! methods, etags for concurrency (AIP-154), long-running operations (AIP-151), `request_id` for
//! idempotent creates (AIP-155), AIP-193 errors.
//!
//! Security rules enforced here (see docs/SECURITY-NOTES.md):
//! - every request is authenticated before routing: the key its connection's client proved in the
//!   TLS handshake must be one of the administrator keys the store keeps ([`admin_keys`]);
//! - server-set fields in request bodies are ignored;
//! - all user input is validated at this boundary (names in paths, specs, labels, sizes).
//!
//! The API is served over TLS only ([`serve_tls`]), with the API's certificate from the cluster
//! CA, on two listeners of the same router ([`Listener`]): one on the network, one on a loopback
//! address (the controller's own machine). There is no plain HTTP. Both bound what a caller can make
//! the server hold before it is authenticated: open connections, the size of a request's head and
//! the time to send it, each listener on its own. The network listener also limits refused
//! requests per address ([`auth`]); the loopback one does not, so that it stays the operator's way
//! in, and serves callers from a loopback address only. A request's body is not read before it is
//! authenticated.

#![forbid(unsafe_code)]

pub mod admin_keys;
pub mod auth;
mod backup;
mod console;
mod crud;
mod error;
mod handlers;
mod images;
mod join_tokens;
mod members;
mod networks;
mod renewal_tokens;
mod settings;
mod storage;
#[cfg(feature = "test-util")]
pub mod testing;

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::get;
use futures_util::{Stream, StreamExt};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use torngat_store::Store;
use tower::ServiceExt;

pub use auth::ClientKey;
pub use backup::Backup;
pub use console::{ConsoleError, Consoles, Session as ConsoleSession};
pub use error::ApiError;

/// Largest accepted request body.
pub const MAX_BODY: usize = 256 * 1024;
/// Connections open at once on one listener; more are closed at once.
pub const MAX_CONNECTIONS: usize = 1024;
/// Largest request line and headers, in bytes; larger ones are answered `431` and the connection
/// closed.
pub const MAX_HEAD: usize = 64 * 1024;
/// Time a client has to send a request's line and headers, the first and each one after it on
/// the same connection; a connection idle for longer is closed.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct AppState {
    pub store: Store,
    /// The administrator keys as last read, shared by every request ([`admin_keys::KeyCache`]).
    pub admin_keys: admin_keys::KeyCache,
    /// Pin of the cluster CA, embedded in the join tokens this server hands out.
    pub ca_hash: torngat_pki::CaHash,
    pub backup: Backup,
    /// Where image uploads are kept; `None`: uploads are refused.
    pub uploads: Option<torngat_uploads::Uploads>,
    /// Reads instances' console output from their nodes.
    pub consoles: Consoles,
    /// The node this controller runs on: it cannot be removed through the API. Nodes have no
    /// `controller` role yet (#74): once they do, refuse removing a node that holds it instead.
    pub controller_node: Option<torngat_api::Name>,
    /// Who leads the store's group, as this replica sees it: where a request that needs the
    /// leader is sent (not used by a route yet).
    pub leader: torngat_members::leader::Leader,
    /// Whether this controller is current as the leader (not used by a route yet).
    pub current: torngat_members::leader::Current,
}

async fn not_found() -> ApiError {
    ApiError::NotFound("resource".into())
}

/// Builds the HTTP router.
pub fn router(state: AppState) -> Router {
    use handlers::*;
    Router::new()
        .route(
            "/v1/orgs/{org}/projects/{project}/instances",
            get(list_instances).post(create_instance),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/instances/{instance}",
            get(get_instance)
                .patch(update_instance)
                .delete(delete_instance),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/instances/{instance}/console",
            get(console::console_session),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput",
            get(console::get_console_output),
        )
        .route("/v1/version", get(get_version))
        .route("/v1/operations/{id}", get(get_operation))
        .route("/v1/platform/nodes", get(list_nodes))
        .route("/v1/platform/members", get(members::list))
        // `{node}:renew`
        .route(
            "/v1/platform/members/{node}",
            axum::routing::post(members::renew),
        )
        .route(
            "/v1/platform/nodes/{node}",
            get(get_node)
                .patch(update_node)
                .delete(delete_node)
                // `{node}:renewalToken`
                .post(renewal_tokens::post_node),
        )
        .route(
            "/v1/platform/joinTokens",
            get(join_tokens::list_join_tokens).post(join_tokens::create_join_token),
        )
        .route(
            "/v1/platform/joinTokens/{id}",
            get(join_tokens::get_join_token).delete(join_tokens::delete_join_token),
        )
        .route(
            "/v1/platform/settings/tpm",
            get(settings::get_tpm).put(settings::put_tpm),
        )
        .route(
            "/v1/platform/settings/level",
            get(settings::get_level).put(settings::put_level),
        )
        .route(
            "/v1/platform/settings/boot",
            get(settings::get_boot).put(settings::put_boot),
        )
        .route(
            "/v1/platform/settings/images",
            get(settings::get_images).put(settings::put_images),
        )
        .route("/v1/platform/backup", get(backup::get_backup))
        .route(
            "/v1/platform/adminKeys",
            get(admin_keys::get_keys).post(admin_keys::add_key),
        )
        .route(
            "/v1/platform/adminKeys/{name}",
            axum::routing::delete(admin_keys::remove_key),
        )
        .route(
            "/v1/platform/storagePools",
            get(storage::list_pools).post(storage::create_pool),
        )
        .route(
            "/v1/platform/storagePools/{pool}",
            get(storage::get_pool)
                .patch(storage::update_pool)
                .delete(storage::delete_pool),
        )
        .route(
            "/v1/platform/volumeTypes",
            get(storage::list_types).post(storage::create_type),
        )
        .route(
            "/v1/platform/volumeTypes/{type}",
            get(storage::get_type)
                .patch(storage::update_type)
                .delete(storage::delete_type),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/volumes",
            get(storage::list_volumes).post(storage::create_volume),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/volumes/{volume}",
            get(storage::get_volume)
                .patch(storage::update_volume)
                .delete(storage::delete_volume),
        )
        .route(
            "/v1/platform/images",
            get(images::list_platform_images).post(images::create_platform_image),
        )
        .route(
            "/v1/platform/images/{image}",
            get(images::get_platform_image)
                .patch(images::update_platform_image)
                .delete(images::delete_platform_image),
        )
        .route(
            "/v1/platform/images/{image}/upload/parts/{part}",
            axum::routing::put(images::put_platform_part),
        )
        .route(
            "/v1/platform/images/{image}/upload",
            get(images::get_platform_upload),
        )
        .route(
            "/v1/platform/images/{image}/upload:finish",
            axum::routing::post(images::finish_platform_upload),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}",
            axum::routing::put(images::put_part),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/images/{image}/upload",
            get(images::get_upload),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/images/{image}/upload:finish",
            axum::routing::post(images::finish_upload),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/images",
            get(images::list_images).post(images::create_image),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/images/{image}",
            get(images::get_image)
                .patch(images::update_image)
                .delete(images::delete_image),
        )
        .route(
            "/v1/platform/hostNetworks",
            get(networks::list_host_networks).post(networks::create_host_network),
        )
        .route(
            "/v1/platform/hostNetworks/{network}",
            get(networks::get_host_network)
                .patch(networks::update_host_network)
                .delete(networks::delete_host_network),
        )
        .route(
            "/v1/platform/providerNetworks",
            get(networks::list_provider_networks).post(networks::create_provider_network),
        )
        .route(
            "/v1/platform/providerNetworks/{network}",
            get(networks::get_provider_network)
                .patch(networks::update_provider_network)
                .delete(networks::delete_provider_network),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/networks",
            get(networks::list_networks).post(networks::create_network),
        )
        .route(
            "/v1/orgs/{org}/projects/{project}/networks/{network}",
            get(networks::get_network)
                .patch(networks::update_network)
                .delete(networks::delete_network),
        )
        // Unknown paths go through authentication too, so they cannot be used to probe the API.
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_admin,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("the TLS listener stopped")]
    Stopped,
}

/// Which of the API's two listeners connections come to. Both take TLS connections only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// On the network: refused requests are limited per source ([`auth::RefusalLimit`]).
    Network,
    /// On a loopback address, the operator's way in on the controller itself: no refusal limit,
    /// and a connection from any other address is closed at once.
    Loopback,
}

impl Listener {
    /// Whether a connection from `peer` is served.
    fn admits(self, peer: IpAddr) -> bool {
        match self {
            Self::Network => true,
            // An IPv4 client of a dual-stack socket is `::ffff:a.b.c.d`.
            Self::Loopback => peer.to_canonical().is_loopback(),
        }
    }
}

/// Serves the API on TLS connections (handshake done, by the caller) until `incoming` ends: only
/// TLS streams are taken, so there is no way to fall back to plain HTTP. On the [`Network`]
/// listener refused requests are limited per address ([`auth::RefusalLimit`]); the [`Loopback`]
/// one serves loopback callers only. Each request carries the key its connection's client proved
/// in the handshake ([`ClientKey`]): the server's TLS must check that proof
/// ([`torngat_pki::admin::AdminVerifier`]).
///
/// [`Network`]: Listener::Network
/// [`Loopback`]: Listener::Loopback
pub async fn serve_tls<S>(
    incoming: S,
    state: AppState,
    listener: Listener,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    serve_app(incoming, router(state), listener).await
}

/// [`serve_tls`] of `app`: [`router`], or (tests) a layer around it.
pub(crate) async fn serve_app<S>(
    incoming: S,
    app: Router,
    listener: Listener,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    let limit = (listener == Listener::Network).then(auth::RefusalLimit::default);
    let conns = Connections::new(app, MAX_CONNECTIONS, limit);
    let mut incoming = std::pin::pin!(incoming);
    while let Some(conn) = incoming.next().await {
        let Ok(tls) = conn else { continue };
        let Ok(peer) = tls.get_ref().0.peer_addr() else {
            continue;
        };
        if !listener.admits(peer.ip()) {
            tracing::warn!(%peer, "API connection from outside on the loopback listener: closed");
            continue;
        }
        let key = client_key(tls.get_ref().1.peer_certificates());
        conns.serve(tls, peer, key);
    }
    Err(ServeError::Stopped)
}

/// The key of the certificate a client presented (and proved: the server's verifier checked that),
/// if any. One that is not an administrator key's kind is none (the verifier refuses such a one).
fn client_key(chain: Option<&[tokio_rustls::rustls::pki_types::CertificateDer<'_>]>) -> ClientKey {
    ClientKey(
        chain
            .and_then(|c| c.first())
            .and_then(|c| torngat_pki::admin::AdminFingerprint::of_cert(c).ok()),
    )
}

/// The connections of one listener, at most a number at once ([`MAX_CONNECTIONS`]), and its limit
/// on refused requests if it has one.
struct Connections {
    router: Router,
    open: Arc<Semaphore>,
    limit: Option<auth::RefusalLimit>,
}

impl Connections {
    fn new(router: Router, max: usize, limit: Option<auth::RefusalLimit>) -> Self {
        Self {
            router,
            open: Arc::new(Semaphore::new(max)),
            limit,
        }
    }

    /// Serves HTTP/1.1 on `io` from `peer` in a task of its own, or closes it if too many are open.
    /// Requests carry `key`, and with a limit, it and the peer's address, for [`auth`].
    fn serve<IO>(&self, io: IO, peer: SocketAddr, key: ClientKey)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(permit) = self.open.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "too many API connections: connection dropped");
            return;
        };
        let limited = self.limit.clone().map(|limit| auth::Limited {
            limit,
            source: auth::Source::of(peer.ip()),
        });
        let svc = self.router.clone().map_request(
            move |mut req: axum::extract::Request<hyper::body::Incoming>| {
                if let Some(l) = &limited {
                    req.extensions_mut().insert(l.clone());
                }
                req.extensions_mut().insert(key);
                req
            },
        );
        // The permit goes with the connection's IO, so it is held as long as the connection is
        // open, also once it is upgraded (a WebSocket console takes the IO with it).
        let io = Counted {
            io,
            _permit: permit,
        };
        tokio::spawn(async move {
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_TIMEOUT)
                .max_header_size(MAX_HEAD)
                .serve_connection(
                    TokioIo::new(io),
                    hyper_util::service::TowerToHyperService::new(svc),
                )
                // WebSocket consoles.
                .with_upgrades();
            if let Err(e) = conn.await {
                tracing::debug!(%peer, error = %e, "API connection ended");
            }
        });
    }
}

/// A connection's IO and its place among the open connections, released when the IO is dropped.
struct Counted<IO> {
    io: IO,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Counted<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Counted<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// What the server answers on `c` until it closes it.
    async fn answer(c: &mut DuplexStream) -> String {
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&got).into_owned()
    }

    /// A connection to `conns`, from the client's end.
    fn connect(conns: &Connections) -> DuplexStream {
        let (client, server) = tokio::io::duplex(4096);
        conns.serve(
            server,
            SocketAddr::from(([192, 0, 2, 1], 1)),
            ClientKey(None),
        );
        client
    }

    #[test]
    fn the_loopback_listener_admits_loopback_callers_only() {
        for (peer, admitted) in [
            ("127.0.0.1", true),
            ("127.3.2.1", true),
            ("::1", true),
            ("::ffff:127.0.0.1", true),
            ("192.0.2.1", false),
            ("::ffff:192.0.2.1", false),
            ("0.0.0.0", false),
            ("::", false),
            ("2001:db8::1", false),
        ] {
            let ip: IpAddr = peer.parse().unwrap();
            assert_eq!(Listener::Loopback.admits(ip), admitted, "{peer}");
            assert!(Listener::Network.admits(ip), "{peer}");
        }
    }

    #[test]
    fn the_listeners_limits_are_pinned() {
        assert_eq!(MAX_CONNECTIONS, 1024);
        assert_eq!(MAX_HEAD, 64 * 1024);
        assert_eq!(HEAD_TIMEOUT, Duration::from_secs(10));
    }

    /// A WebSocket keeps its connection's place until it is closed.
    #[tokio::test]
    async fn an_upgraded_connection_stays_counted() {
        use axum::extract::ws::WebSocketUpgrade;
        let app = Router::new().route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut s| async move { while let Some(Ok(_)) = s.recv().await {} })
            }),
        );
        let conns = Connections::new(app, 1, None);
        let mut ws = connect(&conns);
        ws.write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut b = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(
            b[..n].starts_with(b"HTTP/1.1 101"),
            "{:?}",
            String::from_utf8_lossy(&b[..n])
        );
        // Upgraded and open: still counted, the next connection is closed unanswered.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(conns.open.available_permits(), 0);
        let mut other = connect(&conns);
        assert_eq!(answer(&mut other).await, "");
        // Closed: its place is free again.
        drop(ws);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while conns.open.available_permits() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "still counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn connections_are_bounded_in_number() {
        let conns = Connections::new(Router::new().route("/", get(|| async { "ok" })), 1, None);
        let mut first = connect(&conns);
        // Over the bound: closed at once, unanswered.
        let mut second = connect(&conns);
        assert_eq!(answer(&mut second).await, "");
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(answer(&mut first).await.starts_with("HTTP/1.1 200 OK"));
        // Once it is closed, the next one is served.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while conns.open.available_permits() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "still counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut third = connect(&conns);
        third
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(answer(&mut third).await.starts_with("HTTP/1.1 200 OK"));
    }
}

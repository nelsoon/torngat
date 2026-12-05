//! The peer listener: TLS 1.3 with the member's peer certificate, then the `Peer` and `Cluster`
//! services behind the authorization of every call ([`crate::auth`]).
//!
//! Before TLS: a connection is taken only from the address of a member that is not removed (the
//! listener's key may be the node's TPM key, which signs in each full handshake before the client
//! has shown its certificate, about ten a second), and only while fewer than
//! [`Limits::handshakes`] handshakes are in progress (more connections are closed at once), each
//! within [`Limits::handshake_timeout`]. Connections done and not yet taken by the server count as
//! in progress.
//!
//! The TLS configuration is the pki crate's (`peer_server_config`) and the listener's own: its
//! session storage is made here, for it alone, so a session resumed here was verified here (a
//! resumption skips the verifier). Resumed sessions keep their first certificate, which every
//! call checks again.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::HandshakeKind;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use torngat_pki::PeerCert;
use torngat_proto::peer::v1::cluster_server::ClusterServer;
use torngat_proto::peer::v1::peer_server::PeerServer;

use crate::auth::{Authority, Gate};
use crate::service::{ClusterService, PeerService};
use crate::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, Limits, MAX_CLUSTER_MESSAGE_BYTES, MAX_REPLY_BYTES,
};

/// Resumable sessions the listener keeps: a few per member.
const SESSIONS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    #[error("tls: {0}")]
    Pki(#[from] torngat_pki::PkiError),
    #[error("transport: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// What the listener did, for tests and diagnostics.
#[derive(Debug, Default)]
pub struct Stats {
    /// Connections closed before TLS: not from a member's address.
    pub refused_source: AtomicU64,
    /// Connections closed before TLS: too many handshakes in progress.
    pub shed: AtomicU64,
    pub handshakes_failed: AtomicU64,
    pub handshakes_timed_out: AtomicU64,
    pub full_handshakes: AtomicU64,
    pub resumed_handshakes: AtomicU64,
    /// Calls refused by their authorization.
    pub refused_calls: Arc<AtomicU64>,
    last_handshake_error: Mutex<Option<String>>,
}

impl Stats {
    fn count(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// The last handshake's error, as rustls says it (it names no secret).
    pub fn last_handshake_error(&self) -> Option<String> {
        self.last_handshake_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The peer listener's TLS: the pki crate's peer configuration, HTTP/2, and session storage of
/// its own.
pub fn server_config(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
) -> Result<rustls::ServerConfig, ListenError> {
    let mut config = torngat_pki::member::peer_server_config(ca_der, cert)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(SESSIONS);
    Ok(config)
}

/// A member's peer listener.
#[derive(Debug)]
pub struct PeerListener {
    authority: Arc<Authority>,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    limits: Limits,
    stats: Arc<Stats>,
}

impl PeerListener {
    pub fn new(authority: Arc<Authority>, ca_der: &[u8], cert: Arc<PeerCert>) -> Self {
        Self {
            authority,
            ca_der: ca_der.to_vec(),
            cert,
            limits: Limits::DEFAULT,
            stats: Arc::default(),
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Serves on `listener` until `shutdown` completes.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<(), ListenError> {
        let config = server_config(&self.ca_der, self.cert.clone())?;
        let limits = self.limits;
        let gate = Gate::new(
            self.authority.clone(),
            limits.in_flight_per_member,
            self.stats.refused_calls.clone(),
        );
        let peer = PeerServer::new(PeerService::new(self.authority.clone(), limits))
            .max_decoding_message_size(limits.max_message)
            .max_encoding_message_size(MAX_REPLY_BYTES);
        let cluster = ClusterServer::new(ClusterService::new(self.authority.clone()))
            .max_decoding_message_size(MAX_CLUSTER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_REPLY_BYTES);
        let conns = incoming(listener, config, limits, self.authority, self.stats);
        tonic::transport::Server::builder()
            .max_concurrent_streams(limits.streams_per_connection)
            .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .layer(gate)
            .add_service(peer)
            .add_service(cluster)
            .serve_with_incoming_shutdown(conns, shutdown)
            .await?;
        Ok(())
    }
}

/// The TLS connections made on `listener`: only from members' addresses, at most
/// `limits.handshakes` handshakes at once, each within `limits.handshake_timeout`.
fn incoming(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Limits,
    authority: Arc<Authority>,
    stats: Arc<Stats>,
) -> impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static
{
    use tokio_stream::StreamExt;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let permits = Arc::new(tokio::sync::Semaphore::new(limits.handshakes));
    let (tx, rx) = tokio::sync::mpsc::channel(limits.handshakes.max(1));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                // The server has gone: stop accepting.
                () = tx.closed() => return,
            };
            let (tcp, peer) = match accepted {
                Ok(c) => c,
                Err(e) => {
                    // Such as too many open files: wait instead of spinning.
                    tracing::warn!(error = %e, "peer listener cannot accept a connection");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            // Before anything is read or signed.
            if !authority.admits_source(peer.ip()) {
                Stats::count(&stats.refused_source);
                tracing::debug!(%peer, "peer connection from no member's address: closed");
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                Stats::count(&stats.shed);
                tracing::debug!(%peer, "too many peer handshakes in progress: connection closed");
                continue;
            };
            if let Err(e) = tcp.set_nodelay(true) {
                tracing::debug!(%peer, error = %e, "cannot set TCP_NODELAY");
            }
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let stats = stats.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => {
                        let kind = s.get_ref().1.handshake_kind();
                        Stats::count(if kind == Some(HandshakeKind::Resumed) {
                            &stats.resumed_handshakes
                        } else {
                            &stats.full_handshakes
                        });
                        // The permit goes with the connection, until the server takes it.
                        let _ = tx.send((s, permit)).await;
                    }
                    Ok(Err(e)) => {
                        Stats::count(&stats.handshakes_failed);
                        tracing::debug!(%peer, error = %e, "peer TLS handshake failed");
                        *stats
                            .last_handshake_error
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
                    }
                    Err(_) => {
                        Stats::count(&stats.handshakes_timed_out);
                        tracing::debug!(%peer, "peer TLS handshake timed out");
                    }
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx).map(|(s, permit)| {
        // Taken by the server: no longer in progress.
        drop(permit);
        Ok(s)
    })
}

//! The peer listener: TLS 1.3 with the member's peer certificate, then the `Peer` and `Cluster`
//! services behind the authorization of every call ([`crate::auth`]).
//!
//! Before TLS: a connection is taken only from the address of a member that is not removed (the
//! listener's key may be the node's TPM key, which signs in each full handshake before the client
//! has shown its certificate, about ten a second; on a voter's listener also from the address of a
//! removed record, while its roster allows it: [`crate::Wired::controller_listener`]), and only
//! while fewer than [`Limits::handshakes`] handshakes are in progress (more connections are closed
//! at once), each within [`Limits::handshake_timeout`]; former addresses share those places. The
//! address of a leader introduced to this replica (#141, [`crate::leader`]; or, on a joining
//! replica with no data, by the leader it was named, #404) also reaches the handshake while it is
//! held, sharing those places. A connection closed for its address is logged at debug, but at warn
//! (once a minute for the listener) while the listener still takes a named leader: a joining member
//! that refuses its leader is otherwise silent.
//! Connections done and not yet taken by the server count as in progress. After TLS, a connection
//! is kept only while its member (by its certificate's name) has fewer than [`Limits::connections_per_member`] connections and the listener fewer than
//! [`Limits::connections`]; its places go when it closes.
//!
//! The address filter stops strangers that are not on the path to a member: a host on the same
//! network segment that takes a member's address (or, on a voter, a former member's) reaches the
//! handshake, and can make the listener's key (the TPM) sign up to the handshake cap. Nothing is
//! authorized by address.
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
use torngat_proto::peer::v1::election_server::ElectionServer;
use torngat_proto::peer::v1::replication_server::ReplicationServer;
use torngat_proto::peer::v1::snapshot_server::SnapshotServer;

use crate::auth::{Authority, Gate};
use crate::conn::{Connections, Counted};
use crate::service::{Answers, ClusterService, PeerService};
use crate::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, Limits, LogLimit, MAX_CLUSTER_MESSAGE_BYTES,
    MAX_ELECTION_MESSAGE_BYTES, MAX_HEADER_LIST_BYTES, MAX_LOCAL_ERROR_RESETS,
    MAX_PENDING_ACCEPT_RESETS, MAX_REPLY_BYTES, SNAPSHOT_HEAD_ROOM, Who,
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
    /// Connections closed before TLS: not from an address taken (a member's, or a former one's
    /// on a voter's listener).
    pub refused_source: AtomicU64,
    /// Connections closed before TLS: too many handshakes in progress.
    pub shed: AtomicU64,
    /// Handshakes that failed, counted once [`Stats::last_handshake_error`] holds the error.
    pub handshakes_failed: AtomicU64,
    pub handshakes_timed_out: AtomicU64,
    pub full_handshakes: AtomicU64,
    pub resumed_handshakes: AtomicU64,
    /// Connections closed after TLS: their member, or the listener, had all its connections.
    pub refused_connections: AtomicU64,
    /// Calls let through by their authorization.
    pub admitted_calls: AtomicU64,
    /// Calls refused by their authorization.
    pub refused_calls: AtomicU64,
    /// Snapshot transfers that took the receiving slot.
    pub snapshots_started: AtomicU64,
    /// Leader hand-overs passed to Raft.
    pub transfers_handled: AtomicU64,
    /// Calls refused by their handler (their envelope, their body, their bounds).
    pub refused_in_handlers: AtomicU64,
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
pub struct PeerListener {
    authority: Arc<Authority>,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    limits: Limits,
    stats: Arc<Stats>,
    answers: Answers,
}

impl std::fmt::Debug for PeerListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let a = &self.answers;
        f.debug_struct("PeerListener")
            .field("authority", &self.authority)
            .field("limits", &self.limits)
            .field("meeting", &a.meeting.is_some())
            .field("renewal", &a.renewal.is_some())
            .field("keys", &a.keys.is_some())
            .field("api", &a.api.is_some())
            .field("leader", &a.leader.is_some())
            .finish_non_exhaustive()
    }
}

impl PeerListener {
    pub fn new(authority: Arc<Authority>, ca_der: &[u8], cert: Arc<PeerCert>) -> Self {
        Self {
            authority,
            ca_der: ca_der.to_vec(),
            cert,
            limits: Limits::DEFAULT,
            stats: Arc::default(),
            answers: Answers::default(),
        }
    }

    /// Answers the meeting rule's call with `meeting` (a controller's listener); without it the
    /// call is refused as unknown.
    pub fn with_meeting(mut self, meeting: crate::recovered::Meeting) -> Self {
        self.answers.meeting = Some(meeting);
        self
    }

    /// Answers the renewal of a member's peer certificate with `signer` (a member that holds the
    /// cluster CA); without it the call is refused as unknown.
    pub fn with_renewal(mut self, signer: crate::renew::Signer) -> Self {
        self.answers.renewal = Some(signer);
        self
    }

    /// Answers a controller member's call for the keys a leader needs with `giver` (a controller
    /// that holds them); without it the call is refused as unknown.
    pub fn with_keys(mut self, giver: crate::keys::Giver) -> Self {
        self.answers.keys = Some(giver);
        self
    }

    /// Answers a member's call for its API certificate with `signer` (a member that holds the
    /// cluster CA); without it the call is refused as unknown.
    pub fn with_api_certificates(mut self, signer: crate::api_cert::Signer) -> Self {
        self.answers.api = Some(signer);
        self
    }

    /// Answers which leader this member follows with `naming` (a controller's listener, #141);
    /// without it the call is refused as unknown, which counts for no one.
    pub fn with_leader(mut self, naming: crate::leader::Naming) -> Self {
        self.answers.leader = Some(naming);
        self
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
        let gate = Gate::new(self.authority.clone(), &limits, self.stats.clone());
        let peer = Arc::new(PeerService::new(
            self.authority.clone(),
            limits,
            self.stats.clone(),
        ));
        let replication = ReplicationServer::from_arc(peer.clone())
            .max_decoding_message_size(limits.max_message)
            .max_encoding_message_size(MAX_REPLY_BYTES);
        let snapshot = SnapshotServer::from_arc(peer.clone())
            .max_decoding_message_size(limits.max_snapshot_chunk + SNAPSHOT_HEAD_ROOM)
            .max_encoding_message_size(MAX_REPLY_BYTES);
        let election = ElectionServer::from_arc(peer)
            .max_decoding_message_size(MAX_ELECTION_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_REPLY_BYTES);
        let cluster = ClusterServer::new(ClusterService::new(
            self.authority.clone(),
            self.stats.clone(),
            self.answers,
        ))
        .max_decoding_message_size(MAX_CLUSTER_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_REPLY_BYTES);
        let conns = incoming(listener, config, limits, self.authority, self.stats);
        http2_limits(tonic::transport::Server::builder())
            .max_concurrent_streams(limits.streams_per_connection)
            .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .layer(gate)
            .add_service(replication)
            .add_service(snapshot)
            .add_service(election)
            .add_service(cluster)
            .serve_with_incoming_shutdown(conns, shutdown)
            .await?;
        Ok(())
    }
}

/// HTTP/2's bounds on what one connection can make the listener hold, all three in one place, so
/// that none is dropped alone unnoticed. None can be read back from tonic's builder; a socket test
/// would not see the first or the last go (they equal hyper's defaults) and would need over a
/// thousand client errors on one connection for the second: headers of at
/// most [`MAX_HEADER_LIST_BYTES`], at most [`MAX_LOCAL_ERROR_RESETS`] streams reset for the
/// client's errors before the connection is closed (tonic's default turns that limit off), and at
/// most [`MAX_PENDING_ACCEPT_RESETS`] streams reset by the client before they are taken.
fn http2_limits<L>(server: tonic::transport::Server<L>) -> tonic::transport::Server<L> {
    server
        .http2_max_header_list_size(MAX_HEADER_LIST_BYTES)
        .http2_max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESETS))
        .http2_max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESETS))
}

/// The TLS connections made on `listener`: only from members' addresses, at most
/// `limits.handshakes` handshakes at once, each within `limits.handshake_timeout`, and kept only
/// within the caps on established connections.
fn incoming(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Limits,
    authority: Arc<Authority>,
    stats: Arc<Stats>,
) -> impl tokio_stream::Stream<Item = Result<Counted, std::io::Error>> + Send + 'static {
    use tokio_stream::StreamExt;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let permits = Arc::new(tokio::sync::Semaphore::new(limits.handshakes));
    let (tx, rx) = tokio::sync::mpsc::channel(limits.handshakes.max(1));
    let connections = Arc::new(Connections::new(
        limits.connections_per_member,
        limits.connections,
    ));
    let log = LogLimit::default();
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
                match source_line(authority.joining(), &log) {
                    SourceLine::Warn(held) => tracing::warn!(
                        %peer,
                        held,
                        "peer connection from no member's address closed while this member \
                         joins: if this member stays without data, its named leader may have lost \
                         the lead"
                    ),
                    SourceLine::Debug => {
                        tracing::debug!(%peer, "peer connection from no member's address: closed");
                    }
                }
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
            let connections = connections.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => {
                        let kind = s.get_ref().1.handshake_kind();
                        Stats::count(if kind == Some(HandshakeKind::Resumed) {
                            &stats.resumed_handshakes
                        } else {
                            &stats.full_handshakes
                        });
                        let Some(place) = place(&s, &connections) else {
                            Stats::count(&stats.refused_connections);
                            tracing::debug!(%peer, "too many peer connections: closed");
                            return;
                        };
                        // The permit goes with the connection, until the server takes it.
                        let _ = tx.send((Counted::new(s, place), permit)).await;
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, error = %e, "peer TLS handshake failed");
                        // The error first, then the count (Release): whoever sees the count
                        // (Acquire) reads this error, not the one before it (#139).
                        *stats
                            .last_handshake_error
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
                        stats.handshakes_failed.fetch_add(1, Ordering::Release);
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

/// How a connection closed for its source address is logged ([`source_line`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceLine {
    /// At warn, with how many such lines were held back since the last one.
    Warn(u64),
    /// At debug.
    Debug,
}

/// How a connection closed for its source address is logged (#404): on a joining listener (it
/// still takes a named leader), at warn at most once a minute for the listener as a whole (one key,
/// not one per address: the address is the caller's choice), with the count held back since; the
/// others, and every other listener's, at debug.
pub(crate) fn source_line(joining: bool, log: &LogLimit) -> SourceLine {
    if joining && let Some(held) = log.due("refused source", Who::Unknown) {
        return SourceLine::Warn(held);
    }
    SourceLine::Debug
}

/// A place among the established connections for the member `s` authenticated as (the TLS
/// verifier took only a peer certificate); `None` when none is left.
fn place(s: &TlsStream<TcpStream>, connections: &Connections) -> Option<crate::conn::Place> {
    let leaf = s.get_ref().1.peer_certificates()?.first()?;
    let node = torngat_pki::member::peer_name(leaf).ok()?;
    connections.take(node)
}

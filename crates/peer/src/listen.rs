//! The peer listener: TLS 1.3 with the member's peer certificate, then the Raft, `Cluster`
//! and `Customers` services behind the authorization of every call ([`crate::auth`]).
//!
//! Before TLS: a connection is taken only from the address of a member that is not removed (the
//! listener's key, the member key, a file, since #144 S1-3; a TPM key if #223 puts it back in
//! hardware, which would sign in each full handshake before the client has shown its certificate,
//! about ten a second; on a voter's listener also from the address of a removed record, while its
//! roster allows it: [`crate::Wired::controller_listener`]), and only while a handshake place is
//! left for it (more connections are closed at once): each current member's address has
//! [`Limits::handshakes_per_address`] of its own (members at one address share them), and every
//! other address taken shares [`Limits::handshakes_shared`], of which one address holds at most
//! [`Limits::handshakes_shared_per_address`]: a former member's, a named leader's,
//! and that of a leader introduced to this replica (#141, [`crate::leader`]; or, on a joining
//! replica with no data, by the leader it was named, #404), while it is held. So nobody at another
//! address keeps a member that this replica holds as current from reconnecting (Q476 b). A place is
//! judged when the connection is taken and kept to the handshake's end: a member removed meanwhile
//! holds its own for that long, beside what it takes of the shared ones.
//!
//! Each handshake times out [`Limits::handshake_timeout`] after its connection, or ends once the
//! server has gone, and runs on a blocking thread: the key signs inside it, without yielding, and a
//! slow key (a TPM's) would hold the runtime's workers, which serve Raft (Q469 b). A signature
//! cannot be cut: one that hangs holds its thread and its place until it returns, so there are never
//! more threads than places. The accept loop waits for none of it, nor does the listener's stop.
//!
//! A connection closed for its address is logged at debug, but at warn
//! (once a minute for the listener) while the listener still takes a named leader: a joining member
//! that refuses its leader is otherwise silent.
//! Connections done and not yet taken by the server count as in progress. After TLS, a connection
//! is kept only while its member (by its certificate's name) has fewer than [`Limits::connections_per_member`] connections and the listener fewer than
//! [`Limits::connections`]; its places go when it closes. Every [`Limits::connection_check`], each
//! established connection is judged as the gate judges a call, for every call
//! ([`Authority::keeps`]), and closed when none would be taken (while the records or Raft cannot
//! be read only the certificate itself is judged, and while a member record cannot be read a
//! removal of its key too; on a listener that takes no former address, a removed
//! member's connection is kept until a call on it has been refused as removed, then closed at a
//! check, or closed [`Limits::removed_grace`] after it was first judged removed without one:
//! Q461 c); and the server closes a connection at
//! [`Limits::connection_age`] (±10% per listener), its calls in progress given
//! [`Limits::connection_age_grace`] more.
//!
//! The address filter stops strangers that are not on the path to a member: a host on the same
//! network segment that takes a member's address (or, on a voter, a former member's) reaches the
//! handshake, and can make the listener's key sign up to the handshake cap per address. Nothing is
//! authorized by address.
//!
//! The TLS configuration is the pki crate's (`peer_server_config`) and the listener's own: its
//! session storage is made here, for it alone, so a session resumed here was verified here (a
//! resumption skips the verifier). Resumed sessions keep their first certificate, which every
//! call checks again.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::HandshakeKind;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use torngat_pki::PeerCert;
use torngat_proto::peer::v1::cluster_server::ClusterServer;
use torngat_proto::peer::v1::customers_server::CustomersServer;
use torngat_proto::peer::v1::election_server::ElectionServer;
use torngat_proto::peer::v1::replication_server::ReplicationServer;
use torngat_proto::peer::v1::snapshot_server::SnapshotServer;

use crate::auth::{Authority, Gate, Keeps, Refusal, Source};
use crate::conn::{Connections, Counted};
use crate::customers::CustomersService;
use crate::service::{Answers, ClusterService, PeerService};
use crate::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, Limits, LogLimit, MAX_CLUSTER_MESSAGE_BYTES,
    MAX_CUSTOMERS_MESSAGE_BYTES, MAX_ELECTION_MESSAGE_BYTES, MAX_HEADER_LIST_BYTES,
    MAX_LOCAL_ERROR_RESETS, MAX_PENDING_ACCEPT_RESETS, MAX_REPLY_BYTES, SNAPSHOT_HEAD_ROOM, Who,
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
    /// Established connections closed by the listener's check: no call of theirs would be taken.
    pub closed_connections: AtomicU64,
    /// Calls let through by their authorization.
    pub admitted_calls: AtomicU64,
    /// Calls refused by their authorization.
    pub refused_calls: AtomicU64,
    /// Snapshot transfers that took the receiving slot.
    pub snapshots_started: AtomicU64,
    /// Leader hand-overs passed to Raft.
    pub transfers_handled: AtomicU64,
    /// Votes whose claim of a hand-over was not noted here within [`crate::HAND_OVER_WAIT`]: the
    /// claim dropped, each was taken as an ordinary vote (#205 205-A).
    pub unordered_transfers: AtomicU64,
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
    customers: Option<crate::customers::Answerer>,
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
            .field("customers", &self.customers.is_some())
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
            customers: None,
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

    /// Answers the customers' calls that another controller passes on with `answerer` (a voter's
    /// listener); without it the call is refused as unknown.
    pub fn with_customers(mut self, answerer: crate::customers::Answerer) -> Self {
        self.customers = Some(answerer);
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
        let customers = CustomersServer::new(CustomersService::new(
            self.authority.clone(),
            self.stats.clone(),
            self.customers,
        ))
        .max_decoding_message_size(MAX_CUSTOMERS_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_REPLY_BYTES);
        // tonic closes gracefully at the age only when no grace is set, and with a grace only
        // forcefully, at the age and the grace (tonic 0.14.10, `connection_timeout_future`): the
        // graceful close is tonic's, the forced one this listener's check ([`check_connections`]).
        let age = crate::jittered(limits.connection_age, crate::jitter_sample());
        let conns = incoming(listener, config, limits, age, self.authority, self.stats);
        http2_limits(tonic::transport::Server::builder())
            .max_connection_age(age)
            .max_concurrent_streams(limits.streams())
            .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .layer(gate)
            .add_service(replication)
            .add_service(snapshot)
            .add_service(election)
            .add_service(cluster)
            .add_service(customers)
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

/// The TLS connections made on `listener`: only from members' addresses, each while a handshake
/// place is left for it ([`Places`]), on a blocking thread and within
/// `limits.handshake_timeout`, kept only within the caps on established connections and
/// while the listener's check keeps them ([`check_connections`]).
fn incoming(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Limits,
    age: std::time::Duration,
    authority: Arc<Authority>,
    stats: Arc<Stats>,
) -> impl tokio_stream::Stream<Item = Result<Counted, std::io::Error>> + Send + 'static {
    use tokio_stream::StreamExt;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    // Connections done wait here for the server, or hold their task until there is room.
    let (tx, rx) = tokio::sync::mpsc::channel(limits.handshakes_per_address.max(1));
    let connections = Arc::new(Connections::new(
        limits.connections_per_member,
        limits.connections,
    ));
    let handshaking = Arc::new(Mutex::new(HashMap::new()));
    let log = LogLimit::default();
    tokio::spawn(check_connections(
        tx.clone(),
        connections.clone(),
        authority.clone(),
        stats.clone(),
        limits.connection_check,
        age + limits.connection_age_grace,
        limits.removed_grace,
    ));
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
            let Some(source) = authority.source(peer.ip()) else {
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
            };
            let Some(permit) = Handshaking::take(&handshaking, source, peer.ip(), &limits) else {
                Stats::count(&stats.shed);
                tracing::debug!(%peer, ?source, "too many peer handshakes in progress: connection closed");
                continue;
            };
            let deadline = tokio::time::Instant::now() + limits.handshake_timeout;
            if let Err(e) = tcp.set_nodelay(true) {
                tracing::debug!(%peer, error = %e, "cannot set TCP_NODELAY");
            }
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let stats = stats.clone();
            let connections = connections.clone();
            // The task starts the thread, not this loop: tokio panics when the system gives it none.
            tokio::spawn(async move {
                let ended = handshake(tcp, acceptor, deadline, tx.clone(), stats.clone(), permit);
                let Some((tls, permit)) = ended.await else {
                    tracing::debug!(%peer, "peer TLS handshake timed out, or its server has gone");
                    return;
                };
                match tls {
                    Ok(s) => {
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
                    Err(e) => {
                        tracing::debug!(%peer, error = %e, "peer TLS handshake failed");
                        // The error first, then the count (Release): whoever sees the count
                        // (Acquire) reads this error, not the one before it (#139).
                        *stats
                            .last_handshake_error
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
                        stats.handshakes_failed.fetch_add(1, Ordering::Release);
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

/// The TLS handshake of `tcp` on a blocking thread, which holds `permit` to its end, whatever its
/// deadline: a signature that hangs keeps its place. `None` when it timed out (counted), when the
/// server has gone (`server` closed: the thread ends then, not at the deadline) or when it panicked.
async fn handshake<T: Send + 'static>(
    tcp: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    deadline: tokio::time::Instant,
    server: tokio::sync::mpsc::Sender<T>,
    stats: Arc<Stats>,
    permit: Handshaking,
) -> Option<(std::io::Result<TlsStream<TcpStream>>, Handshaking)> {
    let rt = tokio::runtime::Handle::current();
    let thread = tokio::task::spawn_blocking(move || {
        let tls = rt.block_on(async {
            // Past its deadline once it gets its thread: it signs nothing. A new timer may not be
            // ready at its first poll, so the clock is read. Counted, then closed.
            if tokio::time::Instant::now() >= deadline {
                Stats::count(&stats.handshakes_timed_out);
                return None;
            }
            let mut accept = std::pin::pin!(acceptor.accept(tcp));
            tokio::select! {
                biased;
                () = server.closed() => None,
                () = tokio::time::sleep_until(deadline) => {
                    // Counted, then closed: `accept` holds the connection.
                    Stats::count(&stats.handshakes_timed_out);
                    None
                }
                tls = accept.as_mut() => Some(tls),
            }
        });
        tls.map(|tls| (tls, permit))
    });
    thread.await.ok().flatten()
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
    let certs = s.get_ref().1.peer_certificates()?;
    let node = torngat_pki::member::peer_name(certs.first()?).ok()?;
    connections.take(node, certs.to_vec())
}

/// What handshakes in progress are counted by. An address is in its canonical form (as
/// `members::same_ip` compares addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Places {
    /// A current member's address: places of its own.
    Member(IpAddr),
    /// Every other address taken, together.
    Shared,
    /// One of these: its part of the shared places.
    SharedBy(IpAddr),
}

/// A handshake in progress, counted in each of its `places` until dropped.
#[derive(Debug)]
struct Handshaking {
    places: Vec<Places>,
    taken: Arc<Mutex<HashMap<Places, usize>>>,
}

impl Handshaking {
    /// A place for a handshake from `ip`, taken as `source`, if one is left for it.
    fn take(
        taken: &Arc<Mutex<HashMap<Places, usize>>>,
        source: Source,
        ip: IpAddr,
        limits: &Limits,
    ) -> Option<Self> {
        let ip = ip.to_canonical();
        let bounds = match source {
            Source::Member => vec![(Places::Member(ip), limits.handshakes_per_address)],
            Source::Other => vec![
                (Places::Shared, limits.handshakes_shared),
                (Places::SharedBy(ip), limits.handshakes_shared_per_address),
            ],
        };
        let mut m = taken.lock().unwrap_or_else(PoisonError::into_inner);
        if bounds
            .iter()
            .any(|(p, max)| m.get(p).copied().unwrap_or(0) >= *max)
        {
            return None;
        }
        let places: Vec<_> = bounds.into_iter().map(|(p, _)| p).collect();
        for p in &places {
            *m.entry(*p).or_insert(0) += 1;
        }
        Some(Self {
            places,
            taken: taken.clone(),
        })
    }
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        let mut m = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        for p in &self.places {
            if let Some(n) = m.get_mut(p) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(p);
                }
            }
        }
    }
}

/// The shortest pause between two sweeps of the connections: a [`Limits::connection_check`] of 0
/// is taken as this.
const MIN_CONNECTION_CHECK: std::time::Duration = std::time::Duration::from_millis(10);

/// Every `every` (at least [`MIN_CONNECTION_CHECK`]), until the server has gone (`tx` closed),
/// judges each established connection as the gate would judge its calls ([`Authority::keeps`])
/// and closes those of which none would be taken (a removed member's where it could not connect
/// again once a call on it was refused as removed about one check ago (at least `every`), or
/// `removed_grace` after a check first judged it removed: [`Keeps::ToHearRemoval`], Q461 c);
/// counted, and logged at info once a minute per cause and member. Also closes, without waiting
/// for its calls, a connection older than `forced` (its age and grace: the server asked it to
/// close at its age, and a call that has not ended by then is cut).
async fn check_connections<T>(
    tx: tokio::sync::mpsc::Sender<T>,
    connections: Arc<Connections>,
    authority: Arc<Authority>,
    stats: Arc<Stats>,
    every: std::time::Duration,
    forced: std::time::Duration,
    removed_grace: std::time::Duration,
) {
    let log = LogLimit::default();
    let every = every.max(MIN_CONNECTION_CHECK);
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = tx.closed() => return,
        }
        let (old, open): (Vec<_>, Vec<_>) = connections
            .open()
            .into_iter()
            .partition(|o| o.made.elapsed() >= forced);
        for o in old {
            o.close.close();
            Stats::count(&stats.closed_connections);
            tracing::debug!("peer connection closed: past its age and grace");
        }
        let certs: Vec<&[_]> = open.iter().map(|o| o.certs.as_slice()).collect();
        for (open, keeps) in open.iter().zip(authority.keeps(&certs).await) {
            let (refusal, who) = match keeps {
                Keeps::No(refusal, who) => (refusal, who),
                Keeps::ToHearRemoval(who) if open.close.removed_due(every, removed_grace) => {
                    (Refusal::Removed, who)
                }
                _ => continue,
            };
            open.close.close();
            Stats::count(&stats.closed_connections);
            if let Some(held) = log.due(refusal.cause(), who.clone()) {
                tracing::info!(
                    ?who,
                    refusal = %refusal,
                    held,
                    "peer connection closed: no call of it would be taken"
                );
            }
        }
    }
}

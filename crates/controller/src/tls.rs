//! TLS for the controller's endpoints, done here rather than by tonic so that the controller's
//! certificate can be replaced while it serves.
//!
//! - [`CertSlot`]: the certificate chain and key that handshakes present. [`CertSlot::replace`]
//!   takes effect for the next handshake; open connections keep theirs.
//! - [`incoming`]: accepts TCP connections and runs each handshake in a task of its own, at most
//!   [`Handshakes::max`] at once, counting the connections tonic has not taken yet (more
//!   connections are closed at once), and each within
//!   [`Handshakes::timeout`], so that slow or silent clients cannot hold back the others. tonic
//!   gets the TLS streams; their peer certificates reach `Request::peer_certs` as with tonic's own
//!   TLS.
//! - [`incoming_diverted`]: the same, each connection first offered, before any TLS, to a
//!   [`Divert`] that may take it (the join endpoint passes connections on to the leader,
//!   [`crate::join_pass`]).
//! - At a stop ([`Stop`]) the connections the kernel had queued are taken (bounded), the port closes,
//!   and the handshakes in progress may end for [`crate::STOP_HANDSHAKES`]: a TLS 1.3 client ends
//!   its own first and sends its request at once, so a connection dropped there loses a request its
//!   client sent.
//! - [`listen`]: binds a listener with a pending-connection queue of a given length.
//!
//! Every accepted connection has `TCP_NODELAY`: the endpoints answer small requests, which Nagle's
//! algorithm would otherwise hold back about 40 ms when the peer delays its acknowledgements.

use std::io::ErrorKind;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use torngat_pki::Validity;
use torngat_pki::tls::provider;

use crate::Stop;

/// Bounds on the TLS handshakes in progress on one endpoint.
#[derive(Debug, Clone, Copy)]
pub struct Handshakes {
    /// At once; more connections are closed without a handshake.
    pub max: usize,
    /// For each, from the TCP connection on.
    pub timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("malformed certificate or key")]
    Pem,
    #[error("client verifier: {0}")]
    Verifier(String),
}

/// The certificate chain and key the controller presents. The key is never shown.
pub struct CertSlot {
    current: RwLock<(Arc<CertifiedKey>, Validity)>,
}

impl std::fmt::Debug for CertSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertSlot")
            .field("validity", &self.validity())
            .finish_non_exhaustive()
    }
}

fn certified(chain_pem: &[u8], key_pem: &[u8]) -> Result<(Arc<CertifiedKey>, Validity), TlsError> {
    let chain = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::Pem)?;
    let leaf = chain.first().ok_or(TlsError::Pem)?;
    let validity = Validity::of(leaf.as_ref()).map_err(|_| TlsError::Pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| TlsError::Pem)?;
    // Checks that the key belongs to the leaf.
    let ck = CertifiedKey::from_der(chain, key, &provider())?;
    Ok((Arc::new(ck), validity))
}

impl CertSlot {
    /// From a PEM chain (leaf first) and its PEM private key.
    pub fn from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        Ok(Self {
            current: RwLock::new(certified(chain_pem, key_pem)?),
        })
    }

    /// Presents `chain_pem` (for `key_pem`) from the next handshake on.
    pub fn replace(&self, chain_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsError> {
        let new = certified(chain_pem, key_pem)?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = new;
        Ok(())
    }

    /// The validity of the certificate presented now.
    pub fn validity(&self) -> Validity {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
    }
}

impl ResolvesServerCert for CertSlot {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .0
                .clone(),
        )
    }
}

/// Server TLS presenting `cert`; with `client_ca_pem`, clients must present a certificate it
/// signed.
pub fn server_config(
    cert: Arc<CertSlot>,
    client_ca_pem: Option<&[u8]>,
) -> Result<rustls::ServerConfig, TlsError> {
    let provider = provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match client_ca_pem {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(pem) {
                roots.add(c.map_err(|_| TlsError::Pem)?)?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| TlsError::Verifier(e.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(cert);
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Binds `addr` (`SO_REUSEADDR`, as `TcpListener::bind`) with room for `backlog` connections
/// that the kernel completed and the accept loop has not taken yet; beyond that the kernel drops
/// new connections' SYNs and their clients retry after a second or more. The kernel caps
/// `backlog` at `net.core.somaxconn` without saying so: this warns, when it binds, if the kernel
/// caps the queue asked for (what an operator running the controller outside the image must
/// raise). `TcpListener::bind` gives no say over the queue (128 with the tokio of this workspace,
/// through mio).
pub fn listen(addr: std::net::SocketAddr, backlog: u32) -> std::io::Result<TcpListener> {
    listen_with(addr, backlog, None)
}

fn listen_with(
    addr: std::net::SocketAddr,
    backlog: u32,
    buffers: Option<Buffers>,
) -> std::io::Result<TcpListener> {
    if let Some(cap) = capped(backlog, somaxconn()) {
        tracing::warn!(%addr, asked = backlog, cap,
            "net.core.somaxconn caps this listener's pending-connection queue: raise it to {backlog}");
    }
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    if let Some(Buffers { sent, received }) = buffers {
        // The listener's connections have them from it.
        socket.set_send_buffer_size(sent)?;
        socket.set_recv_buffer_size(received)?;
    }
    socket.bind(addr)?;
    socket.listen(backlog)
}

/// The kernel's cap on pending-connection queues, `net.core.somaxconn`; `None` if it cannot be
/// read.
fn somaxconn() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The kernel's cap `somaxconn`, when it is below the queue `asked` for.
fn capped(asked: u32, somaxconn: Option<u32>) -> Option<u32> {
    somaxconn.filter(|&cap| cap < asked)
}

/// Pending connections on each of the API's listeners ([`listen`]): 128, what `TcpListener::bind`
/// gave before, now set rather than left to the library. Its clients are people and tools, not the
/// nodes, and anyone who can reach it can connect: a longer queue would only let a flood hold more
/// connections for the accept loop to take and shed ([`API_HANDSHAKES`]).
pub const API_BACKLOG: u32 = 128;

/// The kernel's buffers of one connection, in bytes. The kernel doubles them for its own part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Buffers {
    sent: u32,
    received: u32,
}

/// Those of a browser, who may be anybody. Left to the kernel they grow to megabytes for a client that
/// asks for much and reads nothing, or sends more than is read, and they count for the unit's memory
/// limit. So a page of 400 KB takes some ten ways to a browser and back.
const BROWSER_BUFFERS: Buffers = Buffers {
    sent: 32 * 1024,
    received: 16 * 1024,
};

/// [`listen`] for browsers: [`API_BACKLOG`], and small buffers for each connection.
pub fn listen_for_browsers(addr: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    listen_with(addr, API_BACKLOG, Some(BROWSER_BUFFERS))
}

/// TLS handshakes in progress on each of the API's listeners: at most 256 at once (more connections
/// are closed), 10 seconds each, as on the join endpoint, which is also open to anyone.
pub const API_HANDSHAKES: Handshakes = Handshakes {
    max: 256,
    timeout: Duration::from_secs(10),
};

/// The API's TLS connections on `listener` ([`torngat_pki::admin::api_server_config`]: HTTP/1.1,
/// no early data), presenting `cert`: a client certificate is asked for and not required, and one
/// given is checked by [`torngat_pki::admin::AdminVerifier`] (the client proves its key; no issuer
/// is trusted: the API checks the key against the administrator keys at each request). The same
/// TLS settings as the controller's other endpoints otherwise, and [`API_HANDSHAKES`] for this
/// listener alone, so that a flood of handshakes on one of the API's listeners (the network one)
/// cannot hold back the other (the loopback one). Until `stop`, as [`incoming_diverted`].
pub fn api_incoming(
    listener: TcpListener,
    cert: Arc<CertSlot>,
    stop: Stop,
) -> Result<
    impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static,
    TlsError,
> {
    api_incoming_of(Clients::Programs, listener, cert, stop)
}

/// Whose connections a listener of the API takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clients {
    /// Those of programs, which may prove a key.
    Programs,
    /// Those of browsers: no client certificate is asked for, which a browser would ask its person
    /// about, so none is ever given.
    Browsers,
}

/// [`api_incoming`] of these `clients`.
pub fn api_incoming_of(
    clients: Clients,
    listener: TcpListener,
    cert: Arc<CertSlot>,
    stop: Stop,
) -> Result<
    impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static,
    TlsError,
> {
    let config = match clients {
        Clients::Programs => torngat_pki::admin::api_server_config(cert)?,
        Clients::Browsers => {
            let mut config = server_config(cert, None)?;
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            config.max_early_data_size = 0;
            config
        }
    };
    Ok(incoming_diverted(
        listener,
        config,
        API_HANDSHAKES,
        None,
        stop,
    ))
}

/// A connection handed back to be served here after all ([`Divert::divert`]), or `None` once
/// it was dealt with elsewhere.
pub type Diverted = std::pin::Pin<Box<dyn Future<Output = Option<TcpStream>> + Send>>;

/// What an endpoint does with each accepted connection before any TLS: serve it here, or take it
/// (to pass it on, as the join endpoint of a controller that does not lead does).
pub trait Divert: Send + Sync + 'static {
    /// `Err(tcp)` to serve `tcp` here at once; `Ok(taken)` once taken: `taken` runs in a task of
    /// its own, outside the handshakes' bound, and gives the connection back (`Some`) when it is
    /// to be served here after all.
    fn divert(&self, tcp: TcpStream, peer: std::net::SocketAddr) -> Result<Diverted, TcpStream>;
}

/// The TLS connections made on `listener`, for `Server::serve_with_incoming`, until they are
/// dropped.
pub fn incoming(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Handshakes,
) -> impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static
{
    incoming_diverted(listener, config, limits, None, Stop::never())
}

/// [`incoming`], each connection first offered to `divert` (when given), before any TLS and
/// before it counts as a handshake. At `stop` it takes the connections the kernel had queued
/// ([`queued`]), closes the port, and ends once the handshakes in progress ended. Its server waits
/// for that end [`crate::STOP_HANDSHAKES`] at most ([`Stop::handshakes_over`]), then drops it,
/// which closes what is left. `divert` takes no connection after the stop: one it would take is
/// closed, before any TLS; one it took goes on as before, and the end does not wait for it.
pub fn incoming_diverted(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Handshakes,
    divert: Option<Arc<dyn Divert>>,
    stop: Stop,
) -> impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static
{
    use tokio_stream::StreamExt;
    let (tx, rx) = tokio::sync::mpsc::channel(limits.max.max(1));
    let here = Here {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        permits: Arc::new(tokio::sync::Semaphore::new(limits.max)),
        timeout: limits.timeout,
        tx,
    };
    tokio::spawn(async move {
        let mut stopping = std::pin::pin!(stop.clone().requested());
        loop {
            let accepted = tokio::select! {
                // In this order: nothing is accepted here, so nothing diverted, after the stop.
                biased;
                // tonic has gone: stop accepting.
                () = here.tx.closed() => return,
                () = &mut stopping => break,
                a = listener.accept() => a,
            };
            let (tcp, peer) = match accepted {
                Ok(c) => c,
                Err(e) => {
                    // Such as too many open files: wait instead of spinning.
                    tracing::warn!(error = %e, "cannot accept a connection");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match offer(divert.as_deref(), tcp, peer) {
                Err(tcp) => here.handshake(tcp, peer),
                Ok(mut taken) => {
                    let (here, stop) = (here.clone(), stop.clone());
                    tokio::spawn(async move {
                        tokio::select! {
                            tcp = &mut taken => {
                                if let Some(tcp) = tcp {
                                    here.handshake(tcp, peer);
                                }
                                return;
                            }
                            () = stop.requested() => {}
                        }
                        // It goes on; the endpoint's end does not wait for it (no `here` held).
                        drop(here);
                        taken.await;
                    });
                }
            }
        }
        // The port is closed once `queued` returns.
        for (tcp, peer) in queued(listener, limits.max) {
            if let Err(tcp) = offer(divert.as_deref(), tcp, peer) {
                here.handshake(tcp, peer);
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx).map(|(s, permit)| {
        // Taken by tonic: no longer pending.
        drop(permit);
        Ok(s)
    })
}

/// Offers a new connection to `divert`, if there is one: `Err(tcp)` to serve it here.
fn offer(
    divert: Option<&dyn Divert>,
    tcp: TcpStream,
    peer: std::net::SocketAddr,
) -> Result<Diverted, TcpStream> {
    // Small requests and answers: not held back by Nagle's algorithm.
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(%peer, error = %e, "cannot set TCP_NODELAY");
    }
    match divert {
        Some(d) => d.divert(tcp, peer),
        None => Err(tcp),
    }
}

/// The connections the kernel completed on `listener` and nobody accepted yet: at most `max` tries,
/// none of which waits, so that a flood cannot keep the port open; `listener` is closed when it
/// returns. The kernel resets what it still held: those clients had no TLS, so they sent no request.
/// The system call is made directly: tokio's `accept` can wait with a connection queued (its reactor
/// has not told it yet).
fn queued(listener: TcpListener, max: usize) -> Vec<(TcpStream, std::net::SocketAddr)> {
    let mut taken = Vec::new();
    let Ok(listener) = listener.into_std() else {
        return taken;
    };
    for _ in 0..max {
        match listener.accept() {
            Ok((tcp, peer)) => {
                let tcp = tcp
                    .set_nonblocking(true)
                    .and_then(|()| TcpStream::from_std(tcp));
                taken.extend(tcp.map(|tcp| (tcp, peer)));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::Interrupted
                ) => {}
            // None left (`WouldBlock`), or none can be taken.
            Err(_) => break,
        }
    }
    taken
}

/// What serves a connection here: its TLS handshake, bounded, then the stream to tonic.
#[derive(Clone)]
struct Here {
    acceptor: tokio_rustls::TlsAcceptor,
    permits: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    tx: tokio::sync::mpsc::Sender<(TlsStream<TcpStream>, tokio::sync::OwnedSemaphorePermit)>,
}

impl Here {
    /// Runs `tcp`'s handshake in a task of its own, or sheds it when too many are in progress.
    fn handshake(&self, tcp: TcpStream, peer: std::net::SocketAddr) {
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "too many TLS handshakes in progress: connection dropped");
            return;
        };
        let (acceptor, tx, timeout) = (self.acceptor.clone(), self.tx.clone(), self.timeout);
        tokio::spawn(async move {
            let tls = tokio::select! {
                tls = tokio::time::timeout(timeout, acceptor.accept(tcp)) => tls,
                // Its server has gone: closed now, not at its timeout.
                () = tx.closed() => return,
            };
            match tls {
                // The permit goes with the connection, until tonic takes it.
                Ok(Ok(s)) => {
                    let _ = tx.send((s, permit)).await;
                }
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_api_handshake_bounds_are_pinned() {
        assert_eq!(API_HANDSHAKES.max, 256);
        assert_eq!(API_HANDSHAKES.timeout, Duration::from_secs(10));
    }

    /// Linux gives back the double of what was set.
    #[tokio::test]
    async fn the_buffers_of_a_browser_s_connection_are_small() {
        let l = listen_for_browsers("127.0.0.1:0".parse().unwrap()).unwrap();
        let _client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let socket =
            tokio::net::TcpSocket::from_std_stream(l.accept().await.unwrap().0.into_std().unwrap());
        assert_eq!(socket.send_buffer_size().unwrap(), 2 * 32 * 1024);
        assert_eq!(socket.recv_buffer_size().unwrap(), 2 * 16 * 1024);
    }

    #[test]
    fn the_pending_connection_queues_are_pinned() {
        assert_eq!(crate::CONTROL_BACKLOG, 8192);
        assert_eq!(crate::join_service::JOIN_BACKLOG, 128);
        assert_eq!(API_BACKLOG, 128);
    }

    #[test]
    fn a_queue_capped_by_the_kernel_is_noticed() {
        assert_eq!(capped(8192, Some(4096)), Some(4096));
        assert_eq!(capped(8192, Some(8191)), Some(8191));
        assert_eq!(capped(8192, Some(8192)), None);
        assert_eq!(capped(128, Some(4096)), None);
        // Unreadable: nothing said.
        assert_eq!(capped(8192, None), None);
        // This host's value is read (Linux).
        assert!(somaxconn().is_some_and(|m| m > 0));
    }

    /// The queue is the one asked for: with room for one, the kernel takes two connections
    /// nobody accepts (it allows one more than asked) and drops the SYN of a third, whose
    /// connect then waits for a retransmission, a second later at the earliest: it has not gone
    /// through after half a second. With room for eight, a third goes through (given seconds, for
    /// a loaded machine).
    #[tokio::test]
    async fn a_listener_has_the_pending_connection_queue_it_was_given() {
        let connects = |addr, n: usize, within| async move {
            let mut held = vec![];
            for _ in 0..n {
                held.push(TcpStream::connect(addr).await.unwrap());
            }
            let third = tokio::time::timeout(within, TcpStream::connect(addr));
            (held, third.await.is_ok())
        };
        let small = listen("127.0.0.1:0".parse().unwrap(), 1).unwrap();
        let before_retransmit = Duration::from_millis(500);
        let (_held, through) = connects(small.local_addr().unwrap(), 2, before_retransmit).await;
        assert!(!through, "a third connection found room in a queue of one");
        let large = listen("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let (_held, through) =
            connects(large.local_addr().unwrap(), 2, Duration::from_secs(5)).await;
        assert!(
            through,
            "no room for a third connection in a queue of eight"
        );
        // IPv6 too, where the host has it.
        if let Ok(l) = listen("[::1]:0".parse().unwrap(), 8) {
            assert!(l.local_addr().unwrap().is_ipv6());
        }
    }

    /// Accepted connections, on every endpoint, do not wait for acknowledgements before sending
    /// small answers.
    #[tokio::test]
    async fn accepted_connections_do_not_wait_for_acknowledgements() {
        use tokio_stream::StreamExt;
        let (ca, slot) = ca_and_slot();
        let l = listen("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let addr = l.local_addr().unwrap();
        let limits = Handshakes {
            max: 4,
            timeout: Duration::from_secs(5),
        };
        let conns = incoming(l, server_config(slot, None).unwrap(), limits);
        tokio::pin!(conns);
        let _client = handshake(addr, ca.cert_pem().as_bytes()).await.unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(5), conns.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(accepted.get_ref().0.nodelay().unwrap());
    }

    #[test]
    fn slot_needs_a_matching_key_and_shows_no_key() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let a = ca.issue_controller().unwrap();
        let b = ca.issue_controller().unwrap();
        let a_key = a.key_pem.clone().unwrap();
        let slot = CertSlot::from_pem(a.chain_pem.as_bytes(), a_key.as_bytes()).unwrap();
        assert_eq!(
            slot.validity().not_after,
            Validity::of(&a.cert_der).unwrap().not_after
        );
        // The key of another certificate is refused, and the slot keeps what it had.
        let b_key = b.key_pem.clone().unwrap();
        assert!(
            slot.replace(a.chain_pem.as_bytes(), b_key.as_bytes())
                .is_err()
        );
        assert!(slot.replace(b"junk", a_key.as_bytes()).is_err());
        assert_eq!(slot.validity(), Validity::of(&a.cert_der).unwrap());
        slot.replace(b.chain_pem.as_bytes(), b_key.as_bytes())
            .unwrap();
        assert_eq!(slot.validity(), Validity::of(&b.cert_der).unwrap());
        let d = format!("{slot:?}");
        assert!(!d.contains("PRIVATE") && !d.contains(&b_key[30..60]), "{d}");
    }

    /// A slot holding a fresh controller certificate, and its CA.
    fn ca_and_slot() -> (torngat_pki::Ca, Arc<CertSlot>) {
        let ca = torngat_pki::Ca::generate().unwrap();
        let c = ca.issue_controller().unwrap();
        let slot = Arc::new(
            CertSlot::from_pem(c.chain_pem.as_bytes(), c.key_pem.unwrap().as_bytes()).unwrap(),
        );
        (ca, slot)
    }

    fn slot() -> Arc<CertSlot> {
        ca_and_slot().1
    }

    /// Whether the server closes `c` within `within`.
    async fn closed(c: &mut TcpStream, within: Duration) -> bool {
        use tokio::io::AsyncReadExt;
        let mut b = [0u8; 64];
        matches!(
            tokio::time::timeout(within, c.read(&mut b)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test]
    async fn the_listener_closes_once_the_server_has_gone() {
        let slot = slot();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let limits = Handshakes {
            max: 4,
            timeout: Duration::from_secs(1),
        };
        drop(incoming(l, server_config(slot, None).unwrap(), limits));
        // Without connecting (which would wake an accept loop that only looks after accepting):
        // the port is free again once the listener is closed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while TcpListener::bind(addr).await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "still listening");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A TLS client handshake with the server at `addr` (which needs no client certificate).
    async fn handshake(
        addr: std::net::SocketAddr,
        ca_pem: &[u8],
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        handshake_on(TcpStream::connect(addr).await?, ca_pem).await
    }

    /// The same on the connection `tcp`.
    async fn handshake_on(
        tcp: TcpStream,
        ca_pem: &[u8],
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        use rustls::pki_types::ServerName;
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(c.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap(),
                tcp,
            )
            .await
    }

    #[tokio::test]
    async fn connections_not_taken_yet_count_as_pending() {
        use tokio_stream::StreamExt;
        let (ca, slot) = ca_and_slot();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let limits = Handshakes {
            max: 1,
            timeout: Duration::from_secs(5),
        };
        let conns = incoming(l, server_config(slot, None).unwrap(), limits);
        tokio::pin!(conns);
        let ca_pem = ca.cert_pem().as_bytes();
        // Done, not taken by the server yet: it still holds the only permit.
        let _first = handshake(addr, ca_pem).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut shed = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut shed, Duration::from_secs(1)).await, "shed");
        // Taken: the next one goes through.
        tokio::time::timeout(Duration::from_secs(1), conns.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _third = handshake(addr, ca_pem).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), conns.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    /// Each listener has its own handshakes: silent clients that fill one do not hold back the
    /// other (the API's loopback listener when its network one is flooded).
    #[tokio::test]
    async fn each_listener_has_handshakes_of_its_own() {
        use tokio_stream::StreamExt;
        let (ca, slot) = ca_and_slot();
        let limits = Handshakes {
            max: 1,
            timeout: Duration::from_secs(5),
        };
        let listen = || async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let conns = incoming(l, server_config(slot.clone(), None).unwrap(), limits);
            (addr, Box::pin(conns))
        };
        let (flooded, _flooded_conns) = listen().await;
        let (other, mut other_conns) = listen().await;
        let _silent = TcpStream::connect(flooded).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut shed = TcpStream::connect(flooded).await.unwrap();
        assert!(closed(&mut shed, Duration::from_secs(1)).await, "full");
        let _ok = handshake(other, ca.cert_pem().as_bytes()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), other_conns.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    /// A stopping endpoint takes what the kernel had queued up to a number, and the port is closed
    /// then, whatever is left: a flood cannot keep it open.
    #[tokio::test]
    async fn a_stop_takes_a_bounded_number_of_queued_connections_and_closes_the_port() {
        for (max, taken) in [(8, 5), (3, 3)] {
            let l = listen("127.0.0.1:0".parse().unwrap(), 16).unwrap();
            let addr = l.local_addr().unwrap();
            let mut clients = Vec::new();
            for _ in 0..5 {
                clients.push(std::net::TcpStream::connect(addr).unwrap());
            }
            let got = queued(l, max);
            assert_eq!(got.len(), taken, "at most {max}");
            let refused = std::net::TcpStream::connect(addr).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
            // In the order they came.
            for ((_, peer), client) in got.iter().zip(&clients) {
                assert_eq!(*peer, client.local_addr().unwrap());
            }
        }
    }

    type Conns = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = std::io::Result<TlsStream<TcpStream>>> + Send>,
    >;

    /// An endpoint on loopback with room for `max` handshakes, offering its connections to
    /// `divert`: its address, its connections, and its stop.
    fn stoppable(
        slot: Arc<CertSlot>,
        max: usize,
        divert: Option<Arc<dyn Divert>>,
    ) -> (
        std::net::SocketAddr,
        Conns,
        tokio::sync::watch::Sender<bool>,
    ) {
        let limits = Handshakes {
            max,
            timeout: Duration::from_secs(10),
        };
        let l = listen("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, stop) = Stop::new();
        let config = server_config(slot, None).unwrap();
        let conns = incoming_diverted(l, config, limits, divert, stop);
        (addr, Box::pin(conns), tx)
    }

    /// A connection to `addr` made without letting this thread run anything else: still queued in
    /// the kernel when it returns.
    fn connect_queued(addr: std::net::SocketAddr) -> TcpStream {
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_nonblocking(true).unwrap();
        TcpStream::from_std(tcp).unwrap()
    }

    /// At a stop, a handshake in progress and one of a connection still queued end and are given to
    /// the server, then the connections end; the bound on handshakes holds meanwhile: one over it
    /// is closed at once.
    #[tokio::test]
    async fn a_stop_lets_the_handshakes_in_progress_end_within_their_bound() {
        use tokio_stream::StreamExt;
        let within = Duration::from_secs(10);
        let (ca, slot) = ca_and_slot();
        let (addr, mut conns, stop) = stoppable(slot, 2, None);
        let accepted = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (queued, mut over) = (connect_queued(addr), connect_queued(addr));
        stop.send(true).unwrap();
        assert!(closed(&mut over, within).await, "over the bound");
        let mut open = Vec::new();
        for tcp in [accepted, queued] {
            open.push(handshake_on(tcp, ca.cert_pem().as_bytes()).await.unwrap());
            let served = tokio::time::timeout(within, conns.next()).await.unwrap();
            assert!(served.unwrap().is_ok());
        }
        let end = tokio::time::timeout(within, conns.next()).await.unwrap();
        assert!(end.is_none(), "no handshake is left");
    }

    /// Once the server has gone, a silent client's connection is closed at once, not at the
    /// handshakes' timeout.
    #[tokio::test]
    async fn a_silent_client_is_closed_when_the_server_goes() {
        let (addr, conns, stop) = stoppable(slot(), 2, None);
        let mut silent = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(true).unwrap();
        assert!(
            !closed(&mut silent, Duration::from_millis(200)).await,
            "it still may end its handshake"
        );
        drop(conns);
        assert!(closed(&mut silent, Duration::from_secs(5)).await);
    }

    /// Takes every connection; its tasks never end, and tell that they run. With a `stop`, it
    /// requests it at the first one.
    struct TakesAll {
        runs: tokio::sync::mpsc::UnboundedSender<std::net::SocketAddr>,
        stop: std::sync::OnceLock<tokio::sync::watch::Sender<bool>>,
    }

    impl Divert for TakesAll {
        fn divert(
            &self,
            tcp: TcpStream,
            peer: std::net::SocketAddr,
        ) -> Result<Diverted, TcpStream> {
            if let Some(stop) = self.stop.get() {
                stop.send(true).unwrap();
            }
            let runs = self.runs.clone();
            Ok(Box::pin(async move {
                let _ = runs.send(peer);
                let _held = tcp;
                std::future::pending().await
            }))
        }
    }

    /// A connection diverted before the stop goes on and does not hold the endpoint's end; one
    /// still queued at the stop is closed, not diverted. The stop comes while the first is
    /// diverted, so the accept loop finds it and the second connection both ready: the stop must
    /// win each time (in no order, one round in three would divert the second).
    #[tokio::test]
    async fn a_stop_waits_for_no_diverted_connection_and_diverts_none() {
        use tokio_stream::StreamExt;
        let within = Duration::from_secs(5);
        for _ in 0..20 {
            let (tx, mut runs) = tokio::sync::mpsc::unbounded_channel();
            let all = Arc::new(TakesAll {
                runs: tx,
                stop: std::sync::OnceLock::new(),
            });
            let (addr, mut conns, stop) = stoppable(slot(), 2, Some(all.clone()));
            assert!(all.stop.set(stop).is_ok());
            let (mut before, mut queued) = (connect_queued(addr), connect_queued(addr));
            let ended = tokio::time::timeout(within, conns.next()).await;
            assert!(ended.unwrap().is_none(), "held by the diverted connection");
            assert_eq!(runs.recv().await, Some(before.local_addr().unwrap()));
            assert!(closed(&mut queued, within).await);
            assert!(runs.try_recv().is_err(), "diverted after the stop");
            assert!(
                !closed(&mut before, Duration::from_millis(20)).await,
                "it goes on"
            );
        }
    }

    #[tokio::test]
    async fn silent_clients_are_bounded_in_number_and_time() {
        use tokio_stream::StreamExt;
        let slot = slot();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let limits = Handshakes {
            max: 1,
            timeout: Duration::from_millis(500),
        };
        let mut conns = incoming(l, server_config(slot, None).unwrap(), limits);
        // One silent client takes the only handshake: the next is closed at once.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut second = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut second, Duration::from_millis(300)).await);
        // The silent one is closed at its timeout, and gave no connection.
        assert!(closed(&mut silent, Duration::from_secs(2)).await);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), conns.next())
                .await
                .is_err()
        );
    }
}

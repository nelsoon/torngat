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
//! - [`listen`]: binds a listener with a pending-connection queue of a given length.
//!
//! Every accepted connection has `TCP_NODELAY`: the endpoints answer small requests, which Nagle's
//! algorithm would otherwise hold back about 40 ms when the peer delays its acknowledgements.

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
/// cannot hold back the other (the loopback one).
pub fn api_incoming(
    listener: TcpListener,
    cert: Arc<CertSlot>,
) -> Result<
    impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static,
    TlsError,
> {
    let config = torngat_pki::admin::api_server_config(cert)?;
    Ok(incoming(listener, config, API_HANDSHAKES))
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

/// The TLS connections made on `listener`, for `Server::serve_with_incoming`.
pub fn incoming(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Handshakes,
) -> impl tokio_stream::Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static
{
    incoming_diverted(listener, config, limits, None)
}

/// [`incoming`], each connection first offered to `divert` (when given), before any TLS and
/// before it counts as a handshake.
pub fn incoming_diverted(
    listener: TcpListener,
    config: rustls::ServerConfig,
    limits: Handshakes,
    divert: Option<Arc<dyn Divert>>,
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
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                // tonic has gone: stop accepting.
                () = here.tx.closed() => return,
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
            // Small requests and answers: not held back by Nagle's algorithm.
            if let Err(e) = tcp.set_nodelay(true) {
                tracing::debug!(%peer, error = %e, "cannot set TCP_NODELAY");
            }
            let offered = match &divert {
                Some(d) => d.divert(tcp, peer),
                None => Err(tcp),
            };
            let tcp = match offered {
                Err(tcp) => tcp,
                Ok(taken) => {
                    let here = here.clone();
                    tokio::spawn(async move {
                        if let Some(tcp) = taken.await {
                            here.handshake(tcp, peer);
                        }
                    });
                    continue;
                }
            };
            here.handshake(tcp, peer);
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx).map(|(s, permit)| {
        // Taken by tonic: no longer pending.
        drop(permit);
        Ok(s)
    })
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
            let tls = tokio::time::timeout(timeout, acceptor.accept(tcp)).await;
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
        let tcp = TcpStream::connect(addr).await?;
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

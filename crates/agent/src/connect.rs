//! The connection to a controller over mTLS, and the one-off calls at the leader.

use crate::{AgentConfig, AgentError, controllers, inventory, multi_thread, tls_err};
use std::time::Duration;
use tonic::transport::Channel;
use torngat_proto::v1::control_client::ControlClient;

/// Dials the controller over mTLS. Built once per agent so TLS sessions can be resumed across
/// reconnects (a resumed handshake needs no signature: no TPM operation).
#[derive(Clone)]
pub struct Connector {
    tls: tokio_rustls::TlsConnector,
    name: rustls::pki_types::ServerName<'static>,
    addr: String,
    /// The key signs synchronously and slowly (TPM).
    slow_key: bool,
    /// The socket address its last connection reached ([`Connector::peer`]); each address of
    /// [`Connector::at`] has its own.
    peer: std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl Connector {
    /// The same connector for the control endpoint at `addr` (`host:port`): the same checks of
    /// the controller (the cluster CA, `controller.torngat`), whatever the address.
    pub fn at(&self, addr: &str) -> Self {
        Self {
            addr: addr.to_owned(),
            peer: Default::default(),
            ..self.clone()
        }
    }

    /// The address it dials.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// The socket address its last connection reached: [`Connector::addr`] as dialed, a host
    /// name resolved (`None` before any).
    pub fn peer(&self) -> Option<std::net::SocketAddr> {
        *self
            .peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Trusts only the cluster CA and authenticates with the node key.
    pub fn new(cfg: &AgentConfig) -> Result<Self, AgentError> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        use std::sync::Arc;
        let provider = torngat_pki::tls::provider();
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&cfg.ca_pem) {
            roots.add(c.map_err(tls_err)?).map_err(tls_err)?;
        }
        let chain = CertificateDer::pem_slice_iter(&cfg.cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(tls_err)?;
        let certified = rustls::sign::CertifiedKey::new(chain, cfg.key.tls_key(&provider)?);
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls_err)?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.alpn_protocols = vec![b"h2".to_vec()];
        let addr = cfg
            .controller_url
            .strip_prefix("https://")
            .ok_or_else(|| tls_err("controller_url must start with https://"))?
            .trim_end_matches('/')
            .to_owned();
        Ok(Self {
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
            name: rustls::pki_types::ServerName::try_from(cfg.controller_name.clone())
                .map_err(tls_err)?,
            addr,
            slow_key: cfg.key.storage() == torngat_pki::KeyStorage::Tpm,
            peer: Default::default(),
        })
    }

    /// Opens the mTLS control channel. TLS is done here (tonic's own TLS cannot use a TPM-held
    /// key), so tonic sees plain HTTP/2.
    pub async fn connect(&self) -> Result<ControlClient<Channel>, AgentError> {
        let this = self.clone();
        let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let this = this.clone();
            async move {
                let tcp = dial(&this.addr).await?;
                *this
                    .peer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = tcp.peer_addr().ok();
                // Bounded here: tonic's connect timeout cannot end the blocking section below.
                let handshake =
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, this.tls.connect(this.name, tcp));
                let done = if this.slow_key && multi_thread() {
                    // A TPM signs synchronously (~100 ms) inside the handshake: tell the runtime,
                    // so other tasks (heartbeats) move to other workers meanwhile.
                    let rt = tokio::runtime::Handle::current();
                    tokio::task::block_in_place(|| rt.block_on(handshake))
                } else {
                    handshake.await
                };
                let stream = done.map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TLS handshake with the controller timed out",
                    )
                })??;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        });
        let channel = tonic::transport::Endpoint::from_static("http://controller.invalid")
            .connect_timeout(Duration::from_secs(5))
            // A controller that stops answering (power lost, a cut) is left within twice this,
            // not when TCP gives up minutes later.
            .http2_keep_alive_interval(KEEPALIVE)
            .keep_alive_timeout(KEEPALIVE)
            .keep_alive_while_idle(true)
            .connect_with_connector(connector)
            .await?;
        Ok(ControlClient::new(channel).max_decoding_message_size(MAX_DOWN_MESSAGE))
    }
}

/// How often the connection to the controller is pinged (HTTP/2), also while idle, and how long
/// the answer may take: a silent controller is left within twice this.
pub const KEEPALIVE: Duration = Duration::from_secs(5);

/// Largest message the agent takes from the controller: above the largest `Put` (an object of
/// `sync::MAX_OBJECT_BYTES` with its id and framing), so that no object the controller may send
/// is refused by the transport.
pub const MAX_DOWN_MESSAGE: usize = 4 << 20;

/// How long the TLS handshake with the controller may take: a controller that accepted the
/// connection (its kernel did) but does not answer would otherwise hold the attempt until TCP gives
/// up, minutes later.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// A TCP connection to `addr` for small requests and answers: without Nagle's algorithm, which
/// would hold a small write back until the previous one is acknowledged (about 40 ms with delayed
/// acknowledgements). If the option cannot be set, the connection is used as it is: it is only
/// slower.
pub(crate) async fn dial(addr: &str) -> std::io::Result<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "cannot turn off Nagle's algorithm");
    }
    Ok(tcp)
}

/// Opens the mTLS control channel to the controller of `controller_url` (tests and tools; a call
/// of the node goes to the leader: [`to_leader`]).
pub async fn connect(cfg: &AgentConfig) -> Result<ControlClient<Channel>, AgentError> {
    Connector::new(cfg)?.connect().await
}

/// The address of `controller_url` (`host:port`).
fn configured(cfg: &AgentConfig) -> Option<&str> {
    cfg.controller_url
        .strip_prefix("https://")
        .map(|a| a.trim_end_matches('/'))
}

/// The candidates of a round of `cfg`'s node ([`controllers::Round`]): its own endpoint while it
/// runs the controller's services, `last`, its list, its configured address.
pub(crate) fn round(
    cfg: &AgentConfig,
    last: Option<&str>,
    list: &[std::net::SocketAddr],
) -> controllers::Round {
    let follow = cfg.follow.as_ref();
    let own = follow
        .and_then(|f| f.own.as_deref())
        .filter(|_| inventory::runs_controller() == Some(true));
    let name = follow.map_or("", |f| f.node.as_str());
    controllers::Round::new(name, own, last, list, configured(cfg))
}

/// Makes one call of the node (`call`, on a connection of its own) at the leader: the same
/// function for every call made once (member certificates, the controller keys, the host
/// target). It tries the candidates of a round in order ([`controllers::Round`], with the list
/// kept on disk) and follows a hint of a controller that does not lead, unless the hint names a
/// controller that already answered an `UNAVAILABLE` other than such a refusal in the round
/// ([`controllers::Round::after_answer`]); it moves on after a connection that fails or an
/// `UNAVAILABLE` (an earlier release's controller that does not lead, or a leader whose store
/// does not answer, one cut off from its quorum included, which still takes itself for the
/// leader), and returns any other answer as it is. The last error once every candidate was tried.
pub async fn to_leader<T, F, Fut>(cfg: &AgentConfig, mut call: F) -> Result<T, AgentError>
where
    F: FnMut(ControlClient<Channel>) -> Fut,
    Fut: std::future::Future<Output = Result<T, AgentError>>,
{
    let base = Connector::new(cfg)?;
    let loopback = cfg.follow.as_ref().is_some_and(|f| f.loopback);
    let list = cfg
        .follow
        .as_ref()
        .map(|f| controllers::read_list_but(&f.dir, loopback, f.but()))
        .unwrap_or_default();
    let mut round = round(cfg, None, &list);
    let mut last = None;
    while let Some(addr) = round.next() {
        let tried = match base.at(&addr).connect().await {
            Ok(client) => call(client).await,
            Err(e) => Err(e),
        };
        match tried {
            Ok(v) => return Ok(v),
            Err(AgentError::Rpc(s)) => {
                if !round.after_answer(&addr, &s, loopback) {
                    return Err(AgentError::Rpc(s));
                }
                last = Some(AgentError::Rpc(s));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| AgentError::Tls("no controller address to dial".into())))
}

/// This node's member certificates (`IssueMemberCertificates`): its peer certificate chain (PEM,
/// the cluster CA's certificate last), for the key of `peer_csr_der` (a PKCS#10 CSR, DER, signed by
/// the member's own peer key, never the node key: the leader pins that key for the member at the
/// first issuance and signs no other), and its Raft id as its member record holds it. Refused
/// unless the node has a member record that is not removed, recorded for the node key this
/// connection authenticates with.
pub async fn member_certificates(
    cfg: &AgentConfig,
    peer_csr_der: Vec<u8>,
) -> Result<(String, u64), AgentError> {
    let answer = member_certificates_with(cfg, peer_csr_der, Vec::new()).await?;
    Ok((answer.peer_chain_pem, answer.member_id))
}

/// [`member_certificates`], also asking for this node's controller certificate
/// (`<node>.controller.torngat`) for the key of `controller_csr_der` (a PKCS#10 CSR, DER, signed by
/// that key; empty: not asked). Refused unless the node's member record is a controller's that is
/// a `learner` or `ready`. The whole answer.
pub async fn member_certificates_with(
    cfg: &AgentConfig,
    peer_csr_der: Vec<u8>,
    controller_csr_der: Vec<u8>,
) -> Result<torngat_proto::v1::MemberCertificates, AgentError> {
    to_leader(cfg, |mut client| {
        let (peer_csr_der, controller_csr_der) = (peer_csr_der.clone(), controller_csr_der.clone());
        async move {
            Ok(client
                .issue_member_certificates(torngat_proto::v1::MemberCertificatesRequest {
                    api_version: torngat_proto::API_VERSION.into(),
                    node: String::new(),
                    controller_csr_der,
                    peer_csr_der,
                })
                .await?
                .into_inner())
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::sync;
    use crate::testing::Renewing;

    /// The connections to the controller (the control endpoint, and the join endpoint when its CA
    /// is looked up) do not wait for acknowledgements before sending small messages.
    #[tokio::test]
    async fn connections_to_the_controller_do_not_wait_for_acknowledgements() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = dial(&l.local_addr().unwrap().to_string()).await.unwrap();
        assert!(tcp.nodelay().unwrap());
    }

    /// A controller whose kernel accepted the connection but that never answers the handshake:
    /// the attempt fails within the handshake's bound, with the key signing in the async task
    /// (a file) and in a blocking section (as a TPM key does; flagged here, with a file key).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_controller_that_never_answers_the_handshake_fails_the_attempt_in_time() {
        let r = Renewing::new();
        // Never accepted: the kernel completes the TCP handshake, nobody reads.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = r.cfg.clone();
        cfg.controller_url = format!("https://{}", silent.local_addr().unwrap());
        for slow_key in [false, true] {
            let mut c = Connector::new(&cfg).unwrap();
            c.slow_key = slow_key;
            let start = std::time::Instant::now();
            let attempt = tokio::spawn(async move { c.connect().await.map(|_| ()) });
            let ended = tokio::time::timeout(Duration::from_secs(30), attempt).await;
            let took = start.elapsed();
            assert!(
                matches!(ended, Ok(Ok(Err(_)))),
                "slow key {slow_key}: the attempt did not fail in time"
            );
            assert!(
                took < HANDSHAKE_TIMEOUT + Duration::from_secs(5),
                "slow key {slow_key}: {took:?}"
            );
        }
    }

    #[test]
    fn the_transport_takes_the_largest_object() {
        let largest = sync::MAX_OBJECT_BYTES + sync::MAX_ID_BYTES + 1024;
        assert!(MAX_DOWN_MESSAGE > largest, "{MAX_DOWN_MESSAGE} > {largest}");
    }
}

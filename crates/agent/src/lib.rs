//! Torngat node agent.
//!
//! Connects out to a controller over mTLS (its client certificate is its identity), registers
//! the node's inventory, sends heartbeats, and reconciles the instances assigned to it against
//! the local runtime. Reconnects with a randomized backoff ([`backoff`]); running workloads are
//! untouched by disconnects. It follows the leader among the controllers ([`controllers`]): a
//! controller that does not lead refuses it with a hint, which it dials next; one that stays
//! silent is left within [`KEEPALIVE`] twice.

#![forbid(unsafe_code)]

pub mod backoff;
pub mod budget;
pub mod console;
pub mod controllers;
pub mod dhcp;
pub mod disks;
pub mod fetch;
pub mod holds;
pub mod host;
pub mod hub;
pub mod import;
pub mod inventory;
pub mod join;
pub mod metadata;
pub mod net;
mod netns;
pub mod qemu;
pub mod qmp;
pub mod ready;
pub mod roles;
pub mod router;
pub mod runtime;
pub mod stage;
pub mod storage;
pub mod sweep;
pub mod sync;
pub mod synced;
#[cfg(test)]
mod testing;
#[cfg(feature = "tpm")]
pub mod tpm;
#[cfg(feature = "tpm")]
pub mod tpm_helper;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tonic::transport::Channel;
use torngat_api::Scope;
use torngat_api::compute::{Instance, InstancePhase, PowerState, Runtime as RuntimeKind};
use torngat_api::image::{Image, image_volume, staging_volume};
use torngat_proto::API_VERSION;
use torngat_proto::protocol::{Mismatch, Speaks};
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::*;
use uuid::Uuid;

pub use runtime::{Disk, FakeRuntime, Runtime};
use storage::{Crypt, Drivers};
pub use storage::{Disks, Storage};
pub use sweep::{FakeSweeper, Sweeper};
pub use synced::Synced;

/// How often a session sends a heartbeat; the first one at a random point of the first period.
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(2);
/// How often the inventory (disk health) is looked at again; it is sent again when it changed.
/// The second look comes at a random point of the first period.
pub const INVENTORY_EVERY: Duration = Duration::from_secs(30 * 60);
/// How often the host status (versions, last host update) is looked at again: a trial boot is
/// marked good about a minute after the agent starts, and the controller should show it soon
/// after. It is sent again only when it changed.
pub const HOST_EVERY: Duration = Duration::from_secs(60);
/// Storage steps that failed or wait are tried again this often, also without a change.
/// Instances waiting for their disks, or that failed to start, are looked at again as often.
pub const STORAGE_RETRY: Duration = Duration::from_secs(10);

/// The cluster's uid, which marks its pools: from the CA certificate (the first in `ca_pem`), the
/// same for every node and across restores.
pub fn cluster_uid(ca_pem: &[u8]) -> Result<Uuid, AgentError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let ca = CertificateDer::pem_slice_iter(ca_pem)
        .next()
        .ok_or_else(|| tls_err("no CA certificate"))?
        .map_err(tls_err)?;
    Ok(Uuid::new_v5(&Uuid::NAMESPACE_OID, ca.as_ref()))
}

/// Runs slow synchronous work (TPM operations) so the runtime can move other tasks, such as
/// heartbeats, to other workers meanwhile. Inline on a single-threaded runtime.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    if multi_thread() {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

fn multi_thread() -> bool {
    tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
}

/// Default TPM: the kernel's resource manager.
pub const DEFAULT_TPM_TCTI: &str = "device:/dev/tpmrm0";
/// Where the kernel exposes the firmware's TCG2 boot event log.
pub const BOOT_EVENT_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// The node's private key.
#[derive(Clone)]
pub enum NodeKey {
    /// PKCS#8 PEM, from a file (lower assurance).
    File(Vec<u8>),
    /// Held by the TPM; never leaves it.
    #[cfg(feature = "tpm")]
    Tpm(tpm::TpmKey),
    /// Held by the TPM, used through a helper process (this process never opens the TPM).
    #[cfg(feature = "tpm")]
    TpmHelper(std::sync::Arc<tpm_helper::TpmHelper>),
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeKey::File(_) => f.write_str("NodeKey::File(<redacted>)"),
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(k) => write!(f, "NodeKey::Tpm({k:?})"),
            #[cfg(feature = "tpm")]
            NodeKey::TpmHelper(k) => write!(f, "NodeKey::TpmHelper({k:?})"),
        }
    }
}

impl NodeKey {
    /// How the key is held, as recorded at enrollment.
    pub fn storage(&self) -> torngat_pki::KeyStorage {
        match self {
            NodeKey::File(_) => torngat_pki::KeyStorage::File,
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(_) | NodeKey::TpmHelper(_) => torngat_pki::KeyStorage::Tpm,
        }
    }

    /// A CSR (DER) for this key. Slow for TPM keys: call off the async runtime.
    pub fn csr(&self) -> Result<Vec<u8>, String> {
        match self {
            NodeKey::File(pem) => {
                let pem = std::str::from_utf8(pem).map_err(|e| e.to_string())?;
                let key = torngat_pki::ca::parse_node_key(pem).map_err(|e| e.to_string())?;
                torngat_pki::ca::node_csr(&key).map_err(|e| e.to_string())
            }
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(k) => k.csr().map_err(|e| e.to_string()),
            #[cfg(feature = "tpm")]
            NodeKey::TpmHelper(k) => k.csr().map_err(|e| e.to_string()),
        }
    }

    /// Its public key: DER SubjectPublicKeyInfo.
    pub fn spki(&self) -> Result<Vec<u8>, String> {
        use rcgen::PublicKeyData;
        match self {
            NodeKey::File(pem) => {
                let pem = std::str::from_utf8(pem).map_err(|e| e.to_string())?;
                let key = torngat_pki::ca::parse_node_key(pem).map_err(|e| e.to_string())?;
                Ok(key.subject_public_key_info())
            }
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(k) => Ok(k.subject_public_key_info()),
            #[cfg(feature = "tpm")]
            NodeKey::TpmHelper(k) => Ok(k.subject_public_key_info()),
        }
    }

    /// The key as rustls signs with it: as the node's client key, and as a member's peer key
    /// (`torngat_pki::PeerCert`). A TPM key signs in the TPM (slowly: call off the async runtime
    /// for a full handshake).
    pub fn tls_key(
        &self,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, AgentError> {
        match self {
            NodeKey::File(pem) => {
                use rustls::pki_types::PrivateKeyDer;
                use rustls::pki_types::pem::PemObject;
                let der = PrivateKeyDer::from_pem_slice(pem).map_err(tls_err)?;
                provider.key_provider.load_private_key(der).map_err(tls_err)
            }
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(k) => Ok(std::sync::Arc::new(tpm::TlsKey(std::sync::Arc::new(
                k.clone(),
            )))),
            #[cfg(feature = "tpm")]
            NodeKey::TpmHelper(k) => Ok(std::sync::Arc::new(tpm::TlsKey(k.clone()))),
        }
    }

    /// This node's proof of its boot over `nonce`: its attestation key's quote of PCR 7 and PCR
    /// 11, and its boot event log. Only a TPM key with the attestation key of its join has one.
    /// Slow (the TPM): call off the async runtime.
    pub fn prove_boot(&self, nonce: &[u8]) -> Result<BootQuote, String> {
        #[cfg(feature = "tpm")]
        let proof = |q: tpm::BootQuote, log: &std::path::Path| BootQuote {
            quote: q.quote,
            signature: q.signature,
            pcr7: q.pcr7.to_vec(),
            pcr11: q.pcr11.to_vec(),
            event_log: tpm::read_event_log(log),
            ak_public: q.ak_public,
        };
        match self {
            NodeKey::File(_) => {
                let _ = nonce;
                Err("the node key is in a file: there is no TPM to vouch for the boot".into())
            }
            #[cfg(feature = "tpm")]
            NodeKey::Tpm(k) => Ok(proof(
                k.quote(nonce).map_err(|e| e.to_string())?,
                k.event_log(),
            )),
            #[cfg(feature = "tpm")]
            // Read by this process, not the helper.
            NodeKey::TpmHelper(k) => Ok(proof(
                k.quote(nonce).map_err(|e| e.to_string())?,
                std::path::Path::new(BOOT_EVENT_LOG),
            )),
        }
    }
}

/// Where and how to reach the controller.
#[derive(Clone)]
pub struct AgentConfig {
    /// e.g. `https://10.0.0.1:7443`
    pub controller_url: String,
    /// Name the controller's certificate is issued for.
    pub controller_name: String,
    pub ca_pem: Vec<u8>,
    /// Node certificate chain (PEM).
    pub cert_pem: Vec<u8>,
    pub key: NodeKey,
    /// Where `cert_pem` is kept, if it can be replaced there (a renewed certificate): read again
    /// before each connection to the controller.
    pub cert_path: Option<std::path::PathBuf>,
    /// How long to wait before each connection attempt ([`backoff::Policy::AGENT`]).
    pub reconnect: backoff::Policy,
    /// Given what the leader tells this node of its membership of the store's Raft group
    /// (JSON of `torngat_api::node::MemberInstruction`, `None` for nothing), after each complete
    /// comparison and each change of a stream from the leader; never from a voter's stream. The
    /// agent does nothing else with it but choose no voter once told to join: the daemon acts on
    /// it.
    pub member: Option<MemberHook>,
    /// How the node follows the leader: where it keeps its list of controllers and its fence,
    /// and its own control endpoint. `None`: it dials `controller_url` alone and keeps nothing.
    pub follow: Option<controllers::Follow>,
}

/// What the agent hands the daemon of the node's membership ([`AgentConfig::member`]).
pub type MemberHook = std::sync::Arc<dyn Fn(Option<Vec<u8>>) + Send + Sync>;

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("controller_url", &self.controller_url)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("transport: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("rpc: {0}")]
    Rpc(#[from] tonic::Status),
    #[error("encoding: {0}")]
    Json(#[from] serde_json::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("sync: {0}")]
    Sync(#[from] sync::SyncError),
    /// The controller's control protocol numbers share none with this node's, or are not of
    /// their form: this node ends the session.
    #[error("{0}")]
    ControlProtocol(Mismatch),
}

impl AgentError {
    /// Why this node and the controller do not speak, for the control protocol: the controller
    /// refused it with its numbers ([`torngat_proto::protocol::refused_by`]), or the node refused
    /// the controller's numbers (its `Register` answer, or a `Start`). Anything else is not.
    /// `node`: the numbers the node spoke ([`speaks_of`]), named in a refusal by the controller.
    pub fn control_protocol(&self, node: Speaks) -> Option<Mismatch> {
        match self {
            AgentError::Rpc(s) => torngat_proto::protocol::refused_by(s)
                .map(|controller| Mismatch::Gap { node, controller }),
            AgentError::ControlProtocol(m)
            | AgentError::Sync(sync::SyncError::ControlProtocol(m)) => Some(*m),
            _ => None,
        }
    }
}

fn tls_err(e: impl std::fmt::Display) -> AgentError {
    AgentError::Tls(e.to_string())
}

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
fn round(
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

/// Why [`run`] or [`run_with`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// Its connection to the controller cannot be set up (bad local credentials): trying again
    /// cannot help.
    Setup,
    /// Whether the node runs its guest paths changed (new roles kept, or its last instance gone:
    /// [`roles`]): it is to be started again, with the parts that now says.
    Roles,
}

/// Runs the agent until it must stop ([`Stopped`]), reconnecting on errors after a wait of
/// [`AgentConfig::reconnect`]; the first connection waits too.
pub async fn run<R: Runtime, D: Drivers, C: Crypt>(
    cfg: AgentConfig,
    runtime: R,
    drivers: D,
    crypt: C,
) -> Stopped {
    run_with(
        cfg,
        runtime,
        drivers,
        crypt,
        import::QemuImg::default(),
        net::Off,
        None,
    )
    .await
}

/// [`run`], with `tool` for images, `network` for the node's networks and the ready marker at
/// `ready_file` (`None`: no marker; see [`ready`]). `runtime` and `network` are the node's guest
/// paths: `None` for both on a node that does not run them ([`roles`]). With
/// [`AgentConfig::follow`] it keeps the roles the controller sends, and returns
/// [`Stopped::Roles`] once whether the node is to run its guest paths ([`roles::guests`]) is not
/// whether `runtime` runs them.
pub async fn run_with<R: Runtime, D: Drivers, C: Crypt, T: import::ImageTool, N: net::Network>(
    cfg: AgentConfig,
    runtime: R,
    drivers: D,
    crypt: C,
    tool: T,
    network: N,
    ready_file: Option<std::path::PathBuf>,
) -> Stopped {
    let kept = Kept::new("/".into(), ready_file);
    run_kept(kept, cfg, runtime, drivers, crypt, tool, network).await
}

/// [`run_with`], keeping what lasts across its sessions in `kept`, a new one (tests: its sweeper,
/// [`Kept::with_sweeper`]).
pub async fn run_kept<R: Runtime, D: Drivers, C: Crypt, T: import::ImageTool, N: net::Network>(
    kept: Kept,
    mut cfg: AgentConfig,
    runtime: R,
    drivers: D,
    crypt: C,
    tool: T,
    mut network: N,
) -> Stopped {
    // Before anything else, so no early return leaves a marker of an earlier run: it says nothing
    // about this one.
    kept.clear_ready();
    let setup = Connector::new(&cfg).and_then(|c| Ok((c, cluster_uid(&cfg.ca_pem)?)));
    let (mut connector, cluster) = match setup {
        Ok(c) => c,
        Err(e) => {
            // Bad local credentials: retrying cannot help.
            tracing::error!(error = %e, "cannot set up the controller connection");
            return Stopped::Setup;
        }
    };
    let mut storage = Storage::new(drivers, crypt, cluster);
    let mut importer = import::Importer::new(tool);
    let mut waits = backoff::Backoff::new(cfg.reconnect);
    // What the node kept of its controllers and of its roles in an earlier run.
    if let Some(f) = &cfg.follow {
        kept.set_list(controllers::read_marked_but(&f.dir, f.loopback, f.but()));
        kept.0
            .synced
            .lock()
            .await
            .set_fence(controllers::read_fence(&f.dir));
        kept.load_roles(&f.dir);
    }
    if !runtime.guests() {
        tracing::info!(
            "this node has neither the compute role nor an instance: no QEMU runtime, no \
             instance network, no console"
        );
    }
    let mut out_of_reach = controllers::OutOfReach::default();
    // The leader that refused the last served session: dialed first in the next round, at once,
    // at most once per [`controllers::QUICK_SPACING`] (a flapping leader does not make every
    // node dial again at once, again and again); otherwise after the usual wait.
    let mut moved: Option<std::net::SocketAddr> = None;
    // How long the last session lasted after its first comparison.
    let mut held = None;
    let mut compare_again = false;
    // The certificate file as it was before the last attempt.
    let mut before = cert_stamp(&cfg);
    // The last round ended for the control protocol, and when that was last said.
    let mut protocol_refused = false;
    let mut said_refused: Option<std::time::Instant> = None;
    loop {
        // A moved leader or a new comparison the controller asked for: at once, at most once per
        // [`controllers::QUICK_SPACING`] for both together, and a voter's new stream at once in a
        // session (#144 7d); otherwise after the usual wait. A round refused for the control
        // protocol waits [`backoff::Policy::refused`] more.
        let wait = if kept.quick_at_once(
            controllers::asked(moved.is_some(), compare_again),
            std::time::Instant::now(),
        ) {
            Duration::ZERO
        } else {
            waits.next(held, backoff::spread_seed())
        };
        let wait = if std::mem::take(&mut protocol_refused) {
            cfg.reconnect.refused.saturating_add(wait)
        } else {
            wait
        };
        tracing::debug!(
            ?wait,
            cap = ?waits.drawn_under(),
            "connecting to the controller after a wait"
        );
        // A certificate replaced on disk is used from this connection on, and ends the wait early;
        // the current one stays if the new one is unusable.
        if let Some(next) = wait_for_attempt(&cfg, wait, before).await {
            match Connector::new(&next) {
                Ok(c) => {
                    connector = c;
                    cfg = next;
                    tracing::info!("node certificate reloaded");
                }
                Err(e) => tracing::warn!(error = %e, "the new node certificate cannot be used"),
            }
        }
        before = cert_stamp(&cfg);
        // One round: each candidate in turn, at once, until a session reaches its comparison.
        let loopback = cfg.follow.as_ref().is_some_and(|f| f.loopback);
        let mut round = round(&cfg, kept.last().as_deref(), &kept.list());
        if let Some(leader) = moved.take() {
            round.follow(leader);
        }
        let mut served = false;
        // A leader a refusal named, and why it gave no session when it was dialed after.
        let mut named: Option<(
            Option<torngat_api::Name>,
            std::net::SocketAddr,
            Option<String>,
        )> = None;
        while let Some(addr) = round.next() {
            let ended = session(
                &connector.at(&addr),
                &cfg,
                &runtime,
                &mut storage,
                &mut importer,
                &mut network,
                &kept,
            )
            .await;
            // What a step found can no longer be reported: the next session starts it again.
            importer.stop_all().await;
            if ended.roles_changed {
                return Stopped::Roles;
            }
            if ended.first_set.is_some() {
                served = true;
                held = ended.first_set.map(|t| t.elapsed());
                compare_again = ended.compare_again;
                moved = ended.refused;
                if let Err(e) = ended.result {
                    tracing::warn!(error = %e, controller = %addr, "controller session ended");
                }
                break;
            }
            // No number of the control protocol in common with this controller (or its numbers
            // not of their form): the round ends here, and the next waits longer. Nothing the node
            // runs or keeps is touched.
            if let Some(m) = ended
                .result
                .as_ref()
                .err()
                .and_then(|e| e.control_protocol(speaks_of(&cfg)))
            {
                protocol_refused = true;
                if controllers::spaced(
                    &mut said_refused,
                    std::time::Instant::now(),
                    controllers::SAY_EVERY,
                ) {
                    say_refused(&m, &addr);
                }
                break;
            }
            let status = match &ended.result {
                Err(AgentError::Rpc(s)) => Some(s),
                _ => None,
            };
            let next = round.after_session(
                &addr,
                status,
                loopback,
                std::time::Instant::now(),
                backoff::spread_seed(),
            );
            match next {
                // The leader a hint named cannot serve yet (just after it took over): dialed again
                // within its retry hint, before the other candidates (the old leader among them).
                controllers::AfterSession::Again(wait) => {
                    tracing::info!(controller = %addr, ?wait,
                        "the leader a hint named cannot serve yet: it is dialed again");
                    tokio::time::sleep(wait).await;
                    continue;
                }
                controllers::AfterSession::Refused {
                    refusal: r,
                    followed,
                } => {
                    tracing::debug!(controller = %addr, leader = ?r.leader, address = ?r.address,
                        "this controller does not lead");
                    if followed && let Some(a) = r.address {
                        named = Some((r.leader, a, None));
                    }
                }
                controllers::AfterSession::Next => {
                    if let Some(n) = named.as_mut()
                        && n.1.to_string() == addr
                    {
                        n.2 = Some(match &ended.result {
                            Err(AgentError::Transport(e)) => {
                                format!("cannot be reached from this node ({e})")
                            }
                            Err(e) => format!("was reached, but gave this node no session ({e})"),
                            Ok(()) => {
                                "was reached, but ended the session before its comparison".into()
                            }
                        });
                    }
                    if let Err(e) = ended.result {
                        tracing::info!(error = %e, controller = %addr,
                            "no session with this controller: the next one is tried");
                    }
                }
            }
        }
        if !served {
            held = None;
            compare_again = false;
            if let Some((node, address, Some(why))) = &named
                && out_of_reach.due(std::time::Instant::now())
            {
                tracing::warn!(leader = ?node, %address,
                    "the leader the other controllers name {why}: this node is not served until \
                     it gets a session there (its port 7443)");
            }
        }
    }
}

/// Says why the node is not served for the control protocol, by the controller at `addr`: the
/// numbers of both sides only.
fn say_refused(m: &Mismatch, addr: &str) {
    match m {
        Mismatch::Gap { .. } if m.node_is_older() => tracing::error!(controller = %addr,
            refused = %m, "control protocol refused: this node is not served until it is updated; \
             what it runs keeps running"),
        Mismatch::Gap { .. } => tracing::error!(controller = %addr, refused = %m,
            "control protocol refused: this node is not served until this controller is updated; \
             what it runs keeps running"),
        Mismatch::Form(_) => tracing::error!(controller = %addr, refused = %m,
            "control protocol refused: this controller's numbers are not of their form; this \
             node is not served by it; what it runs keeps running"),
    }
}

/// How often [`wait_for_attempt`] looks at the certificate file's metadata.
const CERT_POLL: Duration = Duration::from_secs(1);

/// Waits `wait` before a connection attempt, then gives `cfg` with the certificate on disk if it
/// is a new one this node can use ([`renewed_cert`]). The wait ends early when the file has
/// changed since `before` (its [`stamp`] before the last attempt) into such a certificate
/// (`torngatd renew`, a renewal token): at once for a change made during that attempt, within
/// [`CERT_POLL`] for one made during the wait. A node whose certificate expired, and whose waits
/// grew meanwhile, so comes back at once.
///
/// The file is only read when its metadata changed since the last look, and a change ends the wait
/// only if the file then holds a usable certificate other than the one in use, which the caller
/// then uses. So each change wakes at most once: the same certificate written again, an older or
/// unusable one, or a file going back and forth (a usable one must expire later than the one in
/// use) let the wait run its course. A file read during the wait is not read again at its end
/// unless it changed again, so it costs at most one warning a change. Writers replace the file by
/// rename ([`replace_certificate`], [`replace_private`]), so it is never seen half-written; one
/// that was would be unusable, and its completion another change.
async fn wait_for_attempt(
    cfg: &AgentConfig,
    wait: Duration,
    before: Option<Stamp>,
) -> Option<AgentConfig> {
    wait_reading(cfg.cert_path.as_deref(), wait, before, || renewed_cert(cfg)).await
}

/// [`wait_for_attempt`], with `read` to read the file at `path` (each read warns at most once
/// when the file cannot be used).
async fn wait_reading<T>(
    path: Option<&std::path::Path>,
    wait: Duration,
    before: Option<Stamp>,
    mut read: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = tokio::time::Instant::now() + wait;
    let Some(path) = path else {
        tokio::time::sleep_until(deadline).await;
        return None;
    };
    let mut seen = before;
    // Whether the file, as `seen`, was read during this wait.
    let mut was_read = false;
    loop {
        let current = stamp(path);
        if current != seen {
            seen = current;
            was_read = true;
            if let Some(next) = read() {
                tracing::info!("new node certificate on disk: connecting now");
                return Some(next);
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep_until(deadline.min(now + CERT_POLL)).await;
    }
    if was_read { None } else { read() }
}

/// What tells that a file changed without reading it: its device and inode (a rename gives a new
/// one), size and modification time.
type Stamp = (u64, u64, u64, i64, i64);

/// The [`Stamp`] of `path`; `None` if it cannot be read.
fn stamp(path: &std::path::Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

/// The [`Stamp`] of `cfg`'s certificate file, if it has one.
fn cert_stamp(cfg: &AgentConfig) -> Option<Stamp> {
    cfg.cert_path.as_deref().and_then(stamp)
}

/// `cfg` with the certificate in `cfg.cert_path`, if that is another one than `cfg.cert_pem` and
/// one this node can use: for its key and its name.
fn renewed_cert(cfg: &AgentConfig) -> Option<AgentConfig> {
    from_disk(cfg, &cfg.cert_pem).map(|pem| AgentConfig {
        cert_pem: pem,
        ..cfg.clone()
    })
}

/// The certificate in `cfg.cert_path`, if it is another one than `current` and one this node can
/// use instead ([`usable`]); why not, when it cannot.
fn on_disk(cfg: &AgentConfig, current: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(path) = cfg.cert_path.as_ref() else {
        return Ok(None);
    };
    let pem = read_bounded(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if pem == current {
        return Ok(None);
    }
    usable(cfg, current, &pem, time::OffsetDateTime::now_utc())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(pem))
}

/// The largest certificate file read: a chain of a few certificates is a few KiB.
const MAX_CERT_FILE: u64 = 64 * 1024;

/// The contents of the certificate file `path`, refused if larger than [`MAX_CERT_FILE`] (read no
/// further than that).
fn read_bounded(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut data = vec![];
    std::fs::File::open(path)?
        .take(MAX_CERT_FILE + 1)
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_CERT_FILE {
        return Err(std::io::Error::other(format!(
            "larger than {MAX_CERT_FILE} bytes"
        )));
    }
    Ok(data)
}

/// [`on_disk`], with a warning when the file cannot be used.
fn from_disk(cfg: &AgentConfig, current: &[u8]) -> Option<Vec<u8>> {
    on_disk(cfg, current)
        .map_err(|e| {
            tracing::warn!(error = %e,
                "the node certificate on disk is not usable: the current one stays in use");
        })
        .ok()
        .flatten()
}

/// When the certificate this node holds expires: the one on disk if it would be used, otherwise
/// the one in use. Reported to the controller (`held_certificate_expire_time`). Quiet: it runs at
/// each inventory look, and a file that cannot be used is warned about when it is read to be used.
fn held_expiry(cfg: &AgentConfig) -> Option<time::OffsetDateTime> {
    let pem = on_disk(cfg, &cfg.cert_pem)
        .ok()
        .flatten()
        .unwrap_or_else(|| cfg.cert_pem.clone());
    Some(validity_of(&pem)?.not_after)
}

/// The first certificate (DER) in `pem`.
fn first_cert(pem: &[u8]) -> Option<Vec<u8>> {
    torngat_pki::pem_certs(pem).ok()?.into_iter().next()
}

/// The validity of the first certificate in `pem`.
fn validity_of(pem: &[u8]) -> Option<torngat_pki::Validity> {
    torngat_pki::Validity::of(&first_cert(pem)?).ok()
}

/// Whether `pem` holds a certificate (first) this node can use instead of `current`: for `cfg`'s
/// key, with the name of `current`, signed by its CA (`cfg.ca_pem`), valid at `now` and expiring
/// later than `current` (never an older or expired one). For a certificate read from disk and for
/// one the controller renewed alike.
fn usable(
    cfg: &AgentConfig,
    current: &[u8],
    pem: &[u8],
    now: time::OffsetDateTime,
) -> Result<(), String> {
    let first = |pem: &[u8]| first_cert(pem).ok_or("no certificate");
    let new = first(pem)?;
    let current = first(current)?;
    let ca = first(&cfg.ca_pem)?;
    let spki = torngat_pki::spki_sha256(&new).map_err(|e| e.to_string())?;
    if !torngat_pki::digest_eq(&spki, &torngat_pki::hex_sha256(&cfg.key.spki()?)) {
        return Err("it is for another key".into());
    }
    let name = |c: &[u8]| torngat_pki::subject(c).map_err(|e| e.to_string());
    if name(&new)? != name(&current)? {
        return Err("it is for another node".into());
    }
    if !torngat_pki::issued_by(&new, &ca) {
        return Err("it is not signed by the cluster CA".into());
    }
    let validity = |c: &[u8]| torngat_pki::Validity::of(c).map_err(|e| e.to_string());
    let v = validity(&new)?;
    if !v.contains(now) {
        return Err("it is expired or not valid yet".into());
    }
    if v.not_after <= validity(&current)?.not_after {
        return Err("it expires no later than the current one".into());
    }
    Ok(())
}

/// Takes `pem`, a certificate chain the node's controller program had the controller sign for
/// this node (#144 step 1, S1-6: its renewer, through the local socket), into `path` (the node
/// certificate's file): `Ok(false)` when it expires no later than the one held there (a renewal
/// done twice, or one cut short), else only when [`usable`] holds (this node's key, its name,
/// signed by its CA, valid now), then written as [`replace_certificate`] does. `Err`: why it is
/// refused. The agent's own connections read it from the file before each one.
pub fn take_node_certificate(
    cfg: &AgentConfig,
    path: &std::path::Path,
    pem: &[u8],
) -> Result<bool, String> {
    let current = match std::fs::read(path) {
        Ok(held) => held,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => cfg.cert_pem.clone(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let expiry = |p: &[u8]| validity_of(p).map(|v| v.not_after);
    let new = expiry(pem).ok_or("no certificate")?;
    if expiry(&current).is_some_and(|held| new <= held) {
        return Ok(false);
    }
    usable(cfg, &current, pem, time::OffsetDateTime::now_utc())?;
    replace_certificate(path, pem).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes a 0600 file, replacing any previous one atomically (`<name>.tmp`, then a rename) and
/// durably (the directory is synced after the rename).
pub fn replace_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let _writing = writing();
    write_replacing(path, data, &shared_tmp(path)?)
}

/// Held by every [`replace_private`] and [`replace_certificate`] while it writes: two writers of
/// one file in this process (on the controller's machine, the agent and the controller's renewer
/// both write `node.pem`) would otherwise share its temp file, and one could rename the other's
/// half-written file into place. Writes are small: certificates, keys and markers now and then,
/// the list of controllers and the roles when they change, the sync fence at most once a second;
/// those of the session run through [`blocking`], so that a held lock or a slow disk does not
/// hold the other tasks of the runtime's worker.
static WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn writing() -> std::sync::MutexGuard<'static, ()> {
    WRITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Writes `pem` (a certificate chain) to `path` as [`replace_private`] does, unless the file
/// already holds a certificate that expires as late or later: a later writer never puts back an
/// older certificate. Whether it wrote it.
pub fn replace_certificate(path: &std::path::Path, pem: &[u8]) -> std::io::Result<bool> {
    replace_certificate_with(path, pem, &shared_tmp(path)?)
}

/// [`replace_certificate`] through a temp file of this process's own (`<name>.<pid>.tmp`): for a
/// program other than the running `torngatd` (`torngatd renew`), whose writes the in-process lock
/// does not serialize, so that the two never share a temp file. Such temp files left by a process
/// that is gone are removed first.
pub fn replace_certificate_apart(path: &std::path::Path, pem: &[u8]) -> std::io::Result<bool> {
    let name = file_name(path)?;
    remove_stale_tmps(path, &name);
    let tmp = path.with_file_name(format!("{name}.{}.tmp", std::process::id()));
    replace_certificate_with(path, pem, &tmp)
}

fn file_name(path: &std::path::Path) -> std::io::Result<String> {
    Ok(path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?
        .to_string_lossy()
        .into_owned())
}

/// The temp file of the writers of the running process: `<name>.tmp`.
fn shared_tmp(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    Ok(path.with_file_name(format!("{}.tmp", file_name(path)?)))
}

/// Removes `<name>.<pid>.tmp` next to `path` for every process `<pid>` that no longer runs.
fn remove_stale_tmps(path: &std::path::Path, name: &str) {
    let Some(entries) = path.parent().and_then(|d| std::fs::read_dir(d).ok()) else {
        return;
    };
    for e in entries.flatten() {
        let file = e.file_name();
        let Some(pid) = file
            .to_str()
            .and_then(|f| f.strip_prefix(name))
            .and_then(|f| f.strip_prefix('.'))
            .and_then(|f| f.strip_suffix(".tmp"))
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if !std::path::Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn replace_certificate_with(
    path: &std::path::Path,
    pem: &[u8],
    tmp: &std::path::Path,
) -> std::io::Result<bool> {
    let _writing = writing();
    let not_after = |pem: &[u8]| validity_of(pem).map(|v| v.not_after);
    let new = not_after(pem).ok_or_else(|| std::io::Error::other("not a certificate"))?;
    let kept = std::fs::read(path)
        .ok()
        .and_then(|old| not_after(&old))
        .is_some_and(|old| old >= new);
    if kept {
        return Ok(false);
    }
    write_replacing(path, pem, tmp)?;
    Ok(true)
}

/// The write of [`replace_private`], under its lock, through `tmp`.
fn write_replacing(
    path: &std::path::Path,
    data: &[u8],
    tmp: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)?;
    // A failed write leaves no temp file behind (key material, in some callers).
    let written = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// First wait after a failed renewal; it doubles up to [`RENEW_RETRY_MAX`].
pub const RENEW_RETRY_MIN: Duration = Duration::from_secs(60);
pub const RENEW_RETRY_MAX: Duration = Duration::from_secs(3600);

/// The wait after a failed renewal that follows `retry`.
fn next_retry(retry: Duration) -> Duration {
    (retry * 2).min(RENEW_RETRY_MAX)
}

/// How long from `now` until a certificate valid for `v` is due for renewal (zero once due), at
/// most an hour, so that a clock that jumps is noticed.
fn renewal_wait(v: &torngat_pki::Validity, now: time::OffsetDateTime) -> Duration {
    Duration::try_from(v.renew_time() - now)
        .unwrap_or(Duration::ZERO)
        .min(Duration::from_secs(3600))
}

/// Asks the controller for a new certificate over `client` and keeps it in `path` once it is
/// checked. The certificate in use is not touched: the next connection uses the new one. `None`
/// if the file already held a later one (written meanwhile by the controller's renewer).
async fn renew_once(
    client: &mut ControlClient<Channel>,
    cfg: &AgentConfig,
    current: &[u8],
    path: &std::path::Path,
) -> Result<Option<Vec<u8>>, String> {
    // Slow for a TPM key.
    let csr = blocking(|| cfg.key.csr())?;
    let chain = client
        .renew_certificate(RenewCertificateRequest {
            api_version: API_VERSION.into(),
            csr_der: csr,
        })
        .await
        .map_err(|s| format!("refused: {}", s.message()))?
        .into_inner()
        .cert_chain_pem
        .into_bytes();
    usable(cfg, current, &chain, time::OffsetDateTime::now_utc())
        .map_err(|e| format!("unusable answer: {e}"))?;
    let written =
        replace_certificate(path, &chain).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(written.then_some(chain))
}

/// How long to wait after a renewal, the new certificate being valid for `v`: until it is due,
/// and at least [`RENEW_RETRY_MIN`], so that a node whose clock runs ahead of the controller's does
/// not ask again at once.
fn wait_after_renewal(v: &torngat_pki::Validity, now: time::OffsetDateTime) -> Duration {
    renewal_wait(v, now).max(RENEW_RETRY_MIN)
}

/// Renews the node's certificate over `client` once two thirds of its lifetime have passed, for
/// as long as the session lasts. Failures leave the current certificate in use and are tried
/// again after [`RENEW_RETRY_MIN`], doubling up to [`RENEW_RETRY_MAX`]. Nothing to do without a
/// `cert_path` to keep it in.
async fn keep_certificate_renewed(mut client: ControlClient<Channel>, cfg: AgentConfig) {
    let Some(path) = cfg.cert_path.clone() else {
        return;
    };
    let mut current = cfg.cert_pem.clone();
    let mut retry = RENEW_RETRY_MIN;
    loop {
        let Some(validity) = validity_of(&current) else {
            tracing::error!("the node certificate in use cannot be read: not renewed");
            return;
        };
        let wait = renewal_wait(&validity, time::OffsetDateTime::now_utc());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
            continue;
        }
        // Renewed meanwhile by another way (on the controller's machine, at its start or hourly).
        if let Some(pem) = from_disk(&cfg, &current) {
            current = pem;
            continue;
        }
        match renew_once(&mut client, &cfg, &current, &path).await {
            Ok(written) => {
                match written {
                    Some(chain) => {
                        current = chain;
                        tracing::info!(
                            "node certificate renewed: used from the next connection on"
                        );
                    }
                    // A later one is on disk: taken from there.
                    None => {
                        if let Some(pem) = from_disk(&cfg, &current) {
                            current = pem;
                        }
                    }
                }
                retry = RENEW_RETRY_MIN;
                if let Some(v) = validity_of(&current) {
                    tokio::time::sleep(wait_after_renewal(&v, time::OffsetDateTime::now_utc()))
                        .await;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in = ?retry,
                    "cannot renew the node certificate: the current one stays in use");
                tokio::time::sleep(retry).await;
                retry = next_retry(retry);
            }
        }
    }
}

/// What the agent last told the controller about an instance (phase, generation, message), to
/// avoid repeating itself.
type Reported = BTreeMap<Uuid, (String, u64, String)>;

/// The instances the last pass left running, or waiting to be started again ([`reconcile`]).
type Runs = BTreeMap<Uuid, Run>;

#[derive(Debug, Clone, Copy)]
pub struct Run {
    /// When this agent started it, or found it running.
    since: tokio::time::Instant,
    /// How long after `since` it is not started again if it ends. Doubled at each end that is
    /// soon after a start ([`backoff::after_failure`]).
    hold: Duration,
    /// It was started because its process had ended.
    again: bool,
}

impl Run {
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            hold: backoff::after_failure(None),
            again: false,
        }
    }

    fn held(&self) -> bool {
        self.since.elapsed() < self.hold
    }

    /// Its next run, which starts now because this one ended.
    fn next(&self) -> Self {
        let soon = self.since.elapsed() < self.hold + backoff::FAILED_MAX;
        Self {
            hold: backoff::after_failure(soon.then_some(self.hold)),
            again: true,
            ..Self::new()
        }
    }
}

/// Whether the process of one of `runs` ended since the last pass (#701): one look at what runs. A
/// list that failed tells nothing.
async fn one_ended(runtime: &impl Runtime, runs: &Runs) -> bool {
    if runs.is_empty() {
        return false;
    }
    let up = runtime.running().await;
    runtime.unlisted_for().is_none() && runs.keys().any(|u| !up.contains(u))
}

/// What is said of `inst`, which is to run, while the node cannot tell what runs
/// ([`Runtime::unlisted_for`]): nothing at first; after [`runtime::UNLISTED_LONG`] the phase and the
/// generation last known, told by the caller with [`runtime::UNLISTED`]. They are what the node said
/// last (`last`), else what the instance's record holds. Nothing if that is `stopped`: only a stop
/// that succeeded says so.
fn last_known<'a>(
    inst: &Instance,
    last: Option<&'a (String, u64, String)>,
    unlisted: Duration,
) -> Option<(&'a str, u64)> {
    if unlisted < runtime::UNLISTED_LONG {
        return None;
    }
    if let Some((phase, generation, _)) = last {
        return (phase != "stopped").then_some((phase, *generation));
    }
    let phase = match inst.status.phase {
        InstancePhase::Stopped => return None,
        InstancePhase::Running => "running",
        InstancePhase::Stopping => "stopping",
        InstancePhase::Failed => "failed",
        // Not reported yet: it waits to be started.
        InstancePhase::Pending
        | InstancePhase::Scheduled
        | InstancePhase::Starting
        | InstancePhase::Deleting => "starting",
    };
    Some((phase, inst.status.observed_generation))
}

/// A task that ends with what holds it (the session, or the agent's run), however that ends.
#[derive(Debug)]
struct Aborting(tokio::task::JoinHandle<()>);

impl Drop for Aborting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The least time between two writes of the fence for changes (a comparison writes it at once),
/// and the most a change waits to be written: a node that stops may lose the fence's last second.
const FENCE_EVERY: Duration = Duration::from_secs(1);

/// How long the very first session of the agent waits for the host status before it registers
/// without it (the image's programs answer in milliseconds; each may take up to 10 seconds when
/// something is wrong). Later sessions register with the host status last reported, at once.
const FIRST_HOST_WAIT: Duration = Duration::from_secs(5);

/// What the agent keeps across its sessions, shared with each session's refresh. Cloning shares
/// it.
#[derive(Debug, Clone)]
pub struct Kept(std::sync::Arc<KeptState>);

#[derive(Debug)]
struct KeptState {
    /// What the node's disks last said: a disk asleep at reconnect keeps it.
    disks: std::sync::Mutex<Vec<torngat_api::node::Device>>,
    /// What the host status reader remembers (`host::Memory`).
    host: std::sync::Mutex<host::Memory>,
    /// The host status last reported to a controller (`Some(None)`: reported without one);
    /// `None` until the first report.
    reported_host: std::sync::Mutex<Option<Option<torngat_api::node::HostStatus>>>,
    /// Where the host status is read: `/`, or a made-up tree in tests.
    host_root: std::path::PathBuf,
    /// Where the disks are read ([`disks::collect`]): `/`, or a made-up tree in tests.
    disk_root: std::path::PathBuf,
    /// Looks the refresh finished (each: the host status, and the full inventory when due).
    looks: std::sync::atomic::AtomicU64,
    /// The ready marker ([`ready`]), written at the first completed comparison of this run of the
    /// daemon; `None`: none is kept.
    ready: Option<std::path::PathBuf>,
    /// The marker was written in this run: later comparisons do not write it again.
    ready_written: std::sync::atomic::AtomicBool,
    /// What the node holds from the controller. Held by the one session that runs.
    synced: tokio::sync::Mutex<Synced>,
    /// The `Sync` streams this run of the agent opened, counted across its sessions: a view
    /// ([`View::stream`]) says from which it comes.
    streams: std::sync::atomic::AtomicU64,
    /// What the node keeps of its controllers ([`controllers`]).
    controllers: std::sync::Mutex<Followed>,
    /// What the node keeps of its roles ([`roles`]).
    roles: std::sync::Mutex<KeptRoles>,
    /// The operator's suspensions, as the node was last told them ([`holds`]).
    holds: std::sync::Mutex<holds::Holds>,
    /// Whose ports the switch may hold ([`Ports`]).
    ports: std::sync::Mutex<Ports>,
    /// Its instances that run: one whose process ended is started again and says so, also when it
    /// ended between two sessions. Held by the worker of the one session that runs.
    runs: tokio::sync::Mutex<Runs>,
    /// The forced sweeps of its guests, for a removal of `compute` ([`sweep`]): a task of this
    /// run of the agent, whatever its sessions do.
    sweeps: sweep::Sweeps,
}

/// The instances whose ports the switch may hold, across sessions: each that ran since the last
/// pass of the datapath that was done, and whether it still runs. One that ends leaves its ports'
/// records to that pass: until then no other starts with their names ([`reconcile`]).
type Ports = BTreeMap<Uuid, bool>;

/// What the node keeps of its roles across sessions.
#[derive(Debug, Default)]
struct KeptRoles {
    /// The roles' JSON last looked at (taken or not), so that each one is looked at once.
    seen: Option<Vec<u8>>,
    /// The roles on disk, as read when the agent started or written since.
    on_disk: roles::OnDisk,
    /// Why the node runs its guest paths or not, as last found: each change is logged once.
    guests: Option<roles::Guests>,
    /// A controller that sends no roles was warned about.
    none_sent: bool,
    /// The last roles taken that could not be written (a full or read-only disk), until roles
    /// are written or match those on disk.
    unkept: Option<torngat_api::node::NodeRoles>,
    /// What [`Kept::must_restart`] last found besides [`Self::guests`]: how many instances the
    /// node keeps state of (`None`: it cannot tell), and whether the agent runs its guest paths.
    found: Option<(Option<usize>, bool)>,
    /// The instance network's tables could not be emptied for a restart that drops the guest
    /// paths ([`left`]); cleared once no such restart waits.
    tables: bool,
}

impl KeptRoles {
    /// The node starts no instance ([`Kept::holds_starts`]), from why it runs its guest paths as
    /// last found: only its instances keep them and it was told roles (kept on disk, a file there
    /// it cannot use, or roles without `compute` it could not write); `compute` on disk keeps
    /// them but it was told roles without it that it could not write. Roles that could not be
    /// written never decide the guest paths: the agent started again would no longer have them,
    /// and would be started again, and again.
    fn holds(&self) -> bool {
        let unkept_without = self.unkept.as_ref().is_some_and(|r| !r.compute());
        match self.guests {
            Some(roles::Guests::Held(_)) => self.on_disk != roles::OnDisk::Absent || unkept_without,
            // Roles kept since without `compute` hold the starts at once, before the worker
            // decides the guest paths again ([`Kept::must_restart`]).
            Some(roles::Guests::Compute) => {
                unkept_without
                    || (self.on_disk != roles::OnDisk::Absent
                        && !self
                            .on_disk
                            .roles()
                            .is_some_and(torngat_api::node::NodeRoles::compute))
            }
            Some(roles::Guests::Off) | None => false,
        }
    }
}

/// What the node keeps of its controllers across sessions.
#[derive(Debug, Default)]
struct Followed {
    /// Its list, checked, with each entry's mark (a voter that serves streams, #144 7d).
    list: Vec<controllers::Listed>,
    /// The list's JSON last looked at (taken or not), so that each one is looked at once.
    seen: Option<Vec<u8>>,
    /// The controller of its last complete comparison: always the leader's session's, never a
    /// voter that served the stream.
    last: Option<String>,
    /// The fence last written, and when.
    fence: Option<(controllers::Fence, std::time::Instant)>,
    /// When it last opened a session or a stream at once, whatever the reason (Q152 a, Q173 a).
    quick: controllers::QuickWait,
    /// The voters that gave it no stream lately.
    held: controllers::HoldBack,
    /// When a voter that gave it no stream was last said.
    said_no_stream: Option<std::time::Instant>,
    /// The leader told it, in a comparison or change of a stream from the leader since the agent
    /// started (the daemon started, or the agent ran again for a change of its guest paths), to
    /// join the store as a member ([`controllers::told_to_join`]).
    told: bool,
}

impl Default for Kept {
    fn default() -> Self {
        Self::new("/".into(), None)
    }
}

impl Kept {
    /// Reads the host status under `root` instead of `/` (tests).
    pub fn with_host_root(host_root: std::path::PathBuf) -> Self {
        Self::new(host_root, None)
    }

    /// Like [`Kept::with_host_root`], keeping the ready marker at `ready` (tests).
    pub fn with_ready_file(host_root: std::path::PathBuf, ready: std::path::PathBuf) -> Self {
        Self::new(host_root, Some(ready))
    }

    /// Like [`Kept::default`], sweeping a node's guests with `sweeper` instead of systemd
    /// ([`sweep`]; tests).
    pub fn with_sweeper(sweeper: std::sync::Arc<dyn Sweeper>) -> Self {
        Self::with("/".into(), "/".into(), None, sweeper)
    }

    /// Like [`Kept::with_host_root`], sweeping a node's guests with `sweeper` (tests).
    pub fn with_host_root_and_sweeper(
        host_root: std::path::PathBuf,
        sweeper: std::sync::Arc<dyn Sweeper>,
    ) -> Self {
        Self::with(host_root, "/".into(), None, sweeper)
    }

    /// Like [`Kept::default`], reading the disks under `disk_root` instead of `/` (tests).
    pub fn with_disk_root(disk_root: std::path::PathBuf) -> Self {
        Self::with(
            "/".into(),
            disk_root,
            None,
            std::sync::Arc::new(qemu::SystemdSweep::default()),
        )
    }

    fn new(host_root: std::path::PathBuf, ready: Option<std::path::PathBuf>) -> Self {
        Self::with(
            host_root,
            "/".into(),
            ready,
            std::sync::Arc::new(qemu::SystemdSweep::default()),
        )
    }

    fn with(
        host_root: std::path::PathBuf,
        disk_root: std::path::PathBuf,
        ready: Option<std::path::PathBuf>,
        sweeper: std::sync::Arc<dyn Sweeper>,
    ) -> Self {
        Self(std::sync::Arc::new(KeptState {
            disks: Default::default(),
            host: Default::default(),
            reported_host: Default::default(),
            host_root,
            disk_root,
            looks: Default::default(),
            ready,
            ready_written: Default::default(),
            synced: Default::default(),
            streams: Default::default(),
            controllers: Default::default(),
            roles: Default::default(),
            holds: Default::default(),
            ports: Default::default(),
            runs: Default::default(),
            sweeps: sweep::Sweeps::new(sweeper),
        }))
    }

    /// The number of a stream just opened: new in this run of the agent.
    fn stream_opened(&self) -> u64 {
        self.0
            .streams
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    /// The operator's suspensions, as the node was last told them.
    fn holds(&self) -> std::sync::MutexGuard<'_, holds::Holds> {
        self.0
            .holds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn roles(&self) -> std::sync::MutexGuard<'_, KeptRoles> {
        self.0
            .roles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes the roles `json` the controller sent after a complete comparison (each value sent
    /// looked at once), if they pass their checks: written to the node's data directory
    /// ([`blocking`]) when they differ from those kept there. Roles that fail their checks are
    /// logged once and change nothing; roles that cannot be written are logged, tried again with
    /// the next message, and meanwhile kept aside: without `compute` they hold the node's starts
    /// ([`KeptRoles::holds`]), and they never decide its guest paths. `None` (none sent) keeps the
    /// roles it has; with
    /// none kept either, the controller is of an earlier release (warned once). Roles kept that
    /// carry a removal of `compute` forced, after roles that did not, begin a sweep of the
    /// node's guests ([`sweep`]), which runs beside the session: this never waits for it.
    fn take_roles(&self, follow: &controllers::Follow, json: Option<&[u8]>) {
        // Only roles on disk that changed are followed (at the handler's rate otherwise).
        if self.take(follow, json) {
            self.roles_kept();
        }
    }

    /// [`Self::take_roles`], but for what follows the roles kept: whether new roles were written.
    fn take(&self, follow: &controllers::Follow, json: Option<&[u8]>) -> bool {
        let mut kept = self.roles();
        let Some(json) = json else {
            if kept.on_disk.roles().is_none() && !kept.none_sent {
                kept.none_sent = true;
                tracing::warn!(
                    "this controller sends no roles: update the controllers (the node keeps no \
                     role, so it runs no guest path unless it still has instances)"
                );
            }
            return false;
        };
        if kept.seen.as_deref() == Some(json) {
            return false;
        }
        let mut written = false;
        match roles::take(json) {
            Ok(taken) if kept.on_disk.roles() != Some(&taken) => {
                if let Err(e) = blocking(|| roles::write(&follow.dir, &taken)) {
                    tracing::error!(error = %e, "the node's roles sent cannot be kept: tried again");
                    kept.unkept = Some(taken);
                    return false;
                }
                tracing::info!(roles = ?taken.roles, "the node's roles are kept");
                kept.on_disk = roles::OnDisk::Roles(taken);
                kept.unkept = None;
                written = true;
            }
            Ok(_) => kept.unkept = None,
            Err(e) => tracing::error!(error = %e, "the node's roles sent are not taken"),
        }
        kept.seen = Some(json.to_vec());
        written
    }

    /// Whether the agent must start again: whether the node is to run its guest paths, by the
    /// roles it keeps and the instances `runtime` keeps state of ([`roles::guests`]), is not
    /// whether it does (`runtime`). Decided from that state each time, so a restart is asked
    /// for until it happens. A change of why it runs them is logged once.
    fn must_restart<R: Runtime>(&self, runtime: &R) -> bool {
        let instances = blocking(|| runtime.instances_kept());
        let mut kept = self.roles();
        let now = roles::guests(kept.on_disk.roles(), &instances);
        let changed = kept.guests.replace(now) != Some(now);
        if changed {
            match (now, &instances) {
                (roles::Guests::Held(Some(n)), _) => tracing::warn!(
                    instances = n,
                    "compute removed but {n} instances remain: kept until they are removed"
                ),
                (roles::Guests::Held(None), Err(e)) => tracing::error!(error = %e,
                    "cannot tell whether the node has instances: its guest paths are kept"),
                _ => {}
            }
        }
        let restart = now.run() != runtime.guests();
        let found = Some((instances.as_ref().ok().copied(), runtime.guests()));
        // No restart waits: no table waits to be emptied for one.
        let tables = kept.tables && restart;
        if changed || kept.found != found || kept.tables != tables {
            (kept.found, kept.tables) = (found, tables);
            self.0.sweeps.note_changed();
        }
        // Once per change: asked again at each pass while the restart waits (`left`).
        if restart && changed {
            tracing::warn!(
                guests = now.run(),
                "whether the node runs its guest paths changed: the agent starts again \
                 (instances are not stopped)"
            );
        }
        restart
    }

    /// Reads the roles kept in `dir`, as the agent starts: roles that carry a removal of
    /// `compute` forced begin a sweep of the node's guests before anything is reported of it.
    fn load_roles(&self, dir: &std::path::Path) {
        self.roles().on_disk = roles::load(dir);
        self.roles_kept();
    }

    /// What follows the roles kept: the sweeps follow the removal of `compute` they carry forced
    /// ([`sweep`]), and the node's compute report is sent again if it changed.
    fn roles_kept(&self) {
        let forced = self
            .roles()
            .on_disk
            .roles()
            .and_then(torngat_api::node::NodeRoles::compute_forced);
        self.0.sweeps.note(forced);
        self.0.sweeps.note_changed();
    }

    /// What the node reports of its compute side (`status.compute`): `None` until
    /// [`Self::must_restart`] first decided whether it runs its guest paths (and on an agent that
    /// keeps no roles). Its state, the removal of `compute` and its sweeps ([`sweep`]) from one
    /// read of the roles kept on disk (`active` with them holding `compute`, else `held` while
    /// the agent runs its guest paths or instances remain as last found, else `off`), so that the
    /// report is whole between new roles and the next decision; and what is unfinished, the
    /// first of: a sweep that left processes in the VM slice (`units`), instances it cannot count
    /// (`state`), tables it cannot empty (`tables`). While `active`, the error `no_acceleration`
    /// when the host under its root has no hardware acceleration ([`inventory::accelerated`], #167
    /// PR 6): the controller then places nothing new on the node. Checked as the controller checks
    /// it: one that fails is logged and not sent (the controller would drop it).
    fn compute_report(&self) -> Option<torngat_api::node::ComputeReport> {
        use torngat_api::node::{self as n, ComputeState};
        let (state, instances, removal, forced, tables) = {
            let kept = self.roles();
            let (instances, runs) = kept.found?;
            // The state and the removal from the same roles: those on disk now, which may be
            // newer than the last decision on the guest paths (made at the next pass).
            let on_disk = kept.on_disk.roles();
            let state = if on_disk.is_some_and(n::NodeRoles::compute) {
                ComputeState::Active
            } else if runs || instances != Some(0) {
                ComputeState::Held
            } else {
                ComputeState::Off
            };
            let removal = on_disk
                .and_then(n::NodeRoles::compute_removal)
                .map(|r| r.number);
            let forced = on_disk.and_then(n::NodeRoles::compute_forced);
            (state, instances, removal, forced, kept.tables)
        };
        let (swept, units) = self.0.sweeps.report(forced);
        let unfinished = if units {
            Some(n::COMPUTE_UNFINISHED_UNITS)
        } else if instances.is_none() {
            Some(n::COMPUTE_UNFINISHED_STATE)
        } else if tables {
            Some(n::COMPUTE_UNFINISHED_TABLES)
        } else {
            None
        };
        let error = (state == ComputeState::Active && !inventory::accelerated(&self.0.host_root))
            .then(|| n::COMPUTE_ERROR_NO_ACCELERATION.to_owned());
        let report = n::ComputeReport {
            state,
            instances: instances.and_then(|i| u64::try_from(i).ok()),
            removal,
            swept,
            unfinished: unfinished.map(str::to_owned),
            error,
        };
        match report.validate() {
            Ok(()) => Some(report),
            Err(e) => {
                tracing::error!(error = %e, ?report, "the compute report is not sent");
                None
            }
        }
    }

    /// Notes whether the instance network's tables could be emptied for a restart ([`left`]).
    fn tables_left(&self, emptied: bool) {
        let mut kept = self.roles();
        if kept.tables == emptied {
            kept.tables = !emptied;
            drop(kept);
            self.0.sweeps.note_changed();
        }
    }

    /// The node starts no instance ([`KeptRoles::holds`]): chiefly while its guest paths run only
    /// because instances remain (or it cannot tell whether any does: `Held(None)`) and it keeps
    /// roles without `compute` (it is being removed) or a roles file it cannot use, as last found
    /// by [`Self::must_restart`]. The session calls that before its first reconcile, at its first
    /// complete comparison, so this is never read before it. A node with no roles file at all
    /// (never told them, under controllers that send none) is not held for its instances: it
    /// starts them again after a restart.
    fn holds_starts(&self) -> bool {
        self.roles().holds()
    }

    /// A start of an instance may begin: `None` while the node holds its starts
    /// ([`KeptRoles::holds`]). Otherwise the start is counted in flight ([`sweep::Starts`]) before
    /// the roles' lock is let go, so that roles kept after this check, and the sweep they begin
    /// once kept, see it (owner's decision Q462 a).
    fn begin_start(&self) -> Option<sweep::Begun<'_>> {
        let kept = self.roles();
        (!kept.holds()).then(|| self.0.sweeps.starts().begin())
    }

    fn followed(&self) -> std::sync::MutexGuard<'_, Followed> {
        self.0
            .controllers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The list of controllers it keeps.
    fn list(&self) -> Vec<std::net::SocketAddr> {
        controllers::addresses(&self.followed().list)
    }

    fn set_list(&self, list: Vec<controllers::Listed>) {
        self.followed().list = list;
    }

    /// Whether a session or a stream opens at once, after one that `asked` for it: at most once
    /// per [`controllers::QUICK_SPACING`] for every reason together.
    fn quick_at_once(&self, asked: bool, now: std::time::Instant) -> bool {
        self.followed().quick.at_once(asked, now)
    }

    /// The voter whose stream the node of `follow` takes in the session with the controller at
    /// `session`, the socket address the session's connection reached (a host name resolved: S1
    /// of the pre-PR review), so that the session's own controller, the leader, is never chosen
    /// ([`controllers::voter_of`]); `None`: the session's, also when that address is not known.
    fn choose(
        &self,
        follow: &controllers::Follow,
        session: Option<std::net::SocketAddr>,
    ) -> Option<std::net::SocketAddr> {
        let session = session?;
        let now = std::time::Instant::now();
        let f = self.followed();
        controllers::voter_of(follow, f.told, &f.list, session, |a| f.held.held(a, now))
    }

    /// Takes the member instruction of a stream from the leader (`json`): one that tells the node
    /// to join sets [`Followed::told`] for good; none, or another, leaves it as it is.
    fn told(&self, json: Option<&[u8]>) {
        if controllers::told_to_join(json) {
            self.followed().told = true;
        }
    }

    /// What follows the end of the stream of the voter at `addr` ([`controllers::after_voter`]);
    /// held back when its stream is taken from the leader, and said at most once a minute (`why`:
    /// a marker or a status code, the node's own reason, never a message from the wire).
    fn after_voter(
        &self,
        addr: std::net::SocketAddr,
        compare_again: bool,
        why: &str,
    ) -> controllers::AfterVoter {
        let now = std::time::Instant::now();
        let mut f = self.followed();
        let next = controllers::after_voter(compare_again, &mut f.quick, now);
        match next {
            controllers::AfterVoter::Again => tracing::info!(controller = %addr,
                "the voter that serves this node's stream asked for a new comparison: a new \
                 stream there"),
            controllers::AfterVoter::Leader => {
                f.held.hold(addr, now, backoff::spread_seed());
                if controllers::spaced(&mut f.said_no_stream, now, controllers::SAY_EVERY) {
                    tracing::warn!(controller = %addr, why,
                        "the voter chosen gives this node no stream: it is taken from the leader, \
                         and that voter is not chosen again for a minute or more");
                }
            }
        }
        next
    }

    /// The controller of its last complete comparison.
    fn last(&self) -> Option<String> {
        self.followed().last.clone()
    }

    fn set_last(&self, addr: &str) {
        self.followed().last = Some(addr.to_owned());
    }

    /// Takes the list `json` the controller sent (once per list sent), if it passes its checks:
    /// written to the node's data directory ([`blocking`]), then used. One that
    /// fails its checks is logged once and changes nothing; one that cannot be written is logged
    /// and tried again with the next message. `None` (none sent) keeps the list it has.
    fn take_list(&self, follow: &controllers::Follow, json: Option<&[u8]>) {
        let Some(json) = json else { return };
        if self.followed().seen.as_deref() == Some(json) {
            return;
        }
        let list = match controllers::take_marked_but(json, follow.loopback, follow.but()) {
            Ok(list) => list,
            Err(e) => {
                self.followed().seen = Some(json.to_vec());
                tracing::error!(error = %e, "the list of controllers sent is not taken");
                return;
            }
        };
        match blocking(|| controllers::write_list(&follow.dir, json)) {
            Ok(()) => {
                tracing::info!(controllers = ?list, "the list of controllers is taken");
                let mut followed = self.followed();
                followed.seen = Some(json.to_vec());
                followed.list = list;
            }
            Err(e) => {
                tracing::error!(error = %e, "the list of controllers sent cannot be kept: tried again")
            }
        }
    }

    /// Writes `fence` (what the node applied from its stream) when it changed since the last
    /// write, at once when `now`, otherwise at most once a second. A write that fails is logged
    /// and tried again at the next change.
    fn keep_fence(
        &self,
        follow: &controllers::Follow,
        fence: Option<&controllers::Fence>,
        now: bool,
    ) {
        let Some(fence) = fence else { return };
        let due = match &self.followed().fence {
            Some((written, _)) if written == fence => false,
            Some((_, at)) => now || at.elapsed() >= FENCE_EVERY,
            None => true,
        };
        if !due {
            return;
        }
        match blocking(|| controllers::write_fence(&follow.dir, fence)) {
            Ok(()) => self.followed().fence = Some((fence.clone(), std::time::Instant::now())),
            Err(e) => tracing::error!(error = %e, "the sync fence cannot be kept"),
        }
    }

    /// Removes the ready marker: the daemon has not completed a comparison yet. A failure is logged;
    /// the marker is written at the first completed comparison.
    pub fn clear_ready(&self) {
        self.0
            .ready_written
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(p) = &self.0.ready
            && let Err(e) = ready::clear(p)
        {
            tracing::error!(error = %e, path = %p.display(), "cannot remove the ready marker");
        }
    }

    /// Writes the ready marker, once per run of the daemon: called when a stream's comparison
    /// completes (its `Compared` is accepted); the node holds what the controller wants of it. A
    /// call after the marker was written does nothing. A failure is logged and does not stop the
    /// daemon (the node keeps its work); it is tried again at the next session's first comparison.
    /// Without the marker a boot on trial falls back after the boot check's time.
    fn mark_ready(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        if let Some(p) = &self.0.ready
            && !self.0.ready_written.load(SeqCst)
        {
            match ready::mark(p) {
                Ok(()) => self.0.ready_written.store(true, SeqCst),
                Err(e) => {
                    tracing::error!(error = %e, path = %p.display(), "cannot write the ready marker")
                }
            }
        }
    }

    /// What the node's heartbeats say of its stream, read when called (tests: how far the node
    /// applied the controller's messages). `None` while a session holds what the node keeps of
    /// the stream: taken before the agent runs, it follows every session.
    #[cfg(any(test, feature = "test-util"))]
    pub fn heartbeats(
        &self,
    ) -> Option<impl Fn() -> HeartbeatRequest + Send + Sync + 'static + use<>> {
        self.0.synced.try_lock().ok().map(|s| s.heartbeats())
    }

    /// The revision of the object of a kind and id the node holds from its stream, read when
    /// called (tests). `None` while a session holds the stream, as [`Kept::heartbeats`].
    #[cfg(any(test, feature = "test-util"))]
    pub fn held_revisions(
        &self,
    ) -> Option<impl Fn(torngat_proto::v1::Kind, &str) -> Option<u64> + Send + Sync + 'static + use<>>
    {
        self.0.synced.try_lock().ok().map(|s| s.held_revisions())
    }

    /// How many looks the refresh finished (tests and diagnostics).
    pub fn looks(&self) -> u64 {
        self.0.looks.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn disks(&self) -> Vec<torngat_api::node::Device> {
        self.0.disks.lock().map(|d| d.clone()).unwrap_or_default()
    }

    async fn host(&self) -> Option<torngat_api::node::HostStatus> {
        host::collect(&self.0.host_root, &self.0.host).await
    }

    /// What the controller now has, after a successful `Register`.
    fn reported(&self, status: &torngat_api::node::NodeStatus) {
        if let Ok(mut d) = self.0.disks.lock() {
            d.clone_from(&status.inventory.devices);
        }
        if let Ok(mut h) = self.0.reported_host.lock() {
            *h = Some(status.host.clone());
        }
    }
}

/// A `Register` of the node's status (`json`), with the control protocol numbers it speaks.
fn register_request(json: Vec<u8>, speaks: Speaks) -> RegisterRequest {
    RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: json,
        protocol: speaks.own,
        protocol_oldest: speaks.oldest,
    }
}

/// The control protocol numbers the node of `cfg` speaks: this release's, unless a test says
/// others ([`controllers::Follow::speaks`]).
fn speaks_of(cfg: &AgentConfig) -> Speaks {
    cfg.follow
        .as_ref()
        .map_or(Speaks::THIS_RELEASE, |f| f.speaks)
}

/// What holds the status loop's `Register` back after one that failed.
struct Hold {
    until: Option<tokio::time::Instant>,
    policy: backoff::Policy,
    waits: backoff::Backoff,
}

impl Hold {
    /// Nothing held back; the waits of `policy`.
    fn new(policy: backoff::Policy) -> Self {
        Self {
            until: None,
            policy,
            waits: backoff::Backoff::new(policy),
        }
    }

    /// Whether a wait is still running.
    fn on(&self) -> bool {
        self.until
            .is_some_and(|until| tokio::time::Instant::now() < until)
    }

    /// The controller took one: the waits begin again.
    fn taken(&mut self) {
        self.waits = backoff::Backoff::new(self.policy);
    }

    /// Holds back what follows after the failure `e`: for the wait that a refusal for the write budget
    /// asks ([`budget`]), else, where the failure passes by itself, for the next of the waits between
    /// connections, so that a store that does not answer is not asked by every node at once.
    /// `Unknown` passes too: tonic gives it for one call cut short on a connection that lives on (an h2
    /// error without a listed reason, an answer without `grpc-status`). Returns whether it holds: any
    /// other failure would come again as soon, and what it refuses waits for the next look.
    fn failed(&mut self, e: &tonic::Status) -> bool {
        use tonic::Code::{Aborted, Cancelled, DeadlineExceeded, Internal, Unavailable, Unknown};
        let seed = backoff::spread_seed();
        let refused = budget::wait_after(e, seed);
        let wait = match (refused, e.code()) {
            (Some(wait), _) => wait,
            (None, Aborted | Cancelled | DeadlineExceeded | Internal | Unavailable | Unknown) => {
                self.waits.next(None, seed)
            }
            (None, _) => {
                tracing::warn!(error = %e, "cannot send the inventory");
                return false;
            }
        };
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        if refused.is_some() {
            tracing::info!(
                wait_ms,
                "the controller refused the node's status: it waits"
            );
        } else {
            tracing::warn!(error = %e, wait_ms, "cannot send the inventory: sent again after the wait");
        }
        self.until = Some(tokio::time::Instant::now() + wait);
        true
    }
}

/// Sends `now` when it differs from what the controller has (`last`), which it then becomes,
/// unless a failure holds it back (`held`). Whether `now` is held back, by a wait running or by this
/// failure: the caller sends it again once the wait is over.
async fn report(
    client: &mut ControlClient<Channel>,
    last: &mut torngat_api::node::NodeStatus,
    now: torngat_api::node::NodeStatus,
    kept: &Kept,
    speaks: Speaks,
    held: &mut Hold,
) -> bool {
    if now == *last {
        return false;
    }
    if held.on() {
        return true;
    }
    match serde_json::to_vec(&now) {
        Err(e) => tracing::error!(error = %e, "cannot encode the inventory"),
        Ok(json) => {
            let r = client.register(register_request(json, speaks)).await;
            match r {
                Ok(_) => {
                    held.taken();
                    kept.reported(&now);
                    *last = now;
                }
                Err(e) => return held.failed(&e),
            }
        }
    }
    false
}

/// `Register` of `json` at a session's start: refused for the write budget, sent again on the same
/// connection once its wait is over, at most [`budget::REGISTER_RESENDS`] times; any other
/// failure, or one refusal more, is the session's end, as before.
async fn register_at_start(
    client: &mut ControlClient<Channel>,
    json: &[u8],
    speaks: Speaks,
) -> Result<torngat_proto::v1::RegisterResponse, tonic::Status> {
    let mut resent = 0;
    loop {
        let refused = match client
            .register(register_request(json.to_vec(), speaks))
            .await
        {
            Ok(answer) => return Ok(answer.into_inner()),
            Err(s) => s,
        };
        let wait = budget::wait_after(&refused, backoff::spread_seed());
        let Some(wait) = wait.filter(|_| resent < budget::REGISTER_RESENDS) else {
            return Err(refused);
        };
        resent += 1;
        tracing::info!(
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            resent,
            "the controller refused the registration: sent again after the wait"
        );
        tokio::time::sleep(wait).await;
    }
}

/// Keeps the controller's copy of the node's status current, from what the session registered
/// (`last`): the host status at once and every [`HOST_EVERY`], and as soon as the membership, the
/// member fault or the compute report changes; the inventory at once (the session registers
/// without asking the disks, which can take a while), then every [`INVENTORY_EVERY`]. Only a
/// status that changed is sent; where that fails and may pass, again after a wait ([`Hold`]).
async fn refresh_inventory(
    mut client: ControlClient<Channel>,
    mut last: torngat_api::node::NodeStatus,
    kept: Kept,
    cfg: AgentConfig,
) {
    // The first full look at once; the next at a random point of the period, so that nodes that
    // connected together do not look (and call) together. The host status is looked at every
    // [`HOST_EVERY`] from the start, whatever that point.
    let mut full_look = tokio::time::Instant::now();
    let mut next_look = backoff::phase(INVENTORY_EVERY, backoff::spread_seed());
    let speaks = speaks_of(&cfg);
    let mut held = Hold::new(cfg.reconnect);
    loop {
        // A wait that is over holds nothing back, and wakes no later pass.
        held.until = held.until.filter(|_| held.on());
        // First, and alone: it is quick, and a full look waits for the disks. The controller key
        // ids too: they change once, when the daemon has taken the keys.
        let host = kept.host().await;
        let keys = inventory::controller_keys();
        let runs = inventory::runs_controller();
        let refusal = inventory::controller_refusal().map(str::to_owned);
        let fault = inventory::member_fault();
        let membership = inventory::membership();
        let compute = kept.compute_report();
        if host != last.host
            || keys != last.controller_keys
            || runs != last.runs_controller
            || refusal != last.controller_refusal
            || fault != last.member_fault
            || membership != last.membership
            || compute != last.compute
        {
            let now = torngat_api::node::NodeStatus {
                host: host.clone(),
                controller_keys: keys,
                runs_controller: runs,
                controller_refusal: refusal,
                member_fault: fault,
                membership,
                compute: compute.clone(),
                ..last.clone()
            };
            report(&mut client, &mut last, now, &kept, speaks, &mut held).await;
        }
        // A full look waits for the hold to be over, not for the next period.
        if tokio::time::Instant::now() >= full_look && !held.on() {
            full_look = tokio::time::Instant::now() + next_look;
            next_look = INVENTORY_EVERY;
            let mut now = inventory::collect(env!("CARGO_PKG_VERSION"));
            now.inventory.devices =
                disks::collect(&kept.0.disk_root, &last.inventory.devices).await;
            // A renewed certificate is reported within one look.
            now.held_certificate_expire_time = held_expiry(&cfg);
            now.host = host;
            now.compute = compute;
            // Not taken: looked at again once the wait is over, not a period later.
            if report(&mut client, &mut last, now, &kept, speaks, &mut held).await
                && let Some(until) = held.until
            {
                full_look = until;
            }
        }
        kept.0
            .looks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The membership, the member fault and whether it runs the controller's services are sent
        // at once when they change (`inventory::set_membership`, `inventory::set_member_fault`,
        // `inventory::set_runs_controller`), and so is the compute report
        // (`Kept::compute_report`).
        // The end of a hold sends what was held back; one that ended since the top of this pass
        // ends at once.
        let hold_over = async {
            match held.until {
                Some(until) => tokio::time::sleep_until(until).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep(HOST_EVERY) => {}
            () = inventory::changed() => {}
            () = kept.0.sweeps.changed() => {}
            () = hold_over => {}
        }
    }
}

/// Opens the `Sync` stream on `client`, its inventory first.
async fn open_stream(
    client: &mut ControlClient<Channel>,
    synced: &mut Synced,
) -> Result<tonic::Streaming<torngat_proto::v1::SyncDown>, AgentError> {
    let pages = synced.open();
    Ok(client.sync(tokio_stream::iter(pages)).await?.into_inner())
}

/// The node's stream on the voter at `to`; on the session's connection (`client`, the leader)
/// when there is none or it gives no stream, that voter then held back. `elsewhere`, whether the
/// leader's heartbeats leave the stream out, follows.
async fn take_stream(
    connector: &Connector,
    kept: &Kept,
    client: &mut ControlClient<Channel>,
    synced: &mut Synced,
    to: Option<std::net::SocketAddr>,
    elsewhere: &std::sync::atomic::AtomicBool,
) -> Result<(tonic::Streaming<torngat_proto::v1::SyncDown>, Option<Voter>), AgentError> {
    if let Some(addr) = to {
        // Bounded, as a stream that does not open: the session's `Requests` waits for it.
        let opened = tokio::time::timeout(
            controllers::VOTER_OPEN,
            Voter::open(connector, addr, synced),
        )
        .await;
        let why = match opened {
            Ok(Ok((stream, voter))) => {
                elsewhere.store(true, std::sync::atomic::Ordering::SeqCst);
                return Ok((stream, Some(voter)));
            }
            Ok(Err(e)) => no_stream_why(&e),
            Err(_) => "no answer in time",
        };
        kept.after_voter(addr, false, why);
    }
    elsewhere.store(false, std::sync::atomic::Ordering::SeqCst);
    Ok((open_stream(client, synced).await?, None))
}

/// The voter that serves the node's stream in a session with the leader (#144 7d): its address,
/// and the task that sends it that stream's heartbeats. Both end with the session (and the
/// connection with the stream): no stream is taken from a voter without a session with the
/// leader.
struct Voter {
    addr: std::net::SocketAddr,
    /// When its comparison must be complete ([`controllers::VOTER_COMPARE`] from the stream's
    /// opening); `None` once it is.
    compare_by: Option<tokio::time::Instant>,
    _heartbeat: Aborting,
}

impl Voter {
    /// When the voter of the session, if any, must have completed its comparison.
    fn compare_by(voter: &Option<Voter>) -> Option<tokio::time::Instant> {
        voter.as_ref().and_then(|v| v.compare_by)
    }

    /// Dials the voter at `addr` with the session's checks of a controller (`connector`) and
    /// opens the node's stream there, with its heartbeats. A refused or failed heartbeat there
    /// is logged and changes nothing: it gives no hint, and only the stream's end counts.
    async fn open(
        connector: &Connector,
        addr: std::net::SocketAddr,
        synced: &mut Synced,
    ) -> Result<(tonic::Streaming<torngat_proto::v1::SyncDown>, Voter), AgentError> {
        let mut client = connector.at(&addr.to_string()).connect().await?;
        let stream = open_stream(&mut client, synced).await?;
        let beat = synced.heartbeats();
        let phase = backoff::phase(HEARTBEAT_EVERY, backoff::spread_seed());
        let heartbeat = Aborting(tokio::spawn(async move {
            tokio::time::sleep(phase).await;
            let mut said = None;
            loop {
                if let Err(e) = client.heartbeat(beat()).await
                    && let Some(why) = beat_failed(&mut said, std::time::Instant::now(), e)
                {
                    tracing::warn!(controller = %addr, why,
                        "heartbeat to the voter that serves this node's stream failed");
                }
                tokio::time::sleep(HEARTBEAT_EVERY).await;
            }
        }));
        tracing::info!(controller = %addr, "this node's stream is taken from a voter");
        Ok((
            stream,
            Voter {
                addr,
                compare_by: Some(tokio::time::Instant::now() + controllers::VOTER_COMPARE),
                _heartbeat: heartbeat,
            },
        ))
    }
}

/// What the node says of a heartbeat to its voter that failed with `e`: its fixed word
/// ([`no_stream_why`], never the controller's text), at most once per
/// [`controllers::SAY_EVERY`] (`said`: when it last said one); `None`: nothing now.
fn beat_failed(
    said: &mut Option<std::time::Instant>,
    now: std::time::Instant,
    e: tonic::Status,
) -> Option<&'static str> {
    controllers::spaced(said, now, controllers::SAY_EVERY)
        .then(|| no_stream_why(&AgentError::Rpc(e)))
}

/// The next message of the session's stream (`None` only while the next one opens).
async fn next_down(
    stream: &mut Option<tonic::Streaming<torngat_proto::v1::SyncDown>>,
) -> Result<Option<torngat_proto::v1::SyncDown>, tonic::Status> {
    match stream {
        Some(s) => s.message().await,
        None => std::future::pending().await,
    }
}

/// Why a voter gave no stream, as the node says it: a fixed word for each reason (the marker of
/// a controller that is not current or does not lead, the control protocol's refusal, the status
/// code, the kind of message refused). Never a text the controller sent.
fn no_stream_why(e: &AgentError) -> &'static str {
    use torngat_proto::leader::{NOT_CURRENT, NOT_LEADER};
    match e {
        AgentError::Rpc(s) if s.metadata().get(NOT_CURRENT).is_some() => "not current",
        AgentError::Rpc(s) if s.metadata().get(NOT_LEADER).is_some() => "not the leader",
        // Whether it is a refusal for the protocol only: the node's numbers named in it do not
        // matter here.
        AgentError::Rpc(_) | AgentError::Sync(sync::SyncError::ControlProtocol(_))
            if e.control_protocol(Speaks::THIS_RELEASE).is_some() =>
        {
            "control protocol refused"
        }
        AgentError::Rpc(s) => s.code().description(),
        AgentError::Sync(sync::SyncError::CompareAgain { .. }) => "a message out of order",
        AgentError::Sync(sync::SyncError::BelowFence { .. }) => "a comparison below the fence",
        AgentError::Sync(_) => "a message refused",
        AgentError::Transport(_) => "cannot be reached",
        _ => "failed",
    }
}

/// What the controller wants on this node, as the session's reader publishes it for its worker
/// (#503): built whole from one [`Synced::lists`] at each publication, never patched.
#[derive(Debug)]
struct View {
    /// The stream it comes from, numbered across the agent's run ([`Kept::stream_opened`]): a
    /// new one has its reports sent again.
    stream: u64,
    instances: Vec<Instance>,
    /// The operator's suspensions as the node was told them when it was published ([`holds`]).
    holds: holds::Holds,
    /// `None`: storage is left alone. Shared with the storage steps that take this view
    /// ([`storage_view`]).
    assigned: Option<std::sync::Arc<storage::Assigned>>,
    /// The networks last sent that could be read; `None` until told, or while the controller
    /// cannot read them.
    networks: Option<std::sync::Arc<torngat_api::network::NodeNetworks>>,
    /// What the leader tells the node of its membership of the store (JSON of
    /// `torngat_api::node::MemberInstruction`, `None` for nothing); `None` on a voter's stream,
    /// whose word is not taken for it. Taken for the node's streams by the reader
    /// ([`Kept::told`]); its hook is called by the worker, after the restart check and the ready
    /// marker, as before.
    member: Option<Option<Vec<u8>>>,
}

/// Storage's view for its next step (#503): what the newest view assigns, while the reader runs
/// and that view is of `stream`, the stream of the worker's pass (a view of a new stream waits
/// for the worker, which sends its reports again first). `None`: no step begins, the pass's
/// storage part ends; the worker takes the newest view at its next wake-up.
fn storage_view(
    views: &tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
    stream: u64,
) -> Option<std::sync::Arc<storage::Assigned>> {
    // The reader ended: its last view is the worker's to take, not a step's.
    views.has_changed().ok()?;
    let newest = views.borrow();
    let v = newest.as_ref().filter(|v| v.stream == stream)?;
    v.assigned.clone()
}

/// What wakes the session's worker (#503): one kind of event, whatever its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// The reader published: a view, or "no view".
    View,
    /// The retry tick ([`STORAGE_RETRY`]).
    Retry,
    /// An image step ended ([`import::Importer::notifier`]).
    StepDone,
    /// Reports held back may go again ([`budget`]).
    HoldOver,
    /// A forced sweep ended ([`sweep`]).
    SweepEnded,
    /// The reader ended: no other pass begins.
    Ended,
}

impl Wake {
    /// The next event for the worker: of the views it reads (`views`), the retry tick while
    /// `retrying`, an image step's end (`step_done`), the end of a hold of its reports
    /// (`held_until`), a forced sweep's end (`kept`).
    async fn next(
        views: &mut tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
        retry: &mut tokio::time::Interval,
        retrying: bool,
        step_done: &tokio::sync::Notify,
        held_until: Option<tokio::time::Instant>,
        kept: &Kept,
    ) -> Wake {
        tokio::select! {
            changed = views.changed() => match changed {
                Ok(()) => Wake::View,
                Err(_) => Wake::Ended,
            },
            _ = retry.tick(), if retrying => Wake::Retry,
            () = step_done.notified() => Wake::StepDone,
            () = tokio::time::sleep_until(held_until.unwrap_or_else(tokio::time::Instant::now)),
                if held_until.is_some() => Wake::HoldOver,
            () = kept.0.sweeps.ended() => Wake::SweepEnded,
        }
    }
}

/// How a [`session`] ended.
#[derive(Debug)]
pub struct Ended {
    /// When the session's stream first reached `Compared`; `None` if it did not.
    pub first_set: Option<std::time::Instant>,
    /// Why it ended: `Ok` when the controller ended the stream.
    pub result: Result<(), AgentError>,
    /// The controller, or the node itself (a gap in the numbering), asked for a new comparison.
    pub compare_again: bool,
    /// The leader a refusal of this controller named (it no longer leads): the session's end, or
    /// its last heartbeat refused.
    pub refused: Option<std::net::SocketAddr>,
    /// Whether the node runs its guest paths changed ([`Kept::must_restart`]): the agent is to
    /// start again.
    pub roles_changed: bool,
}

/// One connected session: register, heartbeat, open the `Sync` stream and follow it.
pub async fn session<R: Runtime, D: Drivers, C: Crypt, T: import::ImageTool, N: net::Network>(
    connector: &Connector,
    cfg: &AgentConfig,
    runtime: &R,
    storage: &mut Storage<D, C>,
    importer: &mut import::Importer<T>,
    network: &mut N,
    kept: &Kept,
) -> Ended {
    let mut first_set = None;
    let mut compare_again = false;
    let mut roles_changed = false;
    let loopback = cfg.follow.as_ref().is_some_and(|f| f.loopback);
    // The leader the last refused heartbeat named.
    let refused_beat = controllers::BeatHint::default();
    // What the node holds from the controller, kept across sessions.
    let mut synced = kept.0.synced.lock().await;
    let synced = &mut *synced;
    let speaks = speaks_of(cfg);
    synced.set_speaks(speaks);
    let result = async {
        let step_done = importer.notifier();
        let mut client = connector.connect().await?;
        let mut status = inventory::collect(env!("CARGO_PKG_VERSION"));
        status.inventory.devices = kept.disks();
        status.held_certificate_expire_time = held_expiry(cfg);
        status.compute = kept.compute_report();
        // The host status last reported, as the disks: a reconnect (a controller restarted) sends
        // what the controller had, and the refresh sends only what changed since. The very first
        // session reads it, for a few seconds at most, and otherwise registers without it once.
        let reported = kept.0.reported_host.lock().ok().and_then(|h| h.clone());
        status.host = match reported {
            Some(host) => host,
            None => tokio::time::timeout(FIRST_HOST_WAIT, kept.host())
                .await
                .unwrap_or_default(),
        };
        let answer =
            register_at_start(&mut client, &serde_json::to_vec(&status)?, speaks).await?;
        // The controller's control protocol numbers, judged before anything else of the session
        // starts: with none in common (or not of their form) it ends here, before its first
        // heartbeat, its renewal, `Sync` and `Requests`.
        let theirs = Speaks {
            own: answer.protocol,
            oldest: answer.protocol_oldest,
        };
        let spoken = Mismatch::check(speaks, theirs.own, theirs.oldest)
            .map_err(AgentError::ControlProtocol)?;
        tracing::info!(controller = %connector.addr(), session = spoken, speaks = %theirs,
            "control protocol of this session (what this controller speaks)");
        kept.reported(&status);
        // Renewed over this connection; used from the next one on.
        let _renewal = Aborting(tokio::spawn(keep_certificate_renewed(
            client.clone(),
            cfg.clone(),
        )));
        // Disks wear and fail while the node runs.
        let _inventory = Aborting(tokio::spawn(refresh_inventory(
            client.clone(),
            status,
            kept.clone(),
            cfg.clone(),
        )));

        // The voter whose stream the node takes (#144 7d), chosen from its kept list; `None`:
        // this session's controller, the leader.
        let chosen = cfg
            .follow
            .as_ref()
            .and_then(|f| kept.choose(f, connector.peer()));
        // The stream is on a voter: the leader's heartbeats carry no stream (they count for
        // liveness only); that voter gets the stream's.
        let elsewhere = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(chosen.is_some()));

        let mut hb = client.clone();
        // Heartbeats keep going through transient errors (e.g. a controller leader change).
        // The first at a random point of the period (the registration counts as one), so that nodes
        // that connected together do not send them together. Each carries the stream's numbering
        // and digest as they are when it is sent.
        let beat = synced.heartbeats();
        let phase = backoff::phase(HEARTBEAT_EVERY, backoff::spread_seed());
        let refused = refused_beat.clone();
        let away = elsewhere.clone();
        let _heartbeat = Aborting(tokio::spawn(async move {
            tokio::time::sleep(phase).await;
            loop {
                let request = if away.load(std::sync::atomic::Ordering::SeqCst) {
                    HeartbeatRequest::default()
                } else {
                    beat()
                };
                let sent = hb.heartbeat(request).await;
                refused.note(&sent, loopback);
                if let Err(e) = sent {
                    tracing::warn!(error = %e, "heartbeat failed");
                }
                tokio::time::sleep(HEARTBEAT_EVERY).await;
            }
        }));

        // The inventory: what the node holds, by id and revision; on the voter chosen, else (or
        // when that voter gives no stream) on this session's connection.
        let (stream, mut voter) =
            take_stream(connector, kept, &mut client, synced, chosen, &elsewhere).await?;
        // `None` only while the next one opens: the one that ended is dropped first.
        let mut stream = Some(stream);
        // How the voter's stream ended, to be acted on before the next message.
        let mut voter_ended: Option<(bool, &'static str)> = None;
        // What the controller asks: answered alongside the sync stream.
        let (answers, answers_rx) = tokio::sync::mpsc::channel(4);
        let client_for_requests = client.clone();
        // A controller without them (older) still gets the node's work done.
        let mut requests = match client
            .requests(tokio_stream::wrappers::ReceiverStream::new(answers_rx))
            .await
        {
            Ok(r) => Some(r.into_inner()),
            Err(s) if s.code() == tonic::Code::Unimplemented => {
                tracing::warn!("the controller asks nothing of nodes: no console output");
                None
            }
            Err(s) => return Err(s.into()),
        };
        // The newest complete view, for the worker; "no view" (`None`) until a comparison is
        // complete. Only the latest value is kept: changes that come during a pass are one
        // wake-up of the worker.
        let (views, mut view) = tokio::sync::watch::channel(None::<std::sync::Arc<View>>);
        let listed = view.clone();
        let mut reader_client = client.clone();
        // The reader (#503): it takes in every message as it comes, does what the node keeps of
        // its controllers, fence and roles, and publishes the view. It never waits for a pass, and
        // takes no action on storage, instances or networks.
        let reader = async {
            // Dropped with the reader: the worker then begins no other pass.
            let views = views;
            // The fence of changes written at most once a second, the last one within a second.
            let mut fence_tick = tokio::time::interval(FENCE_EVERY);
            fence_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The number of the stream read now (the session's first, then each one reopened):
            // a view says from which it comes.
            let mut opened = kept.stream_opened();
            // The node's networks; `None` until told, or while the controller cannot read them.
            let mut networks: Option<std::sync::Arc<torngat_api::network::NodeNetworks>> = None;
            // A new stream to open in this session: on the voter at its address, or as at the
            // session's start (`None`).
            let mut reopen: Option<Option<std::net::SocketAddr>> = None;
            // The leader's stream ended asking for a new comparison, on a connection that still
            // works: a new stream at once in this session, at most once per
            // [`controllers::QUICK_SPACING`] (otherwise the session ends, and the node comes back
            // after its usual wait).
            let again_here = || {
                let here = kept.quick_at_once(true, std::time::Instant::now());
                if here {
                    tracing::info!(controller = %connector.addr(),
                        "the controller asked for a new comparison: a new stream in this session");
                }
                here.then(|| {
                    cfg.follow
                        .as_ref()
                        .and_then(|f| kept.choose(f, connector.peer()))
                })
            };
            loop {
                // The voter's stream ended: a new one there, or the stream from the leader, in
                // this session (#144 7d). The voter's connection and heartbeats end here, before
                // any new stream. A voter whose comparison is not complete in time is given up the
                // same way (Q218 a).
                if voter_ended.is_none()
                    && Voter::compare_by(&voter).is_some_and(|by| by <= tokio::time::Instant::now())
                {
                    voter_ended = Some((false, "no comparison in time"));
                }
                if let Some((again, why)) = voter_ended.take()
                    && let Some(addr) = voter.take().map(|v| v.addr)
                {
                    let again = kept.after_voter(addr, again, why) == controllers::AfterVoter::Again;
                    reopen = Some(again.then_some(addr));
                }
                // The new stream's handlers wait for its comparison, as at the start of a
                // session: the worker begins no pass meanwhile (the one in flight goes on).
                if let Some(to) = reopen.take() {
                    // The one that ended first (also one the node refused a message of).
                    stream = None;
                    views.send_replace(None);
                    networks = None;
                    let (s, v) =
                        take_stream(connector, kept, &mut reader_client, synced, to, &elsewhere)
                            .await?;
                    (stream, voter) = (Some(s), v);
                    opened = kept.stream_opened();
                }
                let compare_by = Voter::compare_by(&voter);
                tokio::select! {
                    biased;
                    down = next_down(&mut stream) => {
                        // On a voter's stream, any end costs only that stream: a new one, there
                        // or from the leader (Q33 a), never the session.
                        let down = match down {
                            Ok(Some(d)) => d,
                            // Ended without a status (the controller could not even queue its
                            // "compare again"): a new comparison, as asked.
                            Ok(None) if voter.is_some() => {
                                voter_ended = Some((true, "ended with no status"));
                                continue;
                            }
                            Ok(None) => {
                                if let Some(to) = again_here() {
                                    reopen = Some(to);
                                    continue;
                                }
                                compare_again = true;
                                return Ok(());
                            }
                            Err(s) if voter.is_some() => {
                                let again = synced::is_compare_again(&s);
                                voter_ended = Some((again, no_stream_why(&AgentError::Rpc(s))));
                                continue;
                            }
                            Err(s) => {
                                let again = synced::is_compare_again(&s);
                                if again && let Some(to) = again_here() {
                                    reopen = Some(to);
                                    continue;
                                }
                                compare_again = again;
                                return Err(s.into());
                            }
                        };
                        let applied = synced.apply(down).map(|actions| {
                            // The suspensions at once, also during a comparison: a pass in flight
                            // asks for them before each start ([`holds`]).
                            use sync::Action::{Apply, Removed};
                            use torngat_proto::v1::Kind::Holds;
                            if actions
                                .iter()
                                .any(|a| matches!(a, Apply(Holds, _) | Removed(Holds, _)))
                            {
                                kept.holds().take(synced.holds());
                            }
                        });
                        if let Err(e) = applied {
                            // A refused message changes nothing; a new stream compares again.
                            // A message out of order is the node asking for that at once.
                            let again = matches!(e, sync::SyncError::CompareAgain { .. });
                            // A `Start` refused for the control protocol is said by the round,
                            // at most once a minute (on a voter's stream, with its end).
                            if !matches!(e, sync::SyncError::ControlProtocol(_)) {
                                tracing::error!(error = %e, "a message from the controller is refused: the stream ends");
                            }
                            let e = AgentError::Sync(e);
                            if voter.is_some() {
                                voter_ended = Some((again, no_stream_why(&e)));
                                continue;
                            }
                            if again && let Some(to) = again_here() {
                                reopen = Some(to);
                                continue;
                            }
                            compare_again = again;
                            return Err(e);
                        }
                        // During a comparison only the state changes; a view is published once it
                        // is complete, and after each change.
                        let Some(lists) = synced.lists() else { continue };
                        if let Some(v) = voter.as_mut() {
                            v.compare_by = None;
                        }
                        // Its comparison done: the session counts as healthy from here.
                        let first = first_set.is_none();
                        if first {
                            first_set = Some(std::time::Instant::now());
                            kept.holds().compared();
                        }
                        // What it keeps of its controllers: the one that served it, the list,
                        // and what it acted on (at once for a comparison, else once a second).
                        if let Some(f) = &cfg.follow {
                            if first {
                                kept.set_last(connector.addr());
                            }
                            kept.take_list(f, lists.controllers.as_deref());
                            kept.keep_fence(f, synced.state().fence(), first);
                            // Its roles, kept. Whether they change its guest paths is decided by
                            // the worker when it takes this view, on the instances it has then
                            // (a pass in flight may start one).
                            kept.take_roles(f, lists.roles.as_deref());
                        }
                        // An undecodable entry (e.g. a newer controller) must not look "unassigned",
                        // or its workload would be stopped: give up on this session instead.
                        let instances = lists
                            .instances
                            .iter()
                            .map(|b| serde_json::from_slice::<Instance>(b))
                            .collect::<Result<Vec<_>, _>>()?;
                        let assigned = lists.storage.as_ref().and_then(|s| {
                            storage::Assigned::decode(s, storage::Assigned::instances(&instances))
                                .map(std::sync::Arc::new)
                        });
                        // Not held, or undecodable: the networks stay as they are.
                        if let Some(n) = &lists.networks {
                            match serde_json::from_slice(n) {
                                Ok(n) => networks = Some(std::sync::Arc::new(n)),
                                Err(e) => tracing::error!(error = %e, "undecodable networks: left as they are"),
                            }
                        }
                        // Its membership of the store, on a stream from the leader only: a voter's
                        // word is taken neither by the controller program (the hook, which acts on
                        // it) nor for its streams (Q175 a). Taken for its streams here, as read, so
                        // that a stream reopened while a pass runs is chosen with it. Told to join,
                        // its streams are the leader's from its next stream on (Q206 b), until the
                        // agent starts again (a daemon start reads the member section then); a
                        // comparison without the instruction (a join cancelled, or not sent for a
                        // while) does not undo that.
                        let member = voter.is_none().then_some(lists.member);
                        if let Some(member) = &member {
                            kept.told(member.as_deref());
                        }
                        views.send_replace(Some(std::sync::Arc::new(View {
                            stream: opened,
                            instances,
                            holds: kept.holds().clone(),
                            assigned,
                            networks: networks.clone(),
                            member,
                        })));
                    }
                    // The voter's comparison is late: given up at the loop's top.
                    () = tokio::time::sleep_until(compare_by.unwrap_or_else(tokio::time::Instant::now)),
                        if compare_by.is_some() => {}
                    _ = fence_tick.tick(), if cfg.follow.is_some() => {
                        if let Some(f) = &cfg.follow {
                            kept.keep_fence(f, synced.state().fence(), false);
                        }
                    }
                }
            }
        };
        // The worker: every action on storage, instances and networks, one pass at a time, each
        // on the view it started with.
        let worker = async {
            let mut reported = Reported::new();
            // Reports held back after the controller refused one ([`budget`]).
            let mut holdback = budget::HeldBack::default();
            let mut retry = tokio::time::interval_at(
                tokio::time::Instant::now() + STORAGE_RETRY,
                STORAGE_RETRY,
            );
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The view of the last pass; `None`: none, or none since a new stream (no pass).
            let mut current: Option<std::sync::Arc<View>> = None;
            // The stream that view comes from (`0`: none yet).
            let mut stream_of_view = 0;
            // Some instance waits for its disks or failed to start: tried again.
            let mut waiting = false;
            // A restart for its roles waits for its datapath's tables to be emptied ([`left`]):
            // the node starts nothing meanwhile.
            let mut leaving = false;
            // Its instances whose interfaces are another's on this node; `None`: not known (see
            // [`reconcile`]).
            let mut taken = Some(BTreeSet::new());
            let mut runs = kept.0.runs.lock().await;
            loop {
                let retrying = current.as_ref().is_some_and(|v| v.assigned.is_some())
                    || waiting
                    || !runs.is_empty();
                let wake = Wake::next(
                    &mut view,
                    &mut retry,
                    retrying,
                    &step_done,
                    holdback.until(),
                    kept,
                )
                .await;
                let mut changed = false;
                match wake {
                    // The reader ended, and its last view was taken.
                    Wake::Ended => return Ok(()),
                    Wake::View | Wake::Retry | Wake::StepDone => {}
                    // Reports held back may go again: a pass sends the latest state.
                    Wake::HoldOver => {
                        holdback.release();
                        changed = current.is_some();
                    }
                    // A forced sweep ended ([`sweep`]): the instances are looked at again, if the
                    // node knows which are assigned to it.
                    Wake::SweepEnded => changed = current.is_some(),
                }
                // The newest view, if one came since the last pass (a `View` wake has marked it
                // seen already). Once the reader ended, the last one it published is still taken,
                // up to its pass (what the node keeps of it: the ready marker, its membership),
                // and no other pass begins.
                let ended = view.has_changed().is_err();
                // Out of the holder first: its guard is not held across an await.
                let latest = {
                    let latest = view.borrow_and_update();
                    (latest.has_changed() || wake == Wake::View).then(|| latest.clone())
                };
                if let Some(latest) = latest {
                    match latest {
                        None => (current, waiting) = (None, false),
                        Some(v) => {
                            // A new stream (the session's first included): its reports are sent
                            // again, as in a new session (the controller may not hold them: a
                            // comparison after a restore).
                            if v.stream != stream_of_view {
                                stream_of_view = v.stream;
                                reported = Reported::new();
                                storage.new_session();
                            }
                            // Whether its roles change its guest paths, decided now, on the
                            // instances it has after the pass in flight: a change ends the session
                            // ([`left`]) before any pass acts on this view, and before the ready
                            // marker (the agent started again writes it). `leaving` follows the
                            // latest decision: one that no longer drops the guest paths
                            // (`compute` given back) releases its hold.
                            leaving = cfg.follow.is_some() && kept.must_restart(runtime);
                            if leaving && left(network, kept).await {
                                roles_changed = true;
                                return Ok(());
                            }
                            kept.mark_ready();
                            // The leader's word on its membership, acted on by the controller
                            // program (the hook) after the restart check and the ready marker.
                            if let (Some(member), Some(hook)) = (&v.member, &cfg.member) {
                                hook(member.clone());
                            }
                            changed = true;
                            current = Some(v);
                        }
                    }
                }
                if ended {
                    return Ok(());
                }
                let Some(v) = current.clone() else { continue };
                // Before any step that can fail or take long.
                network.forget_guests(&v.instances);
                // Storage first: it opens the disks that instances start with.
                // A volume opened or grown since: running instances get it.
                let mut disks_changed = false;
                if let Some(a) = &v.assigned {
                    // Copies first: one that ended is reported in this pass.
                    importer.fill(storage.fills(a)).await;
                    let errors = |u| importer.fill_error(u).map(str::to_owned);
                    // Each storage step on the newest view of this pass's stream (#503).
                    let newest = || storage_view(&view, stream_of_view);
                    disks_changed = storage
                        .reconcile(&mut client, newest, importer.filled(), errors, &mut holdback)
                        .await?;
                    let opened = |image: &Image, staging: bool| {
                        let n = &image.metadata.name;
                        let name = if staging {
                            staging_volume(n)
                        } else {
                            image_volume(n)
                        };
                        storage.image_volume(a, image, &name.ok()?)
                    };
                    // Images on the pass's view; their part of the pass begins only while storage
                    // would still begin a step (#503), checked once, here.
                    if storage_view(&view, stream_of_view).is_some() {
                        importer
                            .reconcile(&mut client, &a.images, &a.image_settings, opened, &mut holdback)
                            .await;
                    }
                }
                // The guest paths, only on a node that runs them ([`roles`]): without them
                // nothing is started, stopped or reported.
                if !runtime.guests() {
                    retry.reset();
                    continue;
                }
                let mut restart = false;
                if changed || waiting || disks_changed || one_ended(runtime, &runs).await {
                    let disks = |i: &Instance| storage.disks(v.assigned.as_deref(), i);
                    // Read at each start, so that roles kept during the pass hold the next one.
                    let restarting = leaving;
                    let held = || restarting || kept.holds_starts();
                    let begin = || if restarting { None } else { kept.begin_start() };
                    let standing = |scope: &Scope| v.holds.standing(&kept.holds(), scope);
                    waiting = reconcile(&mut client, runtime, &v.instances, disks, &mut reported, standing, held, begin, &kept.0.ports, &mut taken, &mut runs, &mut holdback).await?;
                    // Its last instance gone (forgotten) on a node without `compute`: the agent
                    // starts again without its guest paths, after the network pass below.
                    restart = cfg.follow.is_some() && kept.must_restart(runtime);
                    if !restart {
                        leaving = false;
                    }
                }
                // After the instances: their interfaces exist once they run. Before a restart
                // too, so that what is left of the instances gone (their metadata, user data
                // included) leaves the datapath.
                // Not while it is not known whose an interface is: all stays as it is.
                if let (Some(n), Some(taken)) = (&v.networks, &taken) {
                    network.fetch_guests(&mut client, &v.instances).await;
                    let own = |i: &&Instance| !taken.contains(&i.metadata.uid);
                    let instances = if taken.is_empty() {
                        std::borrow::Cow::Borrowed(&v.instances)
                    } else {
                        std::borrow::Cow::Owned(v.instances.iter().filter(own).cloned().collect())
                    };
                    if network.apply(&instances, n).await {
                        locked(&kept.0.ports).retain(|_, up| *up);
                    }
                }
                if restart {
                    if left(network, kept).await {
                        roles_changed = true;
                        return Ok(());
                    }
                    // Tried again at the next pass.
                    (leaving, waiting) = (true, true);
                }
                // The next retry comes a full interval after this pass, however long it took.
                retry.reset();
            }
        };
        // The reader ended (its stream lost, or the session's connection): no other pass begins.
        // With the requests link ended, the pass in flight is dropped at the step it is in;
        // otherwise it ends at its next report that fails, or at its end. Either way the session
        // ends with the reader's result first: a refusal that names the leader is not lost. The
        // worker ended (a report that failed, or a restart for the roles), or the requests link
        // while the reader runs: the session with it.
        let answering = answer_requests(
            runtime,
            &cfg.key,
            &client_for_requests,
            &listed,
            requests.as_mut(),
            &answers,
        );
        tokio::pin!(reader, worker, answering);
        tokio::select! {
            biased;
            r = &mut reader => {
                let rest = tokio::select! {
                    w = &mut worker => w,
                    a = &mut answering => a,
                };
                r.and(rest)
            }
            w = &mut worker => w,
            a = &mut answering => a,
        }
    }
    .await;
    if let Some(f) = &cfg.follow {
        kept.keep_fence(f, synced.state().fence(), true);
    }
    let refused = match &result {
        Err(AgentError::Rpc(s)) => controllers::refusal(s, loopback).and_then(|r| r.address),
        _ => None,
    }
    .or_else(|| refused_beat.get());
    Ended {
        first_set,
        result,
        compare_again,
        refused,
        roles_changed,
    }
}

/// Whether the session may end for a restart that changes the node's guest paths: the tables of
/// its datapath are emptied first ([`net::Network::clear`]; nothing to empty when it gains them),
/// so that no instance's data stays once it stops running them. A failure is logged and the
/// restart waits for a later pass; the node starts nothing meanwhile, and reports the tables
/// unfinished (`status.compute.unfinished`) until they are emptied or no restart waits.
async fn left<N: net::Network>(network: &mut N, kept: &Kept) -> bool {
    let emptied = match network.clear().await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e,
                "the instance network's tables cannot be emptied: the agent keeps its guest paths \
                 and tries again");
            false
        }
    };
    kept.tables_left(emptied);
    emptied
}

/// Answers the controller's requests, one at a time, until the stream ends (which ends the
/// session, as the sync stream does); never ends without a stream. `listed`: the instances here,
/// whose projects the console sessions are counted by.
async fn answer_requests<R: Runtime>(
    runtime: &R,
    key: &NodeKey,
    client: &ControlClient<Channel>,
    listed: &tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
    requests: Option<&mut tonic::Streaming<NodeRequest>>,
    answers: &tokio::sync::mpsc::Sender<NodeAnswer>,
) -> Result<(), AgentError> {
    let Some(requests) = requests else {
        return std::future::pending().await;
    };
    let (hubs, places) = (hub::Hubs::default(), hub::Places::default());
    // Console sessions and a boot attestation in progress end with the controller session.
    let mut sessions = tokio::task::JoinSet::new();
    while let Some(r) = requests.message().await? {
        while sessions.try_join_next().is_some() {}
        let answer = match r.request {
            Some(node_request::Request::ConsoleOutput(c)) => console_output(runtime, &c).await,
            Some(node_request::Request::OpenConsole(c)) => {
                let project = |uid| {
                    let view = listed.borrow();
                    let mut listed = view.iter().flat_map(|v| &v.instances);
                    let on = listed.find(|i| i.metadata.uid == uid);
                    on.map(|i| i.metadata.scope.clone())
                };
                match open_console(runtime, &hubs, &places, project, &c).await {
                    // Answered once its stream is open.
                    Ok((attached, place)) => {
                        sessions.spawn(console_session(
                            client.clone(),
                            r.id,
                            c.session,
                            (attached, place),
                            answers.clone(),
                        ));
                        continue;
                    }
                    Err(a) => *a,
                }
            }
            // Beside the other requests: a slow TPM does not hold back console requests.
            Some(node_request::Request::ProveBoot(p)) => {
                if let Some(done) = ProofDone::begin() {
                    let (key, answers, id) = (key.clone(), answers.clone(), r.id);
                    sessions.spawn(async move {
                        let answer = prove_boot(key, p.nonce, done).await;
                        let a = NodeAnswer {
                            id,
                            answer: Some(answer),
                        };
                        let _ = answers.send(a).await;
                    });
                    continue;
                }
                tracing::warn!("a boot attestation is already in progress: this one is refused");
                node_answer::Answer::Failed(Failed {})
            }
            // From a newer controller.
            None => node_answer::Answer::Failed(Failed {}),
        };
        let a = NodeAnswer {
            id: r.id,
            answer: Some(answer),
        };
        if answers.send(a).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Joins the console `c` names, whose instance is of the project `project` gives, with the
/// session's place on the node.
async fn open_console<R: Runtime>(
    runtime: &R,
    hubs: &hub::Hubs,
    places: &hub::Places,
    project: impl FnOnce(Uuid) -> Option<Scope>,
    c: &OpenConsoleRequest,
) -> Result<(hub::Attached, hub::Place), Box<node_answer::Answer>> {
    use console_refused::Reason;
    use hub::AttachError;
    let Ok(uid) = Uuid::parse_str(&c.uid) else {
        return Err(Box::new(node_answer::Answer::Failed(Failed {})));
    };
    let connect = || async {
        tokio::time::timeout(Duration::from_secs(5), runtime.console(uid))
            .await
            .unwrap_or_else(|_| Err(AttachError::Failed("timed out".into())))
    };
    let refused =
        |r: Reason| node_answer::Answer::ConsoleRefused(ConsoleRefused { reason: r.into() });
    let joined = async {
        let place = places.take(project(uid))?;
        Ok((hubs.attach(uid, c.write, connect).await?, place))
    };
    joined.await.map_err(|e| {
        Box::new(match e {
            AttachError::Taken => refused(Reason::Taken),
            AttachError::Full => refused(Reason::Full),
            AttachError::NoConsole => refused(Reason::NoConsole),
            AttachError::Failed(e) => {
                tracing::warn!(%uid, error = %e, "cannot open a console");
                node_answer::Answer::Failed(Failed {})
            }
        })
    })
}

/// How long typed input may wait for the guest to take it before the session ends.
const INPUT_WAIT: Duration = Duration::from_secs(5);

/// How long the controller may take to read a session's stream to its end.
const END_WAIT: Duration = Duration::from_secs(5);

/// Passes one session's output up and its input down, each on its own, until either ends; then ends
/// the stream, which tells the controller that the session ended here.
async fn console_session(
    mut client: ControlClient<Channel>,
    request: u64,
    session: u64,
    // The place is kept until the session's stream is over.
    (mut attached, _place): (hub::Attached, hub::Place),
    answers: tokio::sync::mpsc::Sender<NodeAnswer>,
) {
    let answer = |a| NodeAnswer {
        id: request,
        answer: Some(a),
    };
    let (up, up_rx) = tokio::sync::mpsc::channel(16);
    let _ = up.try_send(ConsoleUp {
        session,
        data: vec![],
    });
    let mut down = match client
        .console(tokio_stream::wrappers::ReceiverStream::new(up_rx))
        .await
    {
        Ok(d) => d.into_inner(),
        Err(e) => {
            tracing::warn!(error = %e, "cannot open a console stream");
            let _ = answers
                .send(answer(node_answer::Answer::Failed(Failed {})))
                .await;
            return;
        }
    };
    let opened = answer(node_answer::Answer::ConsoleOpened(ConsoleOpened {}));
    if answers.send(opened).await.is_err() {
        return;
    }
    let input = attached.input();
    let output = async {
        // Behind (a slow client) or closed: the session ends.
        while let Ok(data) = attached.output.recv().await {
            let data = data.to_vec();
            if up.send(ConsoleUp { session: 0, data }).await.is_err() {
                return;
            }
        }
    };
    let typed = async {
        while let Ok(Some(d)) = down.message().await {
            if d.data.len() > hub::CHUNK {
                return;
            }
            // A watcher's input is dropped.
            let Some(input) = &input else { continue };
            // A guest that does not take it ends the session, rather than keep it stuck.
            match tokio::time::timeout(INPUT_WAIT, input.send(d.data)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
    };
    tokio::select! {
        () = output => {}
        () = typed => {}
    }
    // The console is free at once. The controller's half is kept until it ended too: dropped before, it
    // resets the stream, and the controller may see that and not the end, nor what was written last.
    drop((attached, input, up));
    let theirs = async { while let Ok(Some(_)) = down.message().await {} };
    let _ = tokio::time::timeout(END_WAIT, theirs).await;
}

/// Nonces taken for a boot attestation: the controller sends 32 bytes; a TPM takes at most 64 as
/// qualifying data.
const BOOT_NONCE: std::ops::RangeInclusive<usize> = 16..=64;

/// Set while this process's TPM quotes for a boot attestation, until the TPM call returns (also past
/// the answer's timeout): one at a time in the process, whatever the controller connection that
/// asks (a reconnect during a stuck quote does not start another).
static BOOT_PROOF_IN_PROGRESS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A boot attestation in progress ([`BOOT_PROOF_IN_PROGRESS`]); clears it when dropped, once the TPM
/// call is over.
struct ProofDone(());

impl ProofDone {
    /// The right to quote now, unless a boot attestation is in progress already.
    fn begin() -> Option<Self> {
        (!BOOT_PROOF_IN_PROGRESS.swap(true, std::sync::atomic::Ordering::SeqCst))
            .then_some(Self(()))
    }
}

impl Drop for ProofDone {
    fn drop(&mut self) {
        BOOT_PROOF_IN_PROGRESS.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The node's proof of its boot over `nonce` ([`NodeKey::prove_boot`]), or `Failed` when it has
/// none (a file key, no attestation key, a TPM error: said in this node's log only). `done` is
/// dropped when the TPM call returns, which may be after the answer (a TPM that hangs): the
/// signatures of the node key wait behind it meanwhile, in the same TPM helper.
async fn prove_boot(key: NodeKey, nonce: Vec<u8>, done: ProofDone) -> node_answer::Answer {
    if !BOOT_NONCE.contains(&nonce.len()) {
        return node_answer::Answer::Failed(Failed {});
    }
    let quote = tokio::task::spawn_blocking(move || {
        let _done = done;
        key.prove_boot(&nonce)
    });
    // Shorter than the controller waits.
    match tokio::time::timeout(Duration::from_secs(8), quote).await {
        Ok(Ok(Ok(q))) => node_answer::Answer::BootQuote(q),
        Ok(Ok(Err(e))) => {
            tracing::warn!(error = %e, "cannot prove the boot");
            node_answer::Answer::Failed(Failed {})
        }
        _ => {
            tracing::warn!(
                "cannot prove the boot: the TPM did not answer within 8 seconds (the quote goes \
                 on; no other boot attestation starts until it ends)"
            );
            node_answer::Answer::Failed(Failed {})
        }
    }
}

async fn console_output<R: Runtime>(runtime: &R, c: &ConsoleOutputRequest) -> node_answer::Answer {
    let Ok(uid) = Uuid::parse_str(&c.uid) else {
        return node_answer::Answer::Failed(Failed {});
    };
    // Shorter than the controller waits: a stuck read does not hold back the next requests long.
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        runtime.console_output(uid, c.max_bytes.into()),
    );
    match read.await.unwrap_or_else(|_| Err("timed out".into())) {
        Ok(data) => node_answer::Answer::ConsoleOutput(ConsoleOutput { data }),
        Err(e) => {
            tracing::warn!(%uid, error = %e, "cannot read a console log");
            node_answer::Answer::Failed(Failed {})
        }
    }
}

/// Stops instance `uid`; a failure is logged, unless what runs cannot be listed: that is logged
/// already, and the failure is reported.
async fn stop<R: Runtime>(runtime: &R, uid: Uuid) -> Result<(), String> {
    let result = runtime.stop(uid).await;
    if let Err(e) = &result
        && runtime.unlisted_for().is_none()
    {
        tracing::warn!(%uid, error = %e, "instance failed to stop");
    }
    result
}

fn locked(ports: &std::sync::Mutex<Ports>) -> std::sync::MutexGuard<'_, Ports> {
    ports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Stops the suspended ones of `instances` together, at most [`holds::STOPS_AT_ONCE`] at a time: how
/// each stop ended. `standing` is asked again just before each stop.
async fn stop_suspended<R: Runtime>(
    runtime: &R,
    instances: &[&Instance],
    standing: impl Fn(&Scope) -> holds::Standing,
) -> Vec<(Uuid, Result<(), String>)> {
    use futures_util::StreamExt as _;
    let standing = &standing;
    let stops: Vec<_> = instances
        .iter()
        .map(|i| async move {
            if standing(&i.metadata.scope) != holds::Standing::Suspended {
                return None;
            }
            Some((i.metadata.uid, stop(runtime, i.metadata.uid).await))
        })
        .collect();
    let ended: Vec<_> = futures_util::stream::iter(stops)
        .buffer_unordered(holds::STOPS_AT_ONCE)
        .collect()
        .await;
    ended.into_iter().flatten().collect()
}

/// Brings the runtime in line with the assigned set and reports changes. An instance starts once
/// `disks` has them all, and a running one gets those added or grown since; one being deleted
/// (`metadata.delete_time`) is stopped as a stopped one is, never started. While `held` (the
/// node's `compute` is being removed: [`Kept::holds_starts`]), asked right before each start, none
/// is started, each reported failed with [`crate::runtime::COMPUTE_BEING_REMOVED`], while running
/// ones are still managed, stopped and reported. `standing` says whether an instance's project may
/// run by the operator's suspensions ([`holds`]), asked at each instance's turn, never once for the
/// pass: a suspended one is stopped as one wanted stopped is, reported with [`holds::SUSPENDED`]
/// (at the first one's turn all are stopped together, [`stop_suspended`]), and none is started unless
/// it is [`holds::Standing::Free`]. Each start begins only through `begin`, which holds it in the
/// same way or counts it in flight ([`Kept::begin_start`]) until it ends.
///
/// Two instances whose uids end alike have the same names for their interfaces
/// ([`net::same_ports`]): one that runs keeps them, assigned or not, and the other is not started
/// ([`crate::runtime::INTERFACES_TAKEN`]). While neither runs, the one that has run here goes
/// first, unless it is suspended. The names of one that ended or was stopped stay taken until the
/// datapath's next pass has removed its ports (`ports`, [`Ports`]). `taken` is left with the
/// assigned instances whose interfaces are another's that runs: they stay out of the datapath,
/// which would put that one's port on their network. It is left `None` when the runtime could not
/// say what runs and two assigned ones have the same names.
///
/// `runs` is left with those that run and are to run, and those that ended and wait for their
/// start. One of them that no longer runs at the next pass, of this session or a later one
/// ([`KeptState::runs`]), is started again, after a hold from its last start that doubles while it
/// keeps ending ([`Run`]), and reported `starting` with [`crate::runtime::PROCESS_ENDED`] until it
/// has run for the next hold: one that ends again and again costs no report each time.
///
/// While the runtime cannot list what runs ([`Runtime::unlisted_for`]), any instance may run: none
/// is started, and that is not told as a state of one that is to run ([`last_known`]).
///
/// A report is sent only as `holdback` allows ([`budget`]); one the controller refuses for its
/// write budget is sent again, at its latest state, by a later pass. Starts and stops never wait
/// for it. Returns whether one should be looked at again soon (it
/// waits for its disks, failed to start, was started again, or the runtime could not tell whether
/// it runs).
#[allow(clippy::too_many_arguments)]
pub async fn reconcile<'s, R: Runtime>(
    client: &mut ControlClient<Channel>,
    runtime: &R,
    assigned: &[Instance],
    disks: impl Fn(&Instance) -> Disks,
    reported: &mut Reported,
    standing: impl Fn(&Scope) -> holds::Standing,
    held: impl Fn() -> bool,
    begin: impl Fn() -> Option<sweep::Begun<'s>>,
    ports: &std::sync::Mutex<Ports>,
    taken: &mut Option<BTreeSet<Uuid>>,
    runs: &mut Runs,
    holdback: &mut budget::HeldBack,
) -> Result<bool, AgentError> {
    let mut waiting = false;
    let mut running: BTreeSet<Uuid> = runtime.running().await.into_iter().collect();
    let unsettled = runtime.unsettled();
    // One unit that does not answer is still listed: only a list that failed says nothing.
    let unlisted = runtime.unlisted_for();
    waiting |= unsettled;
    let wanted: BTreeSet<Uuid> = assigned.iter().map(|i| i.metadata.uid).collect();

    // Anything running that is no longer assigned here is stopped.
    let mut keep = wanted.clone();
    // What runs, as this pass starts and stops instances.
    let mut up = running.clone();
    locked(ports).extend(running.iter().map(|u| (*u, true)));
    for uid in running.difference(&wanted) {
        if let Err(e) = runtime.stop(*uid).await {
            tracing::warn!(%uid, error = %e, "failed to stop unassigned instance");
            waiting = true;
            keep.insert(*uid);
        } else {
            up.remove(uid);
        }
        reported.remove(uid);
    }
    // The state of instances no longer here (deleted) goes, unless one may still run.
    if !unsettled {
        runtime.forget(&keep).await;
    }

    // What an instance is to do. Being deleted, it must not run: stopped (never started), and
    // reported stopped at the generation that carries the delete, which is what lets the
    // controller remove it. Suspended, likewise.
    let power = |i: &Instance, suspended: bool| match i.metadata.delete_time.is_some() || suspended
    {
        true => PowerState::Stopped,
        false => i.spec.power_state,
    };
    let to_start = |i: &Instance| {
        let suspended = standing(&i.metadata.scope) == holds::Standing::Suspended;
        power(i, suspended) == PowerState::Running
    };
    // The instance that has the names of `uid`'s interfaces: one that runs or whose ports may be
    // there, or one to be started that has run here, when `uid` has not.
    let holder = |uid: Uuid| {
        let mut others = assigned
            .iter()
            .filter(|i| to_start(i))
            .map(|i| i.metadata.uid);
        let ports = locked(ports);
        let there = ports.keys().copied().find(|o| net::same_ports(*o, uid));
        there.or_else(|| {
            others.find(|o| {
                net::same_ports(*o, uid) && runtime.keeps_state(*o) && !runtime.keeps_state(uid)
            })
        })
    };
    let to_run = assigned.iter().filter(|i| to_start(i));
    let to_run: BTreeSet<Uuid> = to_run.map(|i| i.metadata.uid).collect();
    runs.retain(|u, _| to_run.contains(u));
    let ended = || ("starting", crate::runtime::PROCESS_ENDED.to_owned());
    // The suspended instances stopped ahead of their turn ([`stop_suspended`]).
    let mut stopped = BTreeMap::new();
    for (at, inst) in assigned.iter().enumerate() {
        let uid = inst.metadata.uid;
        let mut gen_ = inst.metadata.generation;
        let deleting = inst.metadata.delete_time.is_some();
        // Nothing is awaited between this and the start below: no suspension can come in between.
        let stands = standing(&inst.metadata.scope);
        let suspended = stands == holds::Standing::Suspended;
        if suspended && !stopped.contains_key(&uid) {
            // With it, those after it.
            let more = assigned[at..].iter();
            let more: Vec<_> = more
                .filter(|i| !stopped.contains_key(&i.metadata.uid))
                .collect();
            for (uid, result) in stop_suspended(runtime, &more, &standing).await {
                if result.is_ok() {
                    // Resumed before its turn, it is not reported as running: the next pass
                    // starts it.
                    running.remove(&uid);
                    up.remove(&uid);
                }
                runs.remove(&uid);
                stopped.insert(uid, result);
            }
        }
        // It ran at the last pass, and its process ended since. Kept only while it waits to be
        // started again: anything else that holds it is its state.
        let before = match running.contains(&uid) || unlisted.is_some() {
            true => None,
            false => runs.remove(&uid),
        };
        let (phase, message) = match power(inst, suspended) {
            // Disks added or grown while it runs.
            PowerState::Running if running.contains(&uid) => {
                let d = disks(inst);
                match runtime.attach(uid, &d.ready).await {
                    Err(e) => {
                        tracing::warn!(%uid, error = %e, "cannot update the instance's disks");
                        waiting = true;
                        ("running", format!("cannot update its disks: {e}"))
                    }
                    Ok(()) => {
                        let run = runs.entry(uid).or_insert_with(Run::new);
                        run.again &= run.held();
                        waiting |= d.waiting.is_some() || run.again;
                        match d.waiting {
                            None if run.again => ended(),
                            why => ("running", why.unwrap_or_default()),
                        }
                    }
                }
            }
            // Not started while the node's `compute` is being removed; given back, the roles'
            // change makes a new pass.
            PowerState::Running if held() => {
                ("failed", crate::runtime::COMPUTE_BEING_REMOVED.to_owned())
            }
            // It may run: it is not started a second time, nor said not to run.
            PowerState::Running if let Some(since) = unlisted => {
                let Some(known) = last_known(inst, reported.get(&uid), since) else {
                    continue;
                };
                gen_ = known.1;
                (known.0, crate::runtime::UNLISTED.to_owned())
            }
            // The view that follows has it.
            PowerState::Running if stands == holds::Standing::Superseded => {
                runs.extend(before.map(|run| (uid, run)));
                continue;
            }
            PowerState::Running if stands == holds::Standing::Unknown => {
                runs.extend(before.map(|run| (uid, run)));
                ("starting", holds::NOT_TOLD.to_owned())
            }
            PowerState::Running if let Some(other) = holder(uid) => {
                tracing::warn!(%uid, %other,
                    "instance not started: another has the names of its interfaces");
                waiting = true;
                ("failed", crate::runtime::INTERFACES_TAKEN.to_owned())
            }
            PowerState::Running if let Some(run) = before.filter(Run::held) => {
                runs.insert(uid, run);
                waiting = true;
                ended()
            }
            PowerState::Running => match disks(inst) {
                Disks {
                    waiting: Some(e), ..
                } => {
                    runs.extend(before.map(|run| (uid, run)));
                    waiting = true;
                    ("starting", e)
                }
                Disks { ready: d, .. } => match begin() {
                    // Held since the check above (roles kept meanwhile).
                    None => ("failed", crate::runtime::COMPUTE_BEING_REMOVED.to_owned()),
                    Some(begun) => {
                        // Kept if the start fails, or the session ends during it.
                        runs.extend(before.map(|run| (uid, run)));
                        let started = runtime.start(inst, &d).await;
                        begun.end();
                        match started {
                            Ok(()) => {
                                up.insert(uid);
                                locked(ports).insert(uid, true);
                                let again = before.is_some();
                                runs.insert(uid, before.map_or_else(Run::new, |r| r.next()));
                                waiting |= again;
                                match again {
                                    true => ended(),
                                    false => ("running", String::new()),
                                }
                            }
                            Err(e) => {
                                tracing::warn!(%uid, error = %e, "instance failed to start");
                                waiting = true;
                                ("failed", e)
                            }
                        }
                    }
                },
            },
            PowerState::Stopped => {
                // Also of a suspension resumed while it was being stopped.
                runs.remove(&uid);
                let result = match stopped.remove(&uid) {
                    Some(result) => result,
                    None => stop(runtime, uid).await,
                };
                match result {
                    Ok(()) => {
                        up.remove(&uid);
                        let why = if suspended && !deleting {
                            holds::SUSPENDED
                        } else {
                            ""
                        };
                        ("stopped", why.to_owned())
                    }
                    Err(e) => {
                        waiting = true;
                        ("failed", e)
                    }
                }
            }
        };
        let message = sanitize(&message);
        let now = (phase.to_owned(), gen_, message);
        if reported.get(&uid) == Some(&now) {
            continue;
        }
        if !holdback.allows(
            instance_gives_back(
                inst,
                phase,
                reported.get(&uid).map(|(p, g, _)| (p.as_str(), *g)),
            ),
            tokio::time::Instant::now(),
        ) {
            continue;
        }
        let (phase, _, message) = &now;
        let Scope::Project { org, project } = &inst.metadata.scope else {
            continue;
        };
        let runtime_name = match runtime.kind() {
            Some(RuntimeKind::Qemu) => "qemu",
            Some(RuntimeKind::CloudHypervisor) => "cloud_hypervisor",
            None => "",
        };
        let report = client
            .report_instance(InstanceReport {
                org: org.to_string(),
                project: project.to_string(),
                name: inst.metadata.name.to_string(),
                uid: uid.to_string(),
                phase: phase.clone(),
                observed_generation: gen_,
                runtime: runtime_name.into(),
                message: message.clone(),
            })
            .await;
        match report {
            Ok(_) => {
                holdback.taken();
                reported.insert(uid, now);
            }
            // Refused for the write budget: not marked as sent, the session goes on.
            Err(s) if holdback.refused(&s, tokio::time::Instant::now(), backoff::spread_seed()) => {
            }
            // A rejected report concerns this instance only (e.g. just reassigned or deleted):
            // keep reconciling the others.
            Err(s)
                if matches!(
                    s.code(),
                    tonic::Code::InvalidArgument
                        | tonic::Code::PermissionDenied
                        | tonic::Code::NotFound
                ) =>
            {
                tracing::warn!(%uid, status = %s, "report rejected");
            }
            Err(s) => return Err(s.into()),
        }
    }
    for (uid, still) in locked(ports).iter_mut() {
        *still = up.contains(uid) || unsettled;
    }
    let alike = |of: &BTreeSet<Uuid>, u: Uuid| of.iter().any(|o| net::same_ports(*o, u));
    *taken = if unlisted.is_some() && wanted.iter().any(|u| alike(&wanted, *u)) {
        None
    } else {
        // What the runtime could not tell about may run still: none is let in for that.
        let mut out = taken.take().unwrap_or_default();
        out.retain(|u| unsettled && !up.contains(u));
        out.extend(wanted.iter().filter(|u| alike(&up, **u)));
        Some(out)
    };
    Ok(waiting)
}

/// Whether a report of `inst` in `phase` gives back, so is never held back: it is the one that
/// newly confirms the instance's delete, as the controller exempts it (`confirms_delete`, #158).
/// That is: marked deleted, stopped (reported at the generation that carries the delete), and not
/// already reported so (`last`: the phase and generation last sent). Any other report of a deleting
/// instance (a stop that failed) costs a write the controller charges, and waits for the hint like
/// the rest. Public for the load tool's fake nodes, which hold back as the agent does.
///
/// Residual: when the agent's last report in this session is not what the store holds (a new
/// session after a restart or reconnect, `None`, or another writer such as a restore), a stopped
/// report of an instance being deleted is sent as a give-back. The controller writes nothing if the
/// stored state is unchanged; otherwise it charges at most one write per such instance per session.
pub fn instance_gives_back(inst: &Instance, phase: &str, last: Option<(&str, u64)>) -> bool {
    inst.metadata.delete_time.is_some()
        && phase == "stopped"
        && last.is_none_or(|(p, g)| p != "stopped" || g < inst.metadata.generation)
}

/// Longest message the controller accepts.
const MAX_MESSAGE: usize = 1024;

/// Makes runtime error text acceptable to the controller: no control characters, bounded length.
pub fn sanitize(m: &str) -> String {
    sanitize_to(m, MAX_MESSAGE)
}

/// `m` without hidden characters (made spaces), cut to at most `max` bytes.
pub fn sanitize_to(m: &str, max: usize) -> String {
    let mut out = String::new();
    for c in m.chars() {
        let c = if torngat_api::is_hidden(c) { ' ' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// A sysfs (or other small text) file, trimmed; empty if it cannot be read.
pub(crate) fn read_trimmed(path: &std::path::Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The hold of an instance that keeps ending soon after its start doubles from 10 seconds to 5
    /// minutes, and begins again at 10 seconds after a long run.
    #[tokio::test(start_paused = true)]
    async fn an_instance_that_keeps_ending_is_held_longer_each_time() {
        let mut run = Run::new();
        let mut holds = Vec::new();
        for _ in 0..7 {
            holds.push(run.hold.as_secs());
            tokio::time::advance(run.hold - Duration::from_millis(1)).await;
            assert!(run.held());
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(!run.held());
            run = run.next();
            assert!(run.again);
        }
        assert_eq!(holds, [10, 20, 40, 80, 160, 300, 300]);
        tokio::time::advance(run.hold + backoff::FAILED_MAX).await;
        assert_eq!(run.next().hold.as_secs(), 10);
    }

    /// The connections to the controller (the control endpoint, and the join endpoint when its CA
    /// is looked up) do not wait for acknowledgements before sending small messages.
    #[tokio::test]
    async fn connections_to_the_controller_do_not_wait_for_acknowledgements() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = dial(&l.local_addr().unwrap().to_string()).await.unwrap();
        assert!(tcp.nodelay().unwrap());
    }

    /// What ends a round for the control protocol: the controller's refusal with its marker, or
    /// the node's own refusal of a controller's numbers. A marker not of its form (or on another
    /// code) is a plain failure: the round goes on, at the usual wait.
    #[test]
    fn a_refusal_marker_not_of_its_form_is_a_plain_failure() {
        use torngat_proto::protocol::{PROTOCOL, PROTOCOL_OLDEST, refusal};
        let three = Speaks { own: 3, oldest: 2 };
        let refused = AgentError::Rpc(refusal(three, Speaks::THIS_RELEASE));
        let m = refused.control_protocol(Speaks::THIS_RELEASE).unwrap();
        assert_eq!(
            m,
            Mismatch::Gap {
                node: Speaks::THIS_RELEASE,
                controller: three
            }
        );
        assert!(m.node_is_older());
        let marker = |code: tonic::Code, own: &str, oldest: &str| {
            let mut s = tonic::Status::new(code, "refused");
            s.metadata_mut().insert(PROTOCOL, own.parse().unwrap());
            s.metadata_mut()
                .insert(PROTOCOL_OLDEST, oldest.parse().unwrap());
            AgentError::Rpc(s)
        };
        for plain in [
            marker(tonic::Code::FailedPrecondition, "3", "4"),
            marker(tonic::Code::FailedPrecondition, "1025", "0"),
            marker(tonic::Code::FailedPrecondition, "x", "0"),
            marker(tonic::Code::Unavailable, "3", "2"),
            AgentError::Rpc(tonic::Status::failed_precondition("api_version mismatch")),
            AgentError::Tls("refused".into()),
        ] {
            assert_eq!(
                plain.control_protocol(Speaks::THIS_RELEASE),
                None,
                "{plain}"
            );
        }
        // The node's own refusals, of the answer and of a `Start`.
        let form = Mismatch::check(Speaks::THIS_RELEASE, 1, 2).unwrap_err();
        assert_eq!(
            AgentError::ControlProtocol(form).control_protocol(Speaks::THIS_RELEASE),
            Some(form)
        );
        assert_eq!(
            AgentError::Sync(sync::SyncError::ControlProtocol(form))
                .control_protocol(Speaks::THIS_RELEASE),
            Some(form)
        );
    }

    /// #144 7d-2 (SECURITY-NOTES, the node's side): a heartbeat to the voter that fails is said
    /// at most once a minute, in a fixed word; the controller's text never reaches the log.
    #[test]
    fn a_failed_heartbeat_to_the_voter_is_said_once_a_minute_in_a_fixed_word() {
        let t0 = std::time::Instant::now();
        let secret = "text from the controller 0xdeadbeef";
        let mut said = None;
        let mut marked = tonic::Status::unavailable(secret);
        marked
            .metadata_mut()
            .insert(torngat_proto::leader::NOT_CURRENT, "1".parse().unwrap());
        assert_eq!(beat_failed(&mut said, t0, marked), Some("not current"));
        let plain = tonic::Status::permission_denied(secret);
        let within = t0 + controllers::SAY_EVERY - std::time::Duration::from_millis(1);
        assert_eq!(
            beat_failed(&mut said, within, plain.clone()),
            None,
            "within a minute"
        );
        let word = beat_failed(&mut said, t0 + controllers::SAY_EVERY, plain).unwrap();
        assert_eq!(word, tonic::Code::PermissionDenied.description());
        assert!(!word.contains(secret));
    }

    fn follow(dir: &std::path::Path) -> controllers::Follow {
        controllers::Follow {
            node: "n1".into(),
            dir: dir.to_path_buf(),
            own: None,
            loopback: false,
            member: false,
            speaks: Speaks::THIS_RELEASE,
        }
    }

    const COMPUTE: &[u8] = br#"{"version":1,"roles":["compute"]}"#;
    const NONE: &[u8] = br#"{"version":1,"roles":[]}"#;

    /// A controller that sends no roles (an earlier release, or one that cannot read the node's
    /// record) changes nothing: the node keeps the roles it has on disk, and with none it keeps
    /// none (no guest path, without an instance).
    #[test]
    fn roles_not_sent_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        kept.take_roles(&f, None);
        assert!(kept.roles().none_sent, "warned");
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        assert!(!dir.path().join(roles::ROLES_FILE).exists());
        assert!(!roles::compute(dir.path()));
        roles::write(dir.path(), &roles::take(COMPUTE).unwrap()).unwrap();
        let kept = Kept::default();
        kept.load_roles(dir.path());
        kept.take_roles(&f, None);
        assert!(!kept.roles().none_sent, "it keeps roles: not warned");
        assert!(!kept.must_restart(&Some(FakeRuntime::default())));
        assert!(roles::compute(dir.path()));
    }

    /// Only the report that newly confirms a delete gives back, as the controller's exempt write.
    #[test]
    fn only_the_report_that_confirms_a_delete_gives_back() {
        let inst = |deleting: bool| -> Instance {
            let mut m = serde_json::json!({"name": "vm-1", "uid": Uuid::now_v7(), "generation": 2,
                "scope": {"kind": "project", "org": "acme", "project": "web"}});
            if deleting {
                m["delete_time"] = "2026-12-04T00:00:00Z".into();
            }
            serde_json::from_value(serde_json::json!({
                "metadata": m, "spec": {"vcpus": 1, "memory_mib": 256},
            }))
            .unwrap()
        };
        let deleting = inst(true);
        // Stopped at the delete's generation, not reported so before (`None`: also after an agent
        // session, the residual: the last report of a session is none): gives back.
        assert!(instance_gives_back(&deleting, "stopped", None));
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("running", 1))
        ));
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("stopped", 1))
        ));
        // Stopped at that generation already: not new.
        assert!(!instance_gives_back(
            &deleting,
            "stopped",
            Some(("stopped", 2))
        ));
        // A failed stop at the same generation, then stopped: gives back.
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("failed", 2))
        ));
        // Deleting, but not stopped (a stop that failed, or still going): charged.
        for phase in ["failed", "running", "starting"] {
            assert!(!instance_gives_back(&deleting, phase, None), "{phase}");
        }
        // Not deleting: charged, stopped or not.
        assert!(!instance_gives_back(&inst(false), "stopped", None));
    }

    /// An instance for the tests of the guest paths, started on `runtime`.
    async fn started(runtime: &FakeRuntime) -> Instance {
        let inst: Instance = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "vm-1", "uid": Uuid::now_v7(), "generation": 1,
                "scope": {"kind": "project", "org": "acme", "project": "web"}},
            "spec": {"vcpus": 1, "memory_mib": 256},
        }))
        .unwrap();
        runtime.start(&inst, &[]).await.unwrap();
        inst
    }

    /// A controller that asks `ask` of the node, keeps its console streams open and answers any
    /// other call at once.
    #[derive(Clone)]
    struct Asks {
        ask: Vec<NodeRequest>,
        answers: std::sync::Arc<std::sync::Mutex<Vec<NodeAnswer>>>,
    }

    type Streamed<T> =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<T, tonic::Status>> + Send>>;

    impl tonic::server::StreamingService<NodeAnswer> for Asks {
        type Response = NodeRequest;
        type ResponseStream = Streamed<NodeRequest>;
        type Future =
            std::future::Ready<Result<tonic::Response<Streamed<NodeRequest>>, tonic::Status>>;

        fn call(&mut self, r: tonic::Request<tonic::Streaming<NodeAnswer>>) -> Self::Future {
            use tokio_stream::StreamExt;
            let (mut up, answers) = (r.into_inner(), self.answers.clone());
            tokio::spawn(async move {
                while let Ok(Some(a)) = up.message().await {
                    answers.lock().unwrap().push(a);
                }
            });
            let ask = tokio_stream::iter(self.ask.clone().into_iter().map(Ok));
            let down = ask.chain(tokio_stream::pending());
            std::future::ready(Ok(tonic::Response::new(Box::pin(down))))
        }
    }

    /// A console stream on which the controller says nothing.
    struct Silent;

    impl tonic::server::StreamingService<ConsoleUp> for Silent {
        type Response = ConsoleDown;
        type ResponseStream = Streamed<ConsoleDown>;
        type Future =
            std::future::Ready<Result<tonic::Response<Streamed<ConsoleDown>>, tonic::Status>>;

        fn call(&mut self, r: tonic::Request<tonic::Streaming<ConsoleUp>>) -> Self::Future {
            let mut up = r.into_inner();
            tokio::spawn(async move { while let Ok(Some(_)) = up.message().await {} });
            let down = Box::pin(tokio_stream::pending());
            std::future::ready(Ok(tonic::Response::new(down)))
        }
    }

    impl tonic::server::NamedService for Asks {
        const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
    }

    impl tower::Service<testing::HttpRequest> for Asks {
        type Response = tonic::codegen::http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = testing::Answered;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, r: testing::HttpRequest) -> Self::Future {
            use torngat_proto::codec::BoundedCodec;
            let this = self.clone();
            Box::pin(async move {
                let path = r.uri().path();
                Ok(if path.ends_with("/Requests") {
                    let mut grpc = tonic::server::Grpc::new(BoundedCodec::default());
                    grpc.streaming(this, r).await
                } else if path.ends_with("/Console") {
                    let mut grpc = tonic::server::Grpc::new(BoundedCodec::default());
                    grpc.streaming(Silent, r).await
                } else {
                    tonic::Status::aborted("answered").into_http()
                })
            })
        }
    }

    /// As many console sessions as the connection has streams, 8 on each of 4 instances: a
    /// project gets 8 and the node 16, the others are refused as full, and a heartbeat still has
    /// its stream.
    #[tokio::test]
    async fn consoles_leave_the_connection_to_the_heartbeats() {
        let runtime = FakeRuntime::default();
        let mut instances = Vec::new();
        for project in ["web", "web", "db", "ci"] {
            let mut i = started(&runtime).await;
            i.metadata.uid = Uuid::now_v7();
            i.metadata.scope = Scope::Project {
                org: torngat_api::Name::new("acme").unwrap(),
                project: torngat_api::Name::new(project).unwrap(),
            };
            runtime.start(&i, &[]).await.unwrap();
            instances.push(i);
        }
        let ask = |id: u64| NodeRequest {
            id,
            request: Some(node_request::Request::OpenConsole(OpenConsoleRequest {
                session: id,
                uid: instances[id as usize / 8].metadata.uid.to_string(),
                write: false,
            })),
        };
        let asks = Asks {
            ask: (0..32).map(ask).collect(),
            answers: std::sync::Arc::default(),
        };
        let client = testing::served(asks.clone()).await;
        assert!(testing::beats(&client).await);
        let (answers, up) = tokio::sync::mpsc::channel(4);
        let up = tokio_stream::wrappers::ReceiverStream::new(up);
        let requests = client.clone().requests(up).await;
        let mut requests = requests.unwrap().into_inner();
        let (_views, listed) = tokio::sync::watch::channel(Some(std::sync::Arc::new(View {
            stream: 1,
            instances: instances.clone(),
            holds: Default::default(),
            assigned: None,
            networks: None,
            member: None,
        })));
        let key = NodeKey::File(Vec::new());
        let answering = answer_requests(
            &runtime,
            &key,
            &client,
            &listed,
            Some(&mut requests),
            &answers,
        );
        let answered = async {
            let all = async {
                while asks.answers.lock().unwrap().len() < 32 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(3), all).await;
            assert!(testing::beats(&client).await, "no stream for a heartbeat");
            assert_eq!(asks.answers.lock().unwrap().len(), 32, "answers");
        };
        tokio::select! {
            r = answering => panic!("ended: {r:?}"),
            () = answered => {}
        }
        let mut opened = [0; 4];
        for a in asks.answers.lock().unwrap().iter() {
            match a.answer.as_ref().unwrap() {
                node_answer::Answer::ConsoleOpened(_) => opened[a.id as usize / 8] += 1,
                node_answer::Answer::ConsoleRefused(r)
                    if r.reason() == console_refused::Reason::Full => {}
                a => unreachable!("{a:?}"),
            }
        }
        assert_eq!(opened, [8, 0, 8, 0]);
    }

    /// Roles are kept when they differ from those on disk; the agent starts again when whether it
    /// is to run its guest paths (`compute`, or an instance of its own) is not whether it does.
    /// The same roles sent again are looked at once.
    #[tokio::test]
    async fn a_change_of_compute_is_kept_then_restarts_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        let (none, runtime) = (None::<FakeRuntime>, Some(FakeRuntime::default()));
        // A new node: none kept, no guest path; told none: kept, nothing to start again for.
        kept.take_roles(&f, Some(NONE));
        assert_eq!(roles::read(dir.path()), roles::take(NONE).ok());
        assert!(!kept.must_restart(&none));
        // Told `compute`: kept, then started again.
        kept.take_roles(&f, Some(COMPUTE));
        assert!(roles::compute(dir.path()));
        assert!(kept.must_restart(&none));
        // Another role beside `compute`, for an agent that runs guests: kept, no restart.
        let more = br#"{"version":1,"roles":["compute","storage"]}"#;
        kept.take_roles(&f, Some(more));
        assert!(!kept.must_restart(&runtime));
        assert_eq!(
            std::fs::read(dir.path().join(roles::ROLES_FILE)).unwrap(),
            more
        );
        // `compute` lost with an instance on the node: kept, and its guest paths with it.
        let inst = started(runtime.as_ref().unwrap()).await;
        kept.take_roles(&f, Some(NONE));
        assert!(!roles::compute(dir.path()));
        // Held as soon as kept, before the restart check decides the guest paths again (Q462 a).
        assert!(kept.holds_starts(), "roles without `compute` kept: held");
        assert!(kept.begin_start().is_none());
        assert!(!kept.must_restart(&runtime), "an instance remains");
        assert_eq!(kept.roles().guests, Some(roles::Guests::Held(Some(1))));
        assert!(
            kept.holds_starts(),
            "`compute` being removed: it starts none"
        );
        // Stopped, it is still the node's (its state stays): still no restart.
        runtime.stop(inst.metadata.uid).await.unwrap();
        assert!(!kept.must_restart(&runtime));
        // Gone (forgotten): started again without them.
        runtime.forget(&BTreeSet::new()).await;
        assert!(kept.must_restart(&runtime));
        assert!(!kept.holds_starts());
        // The same value again is not looked at again, nor written again.
        let file = || {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(dir.path().join(roles::ROLES_FILE))
                .unwrap()
                .ino()
        };
        let before = file();
        kept.take_roles(&f, Some(NONE));
        assert_eq!(kept.roles().seen.as_deref(), Some(NONE));
        assert_eq!(file(), before, "not written again");
        // The same roles in another form are looked at, and not written again either.
        let spaced = br#"{"version":1,"roles":[ ]}"#;
        kept.take_roles(&f, Some(spaced));
        assert_eq!(kept.roles().seen.as_deref(), Some(&spaced[..]));
        assert_eq!(file(), before, "the same roles: not written again");
    }

    /// A roles file that exists but cannot be used (damaged, or failing its checks) holds the
    /// node's starts: with an instance of its own it keeps its guest paths (no `compute` from such
    /// a file) and starts none until a controller's roles replace the file. Only a node with no
    /// file at all is never told.
    #[tokio::test]
    async fn a_roles_file_that_cannot_be_used_holds_the_starts() {
        let runtime = Some(FakeRuntime::default());
        started(runtime.as_ref().unwrap()).await;
        for bad in [&b"{"[..], br#"{"version":2,"roles":["compute"]}"#] {
            let dir = tempfile::tempdir().unwrap();
            let f = follow(dir.path());
            std::fs::write(dir.path().join(roles::ROLES_FILE), bad).unwrap();
            // As `run_with` reads it at its start; then a controller that sends none.
            let kept = Kept::default();
            kept.load_roles(dir.path());
            kept.take_roles(&f, None);
            assert!(
                !kept.must_restart(&runtime),
                "an instance: guest paths kept"
            );
            assert!(kept.holds_starts(), "{}", String::from_utf8_lossy(bad));
            // Rewritten by a controller's roles, it decides as they say.
            kept.take_roles(&f, Some(COMPUTE));
            assert!(!kept.must_restart(&runtime));
            assert!(!kept.holds_starts());
        }
    }

    /// Roles without `compute` that cannot be written (a full or read-only disk) hold the node's
    /// starts, and only that: its guest paths are decided by the roles on disk, so a node whose
    /// unwritten roles are lost at each start does not start its agent again and again. Roles
    /// with `compute` that cannot be written release no hold. Written later, they are no longer
    /// kept aside.
    #[tokio::test]
    async fn roles_without_compute_that_cannot_be_kept_still_hold_the_starts() {
        let dir = tempfile::tempdir().unwrap();
        roles::write(dir.path(), &roles::take(COMPUTE).unwrap()).unwrap();
        let unwritable = follow(&dir.path().join("missing"));
        let runtime = Some(FakeRuntime::default());
        let inst = started(runtime.as_ref().unwrap()).await;
        let kept = Kept::default();
        kept.load_roles(dir.path());
        kept.take_roles(&unwritable, Some(NONE));
        assert!(roles::compute(dir.path()), "not written");
        assert!(!kept.must_restart(&runtime), "guest paths kept");
        assert!(kept.holds_starts(), "told no `compute`: held");
        // No instance left: still no restart (the agent started again would lose what it was
        // told and start again, and again), and nothing starts.
        runtime.stop(inst.metadata.uid).await.unwrap();
        runtime.forget(&BTreeSet::new()).await;
        assert!(!kept.must_restart(&runtime), "no restart loop");
        assert!(kept.holds_starts());

        // Never told, then told no `compute` that cannot be written: held while an instance
        // remains.
        let none = tempfile::tempdir().unwrap();
        let runtime = Some(FakeRuntime::default());
        started(runtime.as_ref().unwrap()).await;
        let kept = Kept::default();
        kept.load_roles(none.path());
        kept.take_roles(&unwritable, Some(NONE));
        assert!(!kept.must_restart(&runtime));
        assert!(kept.holds_starts());

        // Held for `compute` being removed, then told `compute` that cannot be written: still
        // held.
        let without = tempfile::tempdir().unwrap();
        roles::write(without.path(), &roles::take(NONE).unwrap()).unwrap();
        let kept = Kept::default();
        kept.load_roles(without.path());
        assert!(!kept.must_restart(&runtime));
        assert!(kept.holds_starts());
        kept.take_roles(&unwritable, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        assert!(kept.holds_starts(), "unwritten `compute` releases nothing");

        // `compute` that cannot be written, on a node that keeps no roles: it starts nothing
        // more (no guest paths, no restart) and holds nothing either.
        let kept = Kept::default();
        kept.load_roles(none.path());
        kept.take_roles(&unwritable, Some(COMPUTE));
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        assert!(!kept.holds_starts());

        // Written once the disk takes it: no longer kept aside.
        let kept = Kept::default();
        kept.load_roles(none.path());
        kept.take_roles(&unwritable, Some(NONE));
        assert!(kept.roles().unkept.is_some());
        std::fs::create_dir(dir.path().join("missing")).unwrap();
        kept.take_roles(&unwritable, Some(NONE));
        assert!(kept.roles().unkept.is_none(), "written: cleared");
        assert_eq!(
            roles::read(&dir.path().join("missing")),
            roles::take(NONE).ok()
        );
    }

    /// A node that keeps no roles at all (never told them, under controllers that send none) and
    /// still has instances runs its guest paths and is not held: it starts its instances again
    /// after a restart. Given `compute` back, a held node starts them again too.
    #[tokio::test]
    async fn only_a_node_whose_compute_is_being_removed_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        let runtime = Some(FakeRuntime::default());
        started(runtime.as_ref().unwrap()).await;
        kept.take_roles(&f, None);
        assert!(!kept.must_restart(&runtime));
        assert_eq!(kept.roles().guests, Some(roles::Guests::Held(Some(1))));
        assert!(!kept.holds_starts(), "never told: not held");
        kept.take_roles(&f, Some(NONE));
        assert!(!kept.must_restart(&runtime));
        assert!(kept.holds_starts());
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        assert!(!kept.holds_starts(), "`compute` given back");
    }

    /// #167 PR 6 (owner's decision Q255 b): while the roles kept hold `compute`, a host without
    /// hardware acceleration (no `dev/kvm` under its root, the test of the trait `kvm`) reports
    /// `active` with the error `no_acceleration`; with it, no error. Without `compute`, no error.
    #[test]
    fn the_compute_report_says_when_the_host_has_no_acceleration() {
        use torngat_api::node::{COMPUTE_ERROR_NO_ACCELERATION, ComputeState};
        let dir = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::with_host_root(root.path().to_path_buf());
        let runtime = Some(FakeRuntime::default());
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        assert!(!inventory::accelerated(root.path()));
        let r = kept.compute_report().unwrap();
        assert_eq!(r.state, ComputeState::Active);
        assert_eq!(r.error.as_deref(), Some(COMPUTE_ERROR_NO_ACCELERATION));
        std::fs::create_dir(root.path().join("dev")).unwrap();
        std::fs::write(root.path().join("dev/kvm"), b"").unwrap();
        assert!(inventory::accelerated(root.path()));
        let r = kept.compute_report().unwrap();
        assert_eq!((r.state, r.error), (ComputeState::Active, None));
        std::fs::remove_file(root.path().join("dev/kvm")).unwrap();
        kept.take_roles(&f, Some(NONE));
        let r = kept.compute_report().unwrap();
        assert_ne!(r.state, ComputeState::Active);
        assert_eq!(r.error, None);
    }

    /// Roles that carry the removal of `compute` number 3, its force started.
    const FORCED: &[u8] =
        br#"{"version":1,"roles":[],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
    /// The same removal, its force not started (or withdrawn).
    const UNFORCED: &[u8] =
        br#"{"version":1,"roles":[],"removals":[{"role":"compute","number":3,"forced":false}]}"#;

    /// What the agent keeps, sweeping with `fake`.
    fn sweeping(fake: &FakeSweeper) -> Kept {
        Kept::with_sweeper(std::sync::Arc::new(fake.clone()))
    }

    /// Waits until a sweep of `kept` ends (at most 10 minutes of the test's clock).
    async fn sweep_ends(kept: &Kept) {
        tokio::time::timeout(Duration::from_secs(600), kept.0.sweeps.ended())
            .await
            .unwrap();
    }

    /// What `kept` reports of its compute side: (state, instances, removal, swept, unfinished).
    fn compute_of(
        kept: &Kept,
    ) -> (
        torngat_api::node::ComputeState,
        Option<u64>,
        Option<u64>,
        Option<u64>,
        Option<String>,
    ) {
        let r = kept.compute_report().unwrap();
        (r.state, r.instances, r.removal, r.swept, r.unfinished)
    }

    /// RR-5 (#240): the sweep stops the VMs systemd lists, not those of the node's own list of
    /// instance state: a unit whose instance the node keeps no state of is stopped too, and the
    /// removal is reported swept once the slice is empty.
    #[tokio::test(start_paused = true)]
    async fn the_sweep_stops_a_vm_its_state_list_does_not_have() {
        use torngat_api::node::ComputeState::Held;
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let runtime = Some(FakeRuntime::default());
        let inst = started(runtime.as_ref().unwrap()).await;
        let other = Uuid::now_v7();
        assert!(!runtime.as_ref().unwrap().keeps_state(other));
        let units = [qemu::unit(inst.metadata.uid), qemu::unit(other)];
        let fake = FakeSweeper::with_units(units.iter().map(String::as_str));
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(FORCED));
        assert!(
            !kept.must_restart(&runtime),
            "an instance: guest paths kept"
        );
        sweep_ends(&kept).await;
        assert!(fake.units().is_empty(), "both stopped: {:?}", fake.units());
        assert_eq!(
            compute_of(&kept),
            (Held, Some(1), Some(3), Some(3), None),
            "its state stays: only the controller releases it"
        );
        assert!(runtime.as_ref().unwrap().keeps_state(inst.metadata.uid));
    }

    /// Owner's decision Q462 a: a start counted by `begin_start` before roles that carry the
    /// removal forced are kept keeps the sweep those roles begin from being clean while it runs;
    /// once they are kept, no start begins; the start ended, the next sweep is clean. The check of
    /// the hold and the count are one step under the roles' lock, which the roles are written
    /// under before the sweep is noted.
    #[tokio::test(start_paused = true)]
    async fn a_start_begun_before_forced_roles_keeps_their_sweep_unclean() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let runtime = Some(FakeRuntime::default());
        started(runtime.as_ref().unwrap()).await;
        let fake = FakeSweeper::default();
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        // `compute`: not held.
        let begun = kept.begin_start().unwrap();
        kept.take_roles(&f, Some(FORCED));
        assert!(kept.begin_start().is_none(), "forced roles kept: held");
        assert!(!kept.must_restart(&runtime), "an instance remains");
        sweep_ends(&kept).await;
        let (_, _, removal, swept, unfinished) = compute_of(&kept);
        assert_eq!(
            (removal, swept, unfinished.as_deref()),
            (Some(3), None, Some("units")),
            "a start in flight: not swept"
        );
        begun.end();
        sweep_ends(&kept).await;
        let (_, _, _, swept, unfinished) = compute_of(&kept);
        assert_eq!((swept, unfinished), (Some(3), None), "swept once it ended");
    }

    /// RR-5 (#240, owner's decision Q233 b): every guest is asked first and given 120 s (a pinned
    /// constant), then the units and the slice are stopped, then the slice is read.
    #[tokio::test(start_paused = true)]
    async fn a_forced_stop_gives_each_guest_120_s_then_stops_the_units() {
        use sweep::FakeStep::{Ask, Left, Stop};
        assert_eq!(sweep::FORCED_STOP_GRACE, Duration::from_secs(120));
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeSweeper::with_units(["torngat-vm-a.service", "torngat-vm-b.service"]);
        let kept = sweeping(&fake);
        kept.take_roles(&follow(dir.path()), Some(FORCED));
        sweep_ends(&kept).await;
        assert_eq!(fake.steps(), [Ask(Duration::from_secs(120)), Stop, Left]);
    }

    /// RR-5 (#240): taking roles that carry a removal forced begins the sweep and returns at once:
    /// the session's loop goes on (other roles are taken) while the guests' 120 s run.
    #[tokio::test(start_paused = true)]
    async fn roles_that_begin_a_sweep_do_not_wait_for_it() {
        use sweep::FakeStep::Ask;
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
        fake.hold();
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(FORCED));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(fake.steps(), [Ask(sweep::FORCED_STOP_GRACE)], "it runs");
        kept.take_roles(&f, Some(NONE));
        assert_eq!(roles::read(dir.path()), roles::take(NONE).ok());
        assert_eq!(fake.steps().len(), 1, "still in its guests' step");
        fake.release();
        sweep_ends(&kept).await;
        assert!(
            fake.units().is_empty(),
            "a sweep that began runs to its end"
        );
    }

    /// RR-5 (#240): `swept` only once the kernel lists no process in the slice; before that
    /// `unfinished: units`, and the sweep is tried again (after `SWEEP_RETRY`).
    #[tokio::test(start_paused = true)]
    async fn swept_is_reported_only_when_the_slice_is_empty() {
        use torngat_api::node::ComputeState::Off;
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
        fake.leaving([2]);
        let kept = sweeping(&fake);
        kept.take_roles(&follow(dir.path()), Some(FORCED));
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        sweep_ends(&kept).await;
        assert_eq!(
            compute_of(&kept),
            (Off, Some(0), Some(3), None, Some("units".into()))
        );
        let before = tokio::time::Instant::now();
        sweep_ends(&kept).await;
        assert!(before.elapsed() >= sweep::SWEEP_RETRY, "tried again later");
        assert_eq!(fake.sweeps(), 2);
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
    }

    /// RR-5 (#240, round 1): a slice that cannot be read is never an empty one: no `swept`,
    /// `unfinished: units`, the sweep done again, and `swept` once a read finds it empty.
    #[tokio::test(start_paused = true)]
    async fn a_slice_that_cannot_be_read_is_never_swept() {
        use torngat_api::node::ComputeState::Off;
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
        fake.unreadable(2);
        let kept = sweeping(&fake);
        kept.take_roles(&follow(dir.path()), Some(FORCED));
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        for _ in 0..2 {
            sweep_ends(&kept).await;
            assert_eq!(
                compute_of(&kept),
                (Off, Some(0), Some(3), None, Some("units".into()))
            );
        }
        sweep_ends(&kept).await;
        assert_eq!(fake.sweeps(), 3);
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
    }

    /// RR-5 (#240, round 1): the wait before a sweep is done again doubles at each one that is
    /// not clean, up to `MAX_SWEEP_RETRY`; a removal newly told forced during the wait ends it at
    /// once and starts the waits again.
    #[tokio::test(start_paused = true)]
    async fn the_sweep_waits_longer_each_time_and_a_new_force_wakes_it() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::default();
        fake.unreadable(8);
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(FORCED));
        sweep_ends(&kept).await;
        let mut waits = Vec::new();
        for _ in 0..6 {
            let before = tokio::time::Instant::now();
            sweep_ends(&kept).await;
            waits.push(before.elapsed().as_secs());
        }
        assert_eq!(waits, [10, 20, 40, 80, 160, 300]);
        assert_eq!(sweep::MAX_SWEEP_RETRY, Duration::from_secs(300));
        // Waiting 300 s: newly told forced, it sweeps at once.
        tokio::time::sleep(Duration::from_secs(1)).await;
        kept.take_roles(&f, Some(UNFORCED));
        kept.take_roles(&f, Some(FORCED));
        let before = tokio::time::Instant::now();
        sweep_ends(&kept).await;
        assert_eq!(before.elapsed(), Duration::ZERO, "woken");
        // The waits start again from the first.
        let before = tokio::time::Instant::now();
        sweep_ends(&kept).await;
        assert_eq!(before.elapsed(), sweep::SWEEP_RETRY);
    }

    /// A failure that passes holds the next `Register` back, for longer each time; one that is taken makes
    /// the waits begin again. A failure that would come again holds nothing back.
    #[tokio::test(start_paused = true)]
    async fn the_waits_of_a_failed_register_begin_again_once_one_is_taken() {
        let policy = backoff::Policy::AGENT;
        let mut held = Hold::new(policy);
        let passes = tonic::Status::unavailable("store unavailable, retry");
        for _ in 0..8 {
            assert!(held.failed(&passes));
        }
        assert_eq!(held.waits.drawn_under(), policy.max);
        held.taken();
        assert!(held.failed(&passes));
        assert_eq!(held.waits.drawn_under(), policy.first);
        assert!(held.until.unwrap() <= tokio::time::Instant::now() + policy.first);

        let mut held = Hold::new(policy);
        assert!(!held.failed(&tonic::Status::invalid_argument("malformed")));
        assert!(held.until.is_none());
        // One call cut short, as tonic says it.
        assert!(held.failed(&tonic::Status::unknown("h2 protocol error")));
        assert!(held.until.is_some());
    }

    /// RR-5 (#240, round 2): roles taken again unchanged (as each message of the controller
    /// brings them) do not wake the status loop (`refresh_inventory`); new roles on disk do.
    #[tokio::test(start_paused = true)]
    async fn unchanged_roles_do_not_wake_the_status_loop() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = sweeping(&FakeSweeper::default());
        let woken = async || {
            tokio::time::timeout(Duration::from_secs(1), kept.0.sweeps.changed())
                .await
                .is_ok()
        };
        kept.take_roles(&f, Some(COMPUTE));
        assert!(woken().await, "new roles");
        for _ in 0..3 {
            kept.take_roles(&f, Some(COMPUTE));
        }
        kept.take_roles(&f, None);
        assert!(!woken().await, "the same roles again");
        kept.take_roles(&f, Some(NONE));
        assert!(woken().await, "new roles");
    }

    /// RR-5 (#240, round 1): the report is whole between new roles and the next decision on the
    /// guest paths: roles that drop `compute` and carry its removal forced, taken after a
    /// decision made with `compute`, give a report that passes its checks (not `active` with a
    /// removal).
    #[tokio::test(start_paused = true)]
    async fn the_report_is_whole_between_new_roles_and_the_next_decision() {
        use torngat_api::node::ComputeState::{Active, Held};
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::default();
        fake.hold();
        let kept = sweeping(&fake);
        let runtime = Some(FakeRuntime::default());
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        assert_eq!(compute_of(&kept), (Active, Some(0), None, None, None));
        kept.take_roles(&f, Some(FORCED));
        assert_eq!(compute_of(&kept), (Held, Some(0), Some(3), None, None));
    }

    /// RR-5 (#240): a node that runs no guest path (no instance of its own as far as it knows)
    /// still sweeps through systemd when told a removal forced, then reports it swept.
    #[tokio::test(start_paused = true)]
    async fn a_node_without_guest_paths_still_sweeps() {
        use torngat_api::node::ComputeState::Off;
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
        let kept = sweeping(&fake);
        let none = None::<FakeRuntime>;
        kept.take_roles(&follow(dir.path()), Some(FORCED));
        assert!(!kept.must_restart(&none), "no guest path, none to run");
        sweep_ends(&kept).await;
        assert!(fake.units().is_empty());
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
    }

    /// RR-5 (#240): the node sweeps each time it is newly told a removal forced (after roles that
    /// did not carry it forced), and again when the agent starts with such roles kept.
    #[tokio::test(start_paused = true)]
    async fn a_node_told_forced_again_sweeps_again() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::default();
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(FORCED));
        sweep_ends(&kept).await;
        assert_eq!(fake.sweeps(), 1);
        // The same roles in another form: not newly told.
        let spaced =
            br#"{"version":1,"roles":[ ],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
        kept.take_roles(&f, Some(spaced));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(fake.sweeps(), 1);
        kept.take_roles(&f, Some(UNFORCED));
        kept.take_roles(&f, Some(FORCED));
        sweep_ends(&kept).await;
        assert_eq!(fake.sweeps(), 2, "newly told: swept again");
        // The agent started again, with the roles kept: it sweeps before it reports.
        let again = sweeping(&fake);
        again.load_roles(dir.path());
        sweep_ends(&again).await;
        assert_eq!(fake.sweeps(), 3);
    }

    /// RR-5 (#240): `swept` is reported only while the roles kept carry that removal forced, and
    /// only from a sweep begun since the node was last newly told it.
    #[tokio::test(start_paused = true)]
    async fn swept_is_not_reported_for_a_removal_not_forced() {
        use torngat_api::node::ComputeState::Off;
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::default();
        let kept = sweeping(&fake);
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        kept.take_roles(&f, Some(FORCED));
        sweep_ends(&kept).await;
        assert_eq!(compute_of(&kept).3, Some(3));
        // No longer forced: the removal is reported, not swept.
        kept.take_roles(&f, Some(UNFORCED));
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
        // Forced again: not swept until the new sweep ends.
        fake.hold();
        kept.take_roles(&f, Some(FORCED));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(compute_of(&kept).3, None, "an earlier sweep does not count");
        // Unforced while that sweep runs: it ends, and reports nothing swept.
        kept.take_roles(&f, Some(UNFORCED));
        fake.release();
        sweep_ends(&kept).await;
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
    }

    /// RR-5 (#240): roles that carry a removal of `compute` not forced, or `compute` itself,
    /// begin no sweep; the removal is reported.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_swept_for_a_removal_that_is_not_forced() {
        use torngat_api::node::ComputeState::{Active, Off};
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
        let kept = sweeping(&fake);
        kept.take_roles(&f, Some(UNFORCED));
        assert!(!kept.must_restart(&None::<FakeRuntime>));
        tokio::time::sleep(sweep::FORCED_STOP_GRACE * 2).await;
        assert!(fake.steps().is_empty(), "{:?}", fake.steps());
        assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
        let runtime = Some(FakeRuntime::default());
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        tokio::time::sleep(sweep::FORCED_STOP_GRACE * 2).await;
        assert!(fake.steps().is_empty());
        assert_eq!(compute_of(&kept), (Active, Some(0), None, None, None));
        assert_eq!(fake.units(), ["torngat-vm-a.service"]);
    }

    /// A restart is asked for again until the agent runs what its roles say: it is decided from
    /// what is kept, not from whether the value was looked at before.
    #[test]
    fn a_restart_is_asked_until_it_happens() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        kept.take_roles(&f, Some(COMPUTE));
        assert!(kept.must_restart(&None::<FakeRuntime>));
        kept.take_roles(&f, Some(COMPUTE));
        assert!(
            kept.must_restart(&None::<FakeRuntime>),
            "no restart in between: still asked"
        );
    }

    /// Roles that fail their checks change nothing (the file stays, no restart); roles that
    /// cannot be kept change nothing and are tried again with the next message.
    #[test]
    fn roles_that_fail_or_cannot_be_kept_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        let none = None::<FakeRuntime>;
        kept.take_roles(&f, Some(br#"{"version":2,"roles":[]}"#));
        kept.take_roles(&f, Some(b"{"));
        assert!(!kept.must_restart(&none));
        assert!(!dir.path().join(roles::ROLES_FILE).exists());
        let gone = follow(&dir.path().join("missing"));
        kept.take_roles(&gone, Some(COMPUTE));
        assert!(!kept.must_restart(&none));
        std::fs::create_dir(dir.path().join("missing")).unwrap();
        kept.take_roles(&gone, Some(COMPUTE));
        assert!(kept.must_restart(&none), "tried again");
        assert!(roles::compute(&dir.path().join("missing")));
    }

    /// Without `compute` the node has no runtime (`None`): it runs guests for nothing, lists no
    /// instance and refuses every console.
    #[tokio::test]
    async fn a_node_without_compute_has_no_runtime_and_no_console() {
        let none: Option<FakeRuntime> = None;
        assert!(!none.guests());
        assert_eq!(none.kind(), None);
        assert!(none.running().await.is_empty());
        let uid = Uuid::now_v7();
        assert!(none.console_output(uid, 10).await.is_err());
        assert!(matches!(
            none.console(uid).await,
            Err(hub::AttachError::Failed(_))
        ));
        assert!(none.stop(uid).await.is_err());
        assert!(Some(FakeRuntime::default()).guests());
    }

    /// The ready marker is written by `mark_ready` (a stream's first completed comparison), once
    /// per run: not before, and a later call does not write it again.
    #[test]
    fn the_ready_marker_is_written_once_by_the_first_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("run/ready");
        let kept = Kept::with_ready_file(dir.path().to_path_buf(), marker.clone());
        kept.clear_ready();
        // Registered, not compared: nothing.
        kept.reported(&torngat_api::node::NodeStatus::default());
        assert!(!marker.exists());
        kept.mark_ready();
        assert!(marker.exists());
        // A later comparison does nothing: a marker removed meanwhile is not put back.
        std::fs::remove_file(&marker).unwrap();
        kept.mark_ready();
        assert!(!marker.exists());
        // A new run of the daemon starts with `clear_ready`.
        kept.clear_ready();
        kept.mark_ready();
        assert!(marker.exists());
    }

    /// A marker that cannot be written is not an error for the daemon, and the next comparison
    /// tries again.
    #[test]
    fn a_failed_marker_write_is_tried_again_at_the_next_comparison() {
        let dir = tempfile::tempdir().unwrap();
        // The directory's place is taken by a file.
        std::fs::write(dir.path().join("run"), b"").unwrap();
        let marker = dir.path().join("run/ready");
        let kept = Kept::with_ready_file(dir.path().to_path_buf(), marker.clone());
        kept.mark_ready();
        assert!(!marker.exists());
        std::fs::remove_file(dir.path().join("run")).unwrap();
        kept.mark_ready();
        assert!(marker.exists());
    }

    /// `run_with` removes a marker of an earlier run before any early return: with credentials it
    /// cannot use it returns at once, and the stale marker must be gone.
    #[tokio::test]
    async fn run_with_clears_a_stale_ready_marker_before_it_returns_early() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ready");
        ready::mark(&marker).unwrap();
        let cfg = AgentConfig {
            controller_url: "https://127.0.0.1:1".into(),
            controller_name: "controller.torngat".into(),
            ca_pem: Vec::new(),
            cert_pem: Vec::new(),
            key: NodeKey::File(Vec::new()),
            cert_path: None,
            reconnect: backoff::Policy::AGENT,
            member: None,
            follow: None,
        };
        let root = tempfile::tempdir().unwrap();
        run_with(
            cfg,
            FakeRuntime::default(),
            storage::FileDriver::new(root.path(), 1 << 30, false),
            storage::FakeCrypt::default(),
            import::FakeImageTool::default(),
            net::Off,
            Some(marker.clone()),
        )
        .await;
        assert!(
            !marker.exists(),
            "the stale marker survived an early return"
        );
    }

    #[test]
    fn a_certificate_replaced_on_disk_is_picked_up_only_if_usable() {
        use torngat_pki::{LEAF_LIFETIME, Validity};
        let ca = torngat_pki::Ca::generate().unwrap();
        let n1 = torngat_api::Name::new("n1").unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let issue = |ca: &torngat_pki::Ca, csr: &[u8], n: &torngat_api::Name, v: Validity| {
            ca.sign_node_csr_with(csr, n, v)
                .unwrap()
                .chain_pem
                .into_bytes()
        };
        // Issued now, and a little later (whole seconds: it expires later).
        let at = |secs| Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        let first = issue(&ca, &csr, &n1, at(0));
        let mut cfg = AgentConfig {
            controller_url: "https://127.0.0.1:1".into(),
            controller_name: "controller.torngat".into(),
            ca_pem: ca.cert_pem().as_bytes().to_vec(),
            cert_pem: first.clone(),
            key: NodeKey::File(key.serialize_pem().into_bytes()),
            cert_path: None,
            reconnect: backoff::Policy::AGENT,
            member: None,
            follow: None,
        };
        assert!(renewed_cert(&cfg).is_none(), "no file to look at");
        cfg.cert_path = Some(path.clone());
        assert!(
            renewed_cert(&cfg).is_none(),
            "unreadable: the current one stays"
        );
        std::fs::write(&path, &first).unwrap();
        assert!(renewed_cert(&cfg).is_none(), "the same one");
        // Not usable: the current one stays.
        let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
        let day = time::Duration::days(1);
        for (what, bad) in [
            ("empty", Vec::new()),
            ("no certificate", key.serialize_pem().into_bytes()),
            ("another key", issue(&ca, &other, &n1, at(2))),
            (
                "another node",
                issue(&ca, &csr, &torngat_api::Name::new("n2").unwrap(), at(2)),
            ),
            (
                "another CA",
                issue(&torngat_pki::Ca::generate().unwrap(), &csr, &n1, at(2)),
            ),
            ("older", issue(&ca, &csr, &n1, at(-3600))),
            (
                "expired",
                issue(
                    &ca,
                    &csr,
                    &n1,
                    Validity {
                        not_before: now - day * 2,
                        not_after: now - day,
                    },
                ),
            ),
            (
                "not valid yet",
                issue(
                    &ca,
                    &csr,
                    &n1,
                    Validity {
                        not_before: now + day,
                        not_after: now + day * 400,
                    },
                ),
            ),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(renewed_cert(&cfg).is_none(), "{what}");
            // The same check for a renewed certificate the controller answers with.
            assert!(usable(&cfg, &first, &bad, now).is_err(), "{what}");
        }
        // Renewed: for the same key and name, from the same CA, expiring later.
        let second = issue(&ca, &csr, &n1, at(2));
        assert_eq!(usable(&cfg, &first, &second, now), Ok(()));
        std::fs::write(&path, &second).unwrap();
        let next = renewed_cert(&cfg).unwrap();
        assert_eq!(next.cert_pem, second);
        assert_eq!(next.cert_path, cfg.cert_path);
        assert_eq!(next.controller_url, cfg.controller_url);
        // What it reports holding: the one it would use.
        assert_eq!(
            held_expiry(&cfg),
            Some(
                Validity::of(&first_cert(&second).unwrap())
                    .unwrap()
                    .not_after
            )
        );
    }

    /// #144 step 1, S1-6: a node certificate the controller program relays is written only when
    /// it expires later than the one held (else left, `Ok(false)`) and is [`usable`]; a refusal
    /// leaves the file as it was.
    #[test]
    fn a_relayed_node_certificate_is_taken_only_if_newer_and_usable() {
        use torngat_pki::{LEAF_LIFETIME, Validity};
        let ca = torngat_pki::Ca::generate().unwrap();
        let n1 = torngat_api::Name::new("n1").unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let at = |secs| Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
        let issue = |ca: &torngat_pki::Ca, csr: &[u8], v: Validity| {
            ca.sign_node_csr_with(csr, &n1, v)
                .unwrap()
                .chain_pem
                .into_bytes()
        };
        let first = issue(&ca, &csr, at(0));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        let cfg = AgentConfig {
            controller_url: "https://127.0.0.1:1".into(),
            controller_name: "controller.torngat".into(),
            ca_pem: ca.cert_pem().as_bytes().to_vec(),
            cert_pem: first.clone(),
            key: NodeKey::File(key.serialize_pem().into_bytes()),
            cert_path: Some(path.clone()),
            reconnect: backoff::Policy::AGENT,
            member: None,
            follow: None,
        };
        std::fs::write(&path, &first).unwrap();
        let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
        for (what, bad) in [
            ("no certificate", key.serialize_pem().into_bytes()),
            ("another key", issue(&ca, &other, at(2))),
            (
                "another CA",
                issue(&torngat_pki::Ca::generate().unwrap(), &csr, at(2)),
            ),
        ] {
            assert!(take_node_certificate(&cfg, &path, &bad).is_err(), "{what}");
            assert_eq!(std::fs::read(&path).unwrap(), first, "{what}");
        }
        assert_eq!(
            take_node_certificate(&cfg, &path, &issue(&ca, &csr, at(-3600))),
            Ok(false)
        );
        assert_eq!(take_node_certificate(&cfg, &path, &first), Ok(false));
        assert_eq!(std::fs::read(&path).unwrap(), first);
        let second = issue(&ca, &csr, at(2));
        assert_eq!(take_node_certificate(&cfg, &path, &second), Ok(true));
        assert_eq!(std::fs::read(&path).unwrap(), second);
        assert_eq!(take_node_certificate(&cfg, &path, &second), Ok(false));
    }

    /// The count of `hub::NODE_SESSIONS` stays true: every place that takes a client of the
    /// session's connection for calls of its own is listed here with the streams it may have open.
    /// A scan for `client.clone()`, so a signal: a clone under another name is not seen.
    #[test]
    fn who_calls_on_the_session_s_connection_is_known() {
        // The worker's own (the session's `client`) is one more: a call at a time.
        const KNOWN: [(&str, &str, usize); 8] = [
            ("import.rs", "tool:self.tool.clone(),client:", 0), // for the next one
            ("import.rs", "letmutclient=self.", 2),             // reads of uploads (`UploadTurns`)
            (
                "lib.rs",
                "let_renewal=Aborting(tokio::spawn(keep_certificate_renewed(",
                1,
            ),
            (
                "lib.rs",
                "let_inventory=Aborting(tokio::spawn(refresh_inventory(",
                1,
            ),
            ("lib.rs", "letmuthb=", 1),
            ("lib.rs", "letclient_for_requests=", 1), // `Requests`; the consoles' is below
            ("lib.rs", "letmutreader_client=", 1),    // `Sync`
            (
                "lib.rs",
                "sessions.spawn(console_session(",
                hub::NODE_SESSIONS,
            ),
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut dirs, mut found) = (vec![src.clone()], vec![]);
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                    continue;
                }
                let name = p.strip_prefix(&src).unwrap().to_str().unwrap().to_owned();
                if !name.ends_with(".rs") || name == "testing.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let code = text.split("\nmod tests {").next().unwrap();
                let code = code.lines().filter(|l| !l.trim_start().starts_with("//"));
                let code: String = code.flat_map(str::split_whitespace).collect();
                for (at, _) in code.match_indices("client.clone()") {
                    let before = &code[..at];
                    let from = before.rfind(['{', '}', ';']).map_or(0, |i| i + 1);
                    found.push((name.clone(), before[from..].to_owned()));
                }
            }
        }
        found.sort();
        let mut known = KNOWN.map(|(f, b, _)| (f.to_owned(), b.to_owned()));
        known.sort();
        assert_eq!(found, known, "count its streams: `hub::NODE_SESSIONS`");
        let streams: usize = KNOWN.iter().map(|k| k.2).sum();
        assert_eq!(streams + 1, 24, "of 32, with the worker's");
    }

    /// Nothing the agent drops runs a tool: a daemon stop never stops an instance or closes a
    /// storage mapping, and `torngatd run` ends without dropping the agent at all (`exit_now`).
    /// Every `Drop` in the agent is listed here once reviewed; none starts a process, and none
    /// names a storage or unit tool.
    #[test]
    fn no_drop_in_the_agent_runs_a_tool() {
        const REVIEWED: [&str; 12] = [
            "Aborting",      // aborts a task of this process
            "Attached",      // counts a console session
            "Attestation",   // flushes TPM handles
            "Begun",         // ends a start's count in `sweep::Starts`; runs no tool
            "Conn",          // ends this process's own tpm-helper child
            "Counted",       // counts metadata requests
            "EkReadFails",   // tests only: sets a thread-local flag back
            "FileDisk",      // tests only: unlocks its lock file
            "FormatRunning", // ends a volume format's count in `storage::Formats`; runs no tool
            "Hub",           // aborts its console tasks
            "ProofDone",     // clears the "boot attestation in progress" flag; runs no tool
            "SystemDisk",    // unlocks its lock file; runs no tool
        ];
        const TOOLS: [&str; 9] = [
            "Command::new",
            "cryptsetup",
            "systemctl",
            "systemd-run",
            "dmsetup",
            "lvchange",
            "lvremove",
            "zfs",
            "qemu",
        ];
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let mut all = vec![];
        files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut all,
        );
        let mut found = vec![];
        for f in all {
            let src = std::fs::read_to_string(&f).unwrap();
            let mut rest = src.as_str();
            while let Some(at) = rest.find(" Drop for ") {
                let after = &rest[at + " Drop for ".len()..];
                // Only `impl ... Drop for` lines (not this test's own strings).
                let line = &rest[rest[..at].rfind('\n').map_or(0, |n| n + 1)..at];
                if !line.trim_start().starts_with("impl") {
                    rest = after;
                    continue;
                }
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                // The impl's body: up to the closing brace at its own depth.
                let open = after.find('{').unwrap();
                let mut depth = 0;
                let mut end = open;
                for (i, c) in after[open..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                let body = &after[open..=end];
                for tool in TOOLS {
                    assert!(
                        !body.contains(tool),
                        "{}: Drop for {name} names {tool}",
                        f.display()
                    );
                }
                found.push(name);
                rest = &after[end..];
            }
        }
        found.sort();
        assert_eq!(
            found, REVIEWED,
            "a new Drop in the agent: review it, then list it"
        );
    }

    /// A node with its certificate in a file, and the certificates its CA would renew it with.
    struct Renewing {
        cfg: AgentConfig,
        path: std::path::PathBuf,
        ca: torngat_pki::Ca,
        csr: Vec<u8>,
        now: time::OffsetDateTime,
        _dir: tempfile::TempDir,
    }

    impl Renewing {
        fn new() -> Self {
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
        fn issued(&self, secs: i64) -> Vec<u8> {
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
        fn write_after(&self, after: Duration, pem: Vec<u8>) -> tokio::task::JoinHandle<()> {
            let path = self.path.clone();
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                replace_private(&path, &pem).unwrap();
            })
        }
    }

    /// `wait_for_attempt` for `wait`, from the file as it is now, and how long it took.
    async fn timed_wait(cfg: &AgentConfig, wait: Duration) -> (Option<AgentConfig>, Duration) {
        timed_wait_since(cfg, wait, cert_stamp(cfg)).await
    }

    /// `wait_for_attempt` for `wait`, from the file as it was at `before`, and how long it took.
    async fn timed_wait_since(
        cfg: &AgentConfig,
        wait: Duration,
        before: Option<Stamp>,
    ) -> (Option<AgentConfig>, Duration) {
        let start = tokio::time::Instant::now();
        let next = wait_for_attempt(cfg, wait, before).await;
        (next, start.elapsed())
    }

    /// Written while the node was trying to connect: the next wait ends at its start.
    #[tokio::test(start_paused = true)]
    async fn a_certificate_written_during_an_attempt_ends_the_next_wait_at_once() {
        let r = Renewing::new();
        let before = cert_stamp(&r.cfg);
        let renewed = r.issued(2);
        replace_private(&r.path, &renewed).unwrap();
        let (next, took) = timed_wait_since(&r.cfg, Duration::from_secs(60), before).await;
        assert_eq!(next.unwrap().cert_pem, renewed);
        assert_eq!(took, Duration::ZERO);
    }

    /// A file whose metadata did not change is not read during the wait, only at its end: here
    /// one rewritten in place with a new certificate of the same size and its old modification
    /// time.
    #[tokio::test(start_paused = true)]
    async fn a_file_whose_metadata_did_not_change_is_read_only_at_the_end_of_the_wait() {
        let r = Renewing::new();
        let len = r.cfg.cert_pem.len();
        let renewed = (2..200)
            .map(|secs| r.issued(secs))
            .find(|c| c.len() == len)
            .unwrap();
        let before = cert_stamp(&r.cfg);
        let modified = std::fs::metadata(&r.path).unwrap().modified().unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&r.path)
            .unwrap();
        std::io::Write::write_all(&mut f, &renewed).unwrap();
        f.set_modified(modified).unwrap();
        drop(f);
        assert_eq!(cert_stamp(&r.cfg), before, "the same metadata");
        let wait = Duration::from_secs(10);
        let (next, took) = timed_wait_since(&r.cfg, wait, before).await;
        assert_eq!(took, wait, "not read during the wait");
        assert_eq!(next.unwrap().cert_pem, renewed, "read at its end");
    }

    /// A certificate file removed, or replaced by a directory, during a wait: the wait runs its
    /// course and reads the file once, so warns once (`from_disk`).
    #[tokio::test(start_paused = true)]
    async fn a_certificate_file_gone_during_a_wait_is_read_once() {
        let r = Renewing::new();
        let wait = Duration::from_secs(10);
        let gone: [fn(&std::path::Path); 2] = [
            |p| std::fs::remove_file(p).unwrap(),
            |p| std::fs::create_dir(p).unwrap(),
        ];
        for go in gone {
            let path = r.path.clone();
            let change = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(2500)).await;
                go(&path);
            });
            let mut reads = 0;
            let start = tokio::time::Instant::now();
            let next = wait_reading(Some(&r.path), wait, stamp(&r.path), || {
                reads += 1;
                renewed_cert(&r.cfg)
            })
            .await;
            change.await.unwrap();
            assert!(next.is_none());
            assert_eq!(start.elapsed(), wait);
            assert_eq!(reads, 1);
            let _ = std::fs::remove_dir(&r.path);
        }
        // Unchanged through a wait: read once, at its end, as before each attempt.
        let mut reads = 0;
        let next = wait_reading(Some(&r.path), wait, stamp(&r.path), || {
            reads += 1;
            renewed_cert(&r.cfg)
        })
        .await;
        assert!(next.is_none());
        assert_eq!(reads, 1);
    }

    #[test]
    fn a_certificate_file_is_read_up_to_64_kib() {
        let r = Renewing::new();
        let mut big = r.issued(2);
        assert_eq!(read_bounded(&r.path).unwrap(), r.cfg.cert_pem);
        big.resize(64 * 1024, b'\n');
        replace_private(&r.path, &big).unwrap();
        assert_eq!(read_bounded(&r.path).unwrap(), big);
        big.push(b'\n');
        replace_private(&r.path, &big).unwrap();
        assert!(read_bounded(&r.path).is_err());
        assert!(renewed_cert(&r.cfg).is_none());
    }

    /// #144 7d-2, S1 of the pre-PR review: a session dialed by host name (as `node.json` may
    /// name its controller) never takes its stream from its own controller, the leader, as a
    /// voter: it is compared by the socket address the connection reached, not by the name.
    #[tokio::test]
    async fn a_session_dialed_by_name_never_chooses_its_own_controller_as_voter() {
        let r = Renewing::new();
        // The leader listens at the first address `localhost` resolves to here (127.0.0.1, or
        // ::1 on a host that names only that), which a dial of the name tries first.
        let first = tokio::net::lookup_host("localhost:0")
            .await
            .unwrap()
            .next()
            .unwrap();
        let l = tokio::net::TcpListener::bind(first).await.unwrap();
        let leader = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                drop(s);
            }
        });
        let c = Connector::new(&r.cfg)
            .unwrap()
            .at(&format!("localhost:{}", leader.port()));
        assert!(c.connect().await.is_err(), "no TLS there");
        assert_eq!(c.peer(), Some(leader), "the name reached the leader");
        // Its list marks the leader at the place this node's name chooses, and another voter.
        let other: std::net::SocketAddr = "127.0.0.2:7443".parse().unwrap();
        let mut entries = [other, other];
        entries[controllers::start_of("n1", 2)] = leader;
        let listed: Vec<String> = entries
            .iter()
            .enumerate()
            .map(|(i, a)| {
                format!(
                    r#"{{"node":"ctl-{n}","id":{n},"kind":"controller","address":"{a}","streams":true}}"#,
                    n = i + 1
                )
            })
            .collect();
        let json = format!(r#"{{"version":1,"controllers":[{}]}}"#, listed.join(","));
        let dir = tempfile::TempDir::new().unwrap();
        let f = controllers::Follow {
            loopback: true,
            ..follow(dir.path())
        };
        let kept = Kept::default();
        kept.take_list(&f, Some(json.as_bytes()));
        assert_eq!(
            kept.choose(&f, Some(other)),
            Some(leader),
            "its name's voter"
        );
        assert_eq!(kept.choose(&f, c.peer()), None);
        assert_eq!(
            kept.choose(&f, None),
            None,
            "the session's address not known"
        );
    }

    /// Q206 b: the leader's word that the node is to join the store holds for the rest of the
    /// agent's run, until the agent starts again: a later comparison without it, or with another
    /// instruction, does not undo it.
    #[test]
    fn a_comparison_without_the_join_instruction_keeps_told() {
        let dir = tempfile::TempDir::new().unwrap();
        let f = follow(dir.path());
        let kept = Kept::default();
        let json = br#"{"version":1,"controllers":[{"node":"ctl-1","id":1,"kind":"controller","address":"192.0.2.1:7443","streams":true}]}"#;
        kept.take_list(&f, Some(json));
        let session: std::net::SocketAddr = "192.0.2.9:7443".parse().unwrap();
        assert!(kept.choose(&f, Some(session)).is_some(), "not told");
        kept.told(None);
        let leave = br#"{"id":4,"cluster_uid":"abababababababababababababababab","kind":"non_voting","action":"leave"}"#;
        kept.told(Some(leave));
        assert!(kept.choose(&f, Some(session)).is_some(), "not told yet");
        let join = br#"{"id":4,"cluster_uid":"abababababababababababababababab","kind":"non_voting","action":"join"}"#;
        kept.told(Some(join));
        assert_eq!(kept.choose(&f, Some(session)), None, "told");
        kept.told(None);
        kept.told(Some(leave));
        assert_eq!(kept.choose(&f, Some(session)), None, "still told");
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

    /// A disk that leaves the node's set (#571: another record says its uid) does not leave the running
    /// instance that has it, which goes on, and says what it waits for.
    #[tokio::test]
    async fn a_running_instance_keeps_a_disk_that_leaves_the_set() {
        let inst: Instance = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "vm", "uid": Uuid::now_v7(), "generation": 1,
                         "scope": {"kind": "project", "org": "acme", "project": "web"}},
            "spec": {"vcpus": 1, "memory_mib": 64, "power_state": "running",
                     "disks": [{"volume": "data"}]},
            "status": {},
        }))
        .unwrap();
        let disk = runtime::Disk {
            volume: Uuid::now_v7(),
            path: "/dev/none".into(),
            boot: false,
            size: 1 << 30,
            throttle: Default::default(),
        };
        let runtime = runtime::FakeRuntime::default();
        runtime
            .start(&inst, std::slice::from_ref(&disk))
            .await
            .unwrap();
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        let gone = |_: &Instance| Disks {
            ready: Vec::new(),
            waiting: Some("waiting for volume data".into()),
        };
        // Reported already, so that nothing is sent (no controller here).
        let now = (
            "running".to_owned(),
            1,
            "waiting for volume data".to_owned(),
        );
        let mut reported = Reported::from([(inst.metadata.uid, now)]);
        let waiting = reconcile(
            &mut client,
            &runtime,
            std::slice::from_ref(&inst),
            gone,
            &mut reported,
            |_| holds::Standing::Free,
            || false,
            || None,
            &std::sync::Mutex::default(),
            &mut None,
            &mut std::collections::BTreeMap::new(),
            &mut budget::HeldBack::default(),
        )
        .await
        .unwrap();
        assert!(waiting);
        assert_eq!(runtime.running().await, [inst.metadata.uid]);
        assert_eq!(runtime.disks(inst.metadata.uid), Some(vec![disk]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_certificate_on_disk_ends_the_wait_within_a_second() {
        let r = Renewing::new();
        let renewed = r.issued(2);
        let writer = r.write_after(Duration::from_millis(2500), renewed.clone());
        let (next, took) = timed_wait(&r.cfg, Duration::from_secs(60)).await;
        writer.await.unwrap();
        assert_eq!(next.unwrap().cert_pem, renewed);
        // Seen at the first look after it was written.
        assert_eq!(took, Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_new_certificate_the_wait_runs_its_course() {
        let r = Renewing::new();
        let wait = Duration::from_secs(10);
        // Nothing written.
        let (next, took) = timed_wait(&r.cfg, wait).await;
        assert!(next.is_none());
        assert_eq!(took, wait);
        // Written again the same (a new file: another inode, another time), then an unusable one.
        let other_ca = torngat_pki::Ca::generate().unwrap();
        let unusable = other_ca
            .sign_node_csr_with(&r.csr, &torngat_api::Name::new("n1").unwrap(), {
                torngat_pki::Validity::starting(r.now, torngat_pki::LEAF_LIFETIME)
            })
            .unwrap()
            .chain_pem
            .into_bytes();
        let same = r.write_after(Duration::from_millis(2500), r.cfg.cert_pem.clone());
        let bad = r.write_after(Duration::from_millis(5500), unusable);
        let (next, took) = timed_wait(&r.cfg, wait).await;
        same.await.unwrap();
        bad.await.unwrap();
        assert!(next.is_none());
        assert_eq!(took, wait);
        // No file to look at: a plain wait.
        let mut cfg = r.cfg.clone();
        cfg.cert_path = None;
        let (next, took) = timed_wait(&cfg, wait).await;
        assert!(next.is_none());
        assert_eq!(took, wait);
    }

    /// Once the new certificate is in use, the file wakes the wait again only for one that expires
    /// later still: one going back to the old one, or written again, does not.
    #[tokio::test(start_paused = true)]
    async fn a_certificate_wakes_the_wait_once() {
        let r = Renewing::new();
        let first = r.cfg.cert_pem.clone();
        let second = r.issued(2);
        let writer = r.write_after(Duration::from_millis(500), second.clone());
        let (next, _) = timed_wait(&r.cfg, Duration::from_secs(60)).await;
        writer.await.unwrap();
        let cfg = next.unwrap();
        assert_eq!(cfg.cert_pem, second);
        // In use now: the next wait runs its course, though the file changes back and forth.
        let wait = Duration::from_secs(10);
        let back = r.write_after(Duration::from_millis(2500), first);
        let again = r.write_after(Duration::from_millis(5500), second.clone());
        let (next, took) = timed_wait(&cfg, wait).await;
        back.await.unwrap();
        again.await.unwrap();
        assert!(next.is_none());
        assert_eq!(took, wait);
        // A later one wakes it again.
        let third = r.issued(4);
        let writer = r.write_after(Duration::from_millis(1500), third.clone());
        let (next, took) = timed_wait(&cfg, wait).await;
        writer.await.unwrap();
        assert_eq!(next.unwrap().cert_pem, third);
        assert_eq!(took, Duration::from_secs(2));
    }

    #[test]
    fn concurrent_writers_never_leave_an_empty_or_mixed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        // Contents of different lengths: a mix or a cut would show.
        let contents: Vec<Vec<u8>> = (1..=4u8)
            .map(|i| vec![b'a' + i; 4096 * usize::from(i)])
            .collect();
        replace_private(&path, &contents[0]).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let (path, contents, stop) = (path.clone(), contents.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let got = std::fs::read(&path).unwrap();
                    assert!(contents.contains(&got), "a file of {} bytes", got.len());
                }
            })
        };
        let writers: Vec<_> = contents
            .iter()
            .cloned()
            .map(|c| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        replace_private(&path, &c).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reader.join().unwrap();
        assert!(contents.contains(&std::fs::read(&path).unwrap()));
    }

    #[test]
    fn an_older_certificate_never_replaces_a_later_one() {
        use torngat_pki::{LEAF_LIFETIME, Validity};
        let ca = torngat_pki::Ca::generate().unwrap();
        let n1 = torngat_api::Name::new("n1").unwrap();
        let csr = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let issue = |secs| {
            let v = Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
            ca.sign_node_csr_with(&csr, &n1, v)
                .unwrap()
                .chain_pem
                .into_bytes()
        };
        let (older, later) = (issue(0), issue(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        assert!(replace_certificate(&path, &later).unwrap(), "no file yet");
        assert!(!replace_certificate(&path, &older).unwrap());
        assert!(!replace_certificate(&path, &later).unwrap(), "the same");
        assert_eq!(std::fs::read(&path).unwrap(), later);
        assert!(replace_certificate(&path, b"junk").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), later);
        // A file that is not a certificate is replaced.
        std::fs::write(&path, b"").unwrap();
        assert!(replace_certificate(&path, &older).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), older);
    }

    #[test]
    fn another_process_writes_through_a_temp_file_of_its_own() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let n1 = torngat_api::Name::new("n1").unwrap();
        let pem = ca.issue_node(&n1).unwrap().chain_pem.into_bytes();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pem");
        // The running process's temp file is in the way: not used.
        std::fs::create_dir(dir.path().join("node.pem.tmp")).unwrap();
        // Left by a process that is gone (above any pid Linux gives), and by one that runs (this
        // one's parent): only the first is removed. Other names are left alone.
        let gone = dir.path().join("node.pem.4194305.tmp");
        let alive = dir.path().join(format!(
            "node.pem.{}.tmp",
            std::os::unix::process::parent_id()
        ));
        let other = dir.path().join("node.pem.x1.tmp");
        for f in [&gone, &alive, &other] {
            std::fs::write(f, b"half").unwrap();
        }
        assert!(replace_certificate_apart(&path, &pem).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), pem);
        assert!(!gone.exists());
        assert!(alive.exists() && other.exists());
        let own = dir
            .path()
            .join(format!("node.pem.{}.tmp", std::process::id()));
        assert!(!own.exists(), "renamed into place");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_write_that_fails_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        // The target is a directory with something in it: the rename fails.
        let path = dir.path().join("node.key");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), b"x").unwrap();
        let tmp = dir.path().join("node.key.tmp");
        assert!(write_replacing(&path, b"secret", &tmp).is_err());
        assert!(!tmp.exists(), "the temp file is removed on failure");
    }

    #[test]
    fn after_a_renewal_the_next_attempt_waits_at_least_a_minute() {
        let at = |s| time::OffsetDateTime::from_unix_timestamp(s).unwrap();
        let v = torngat_pki::Validity {
            not_before: at(0),
            not_after: at(3_000_000),
        };
        // Already due on this clock: not again at once.
        assert_eq!(wait_after_renewal(&v, at(2_500_000)), RENEW_RETRY_MIN);
        // Otherwise until it is due, at most an hour at a time.
        assert_eq!(
            wait_after_renewal(&v, at(1_999_000)),
            Duration::from_secs(1000)
        );
        assert_eq!(wait_after_renewal(&v, at(0)), Duration::from_secs(3600));
    }

    #[test]
    fn failed_renewals_are_retried_doubling_up_to_an_hour() {
        let mut waits = vec![RENEW_RETRY_MIN];
        for _ in 0..8 {
            let last = *waits.last().unwrap();
            waits.push(next_retry(last));
        }
        let minutes: Vec<u64> = waits.iter().map(|d| d.as_secs() / 60).collect();
        assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[test]
    fn renewal_waits_for_two_thirds_of_the_lifetime() {
        let at = |s| time::OffsetDateTime::from_unix_timestamp(s).unwrap();
        let v = torngat_pki::Validity {
            not_before: at(0),
            not_after: at(3_000_000),
        };
        // Due at 2,000,000 s; waits are at most an hour.
        assert_eq!(renewal_wait(&v, at(0)), Duration::from_secs(3600));
        assert_eq!(renewal_wait(&v, at(1_999_000)), Duration::from_secs(1000));
        assert_eq!(renewal_wait(&v, at(2_000_000)), Duration::ZERO);
        assert_eq!(renewal_wait(&v, at(4_000_000)), Duration::ZERO, "expired");
    }

    #[test]
    fn the_transport_takes_the_largest_object() {
        let largest = sync::MAX_OBJECT_BYTES + sync::MAX_ID_BYTES + 1024;
        assert!(MAX_DOWN_MESSAGE > largest, "{MAX_DOWN_MESSAGE} > {largest}");
    }

    #[test]
    fn sanitize_bounds_and_strips() {
        assert_eq!(sanitize("a\nb\tc"), "a b c");
        let long = "é".repeat(2000);
        let s = sanitize(&long);
        assert!(s.len() <= MAX_MESSAGE && s.chars().all(|c| c == 'é'));
    }

    /// Storage begins no step (#503 PR 2s, and the image part of a pass does not begin, which asks
    /// the same): while the newest view is of the worker's stream and assigns storage it is that
    /// view's, otherwise `None`: a view of another stream, a view without storage, no view, or
    /// the reader ended (its sender dropped), even with a last view of the right stream.
    #[test]
    fn storage_has_no_view_once_the_reader_ended_or_on_another_stream() {
        use std::sync::Arc;
        let view = |stream, assigned: Option<Arc<storage::Assigned>>| {
            Some(Arc::new(View {
                stream,
                instances: Vec::new(),
                holds: Default::default(),
                assigned,
                networks: None,
                member: None,
            }))
        };
        let assigned = Arc::new(storage::Assigned::default());
        let (tx, rx) = tokio::sync::watch::channel(None);
        assert!(storage_view(&rx, 1).is_none(), "no view");
        tx.send_replace(view(1, Some(assigned.clone())));
        let got = storage_view(&rx, 1).unwrap();
        assert!(Arc::ptr_eq(&got, &assigned), "the newest view's storage");
        assert!(storage_view(&rx, 2).is_none(), "a view of another stream");
        tx.send_replace(view(2, None));
        assert!(storage_view(&rx, 2).is_none(), "a view without storage");
        tx.send_replace(view(2, Some(assigned)));
        assert!(storage_view(&rx, 2).is_some());
        drop(tx);
        assert!(storage_view(&rx, 2).is_none(), "the reader ended");
    }
}

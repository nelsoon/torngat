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
mod certs;
mod connect;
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
mod kept;
pub mod metadata;
pub mod net;
mod netns;
pub mod qemu;
pub mod qmp;
pub mod ready;
mod reconcile;
mod register;
mod requests;
pub mod roles;
pub mod router;
pub mod runtime;
mod session;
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

use std::time::Duration;

use torngat_proto::protocol::{Mismatch, Speaks};
use torngat_proto::v1::BootQuote;
use uuid::Uuid;

pub use certs::{
    RENEW_RETRY_MAX, RENEW_RETRY_MIN, replace_certificate, replace_certificate_apart,
    replace_private, take_node_certificate,
};
use certs::{cert_stamp, wait_for_attempt};
pub(crate) use certs::{usable, validity_of};
pub(crate) use connect::dial;
use connect::round;
pub use connect::{
    Connector, KEEPALIVE, MAX_DOWN_MESSAGE, connect, member_certificates, member_certificates_with,
    to_leader,
};
pub(crate) use kept::Aborting;
pub use kept::Kept;
pub use reconcile::{Run, instance_gives_back, reconcile, sanitize, sanitize_to};
use register::speaks_of;
pub use runtime::{Disk, FakeRuntime, Runtime};
pub use session::{Ended, session};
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
            attachment: storage::Attachment::writable("/dev/none"),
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

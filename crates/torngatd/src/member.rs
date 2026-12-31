//! This node's membership of the store's Raft group: its section of `node.json`, the check of its
//! store's cluster uid, its peer certificate, its peer listener, and what it does with what the
//! controller tells it (`torngat_api::node::MemberInstruction`, in its `Sync` stream).
//!
//! - Every member's peer certificate is for its own member key (`member/peer.key`,
//!   [`crate::member_key`]), never the node key; the leader pins that key for the member's Raft id
//!   at the first issuance (#144, S1-3).
//! - The controller `init` makes is member 1, the one `restore` makes a member under a new id; its
//!   section is written with its store, its member key's pin with its record. It signs its own peer
//!   certificate with the cluster CA it holds.
//! - A node told to join as a non-voting member (or as a controller that does not vote yet, which
//!   takes part in Raft as a learner exactly as a standby does) gets its first peer certificate
//!   from the controller (`IssueMemberCertificates`, with a CSR of its member key, through its
//!   control connection) and renews it on its peer connection to the leader
//!   (`Cluster.RenewPeer`), or through the control connection again once it expired; it makes an
//!   empty store directory with the cluster uid, and writes
//!   its section last (with the leader to take its first data from), then `torngatd` restarts
//!   (instances run in units of their own and are not touched). From then on `run` opens its store
//!   on the peer transport and its listener. The leader named is taken once: the section's
//!   `bootstrap` is removed for good once the store has applied its own addition to the
//!   membership (not at its first data, Q125 a), and a member whose section has
//!   none and whose store knows no voter (it lost its store) does not start Raft: it is renewed
//!   (`torngat member renew`) and joins again under a new Raft id.
//! - A node told that its membership is removed writes its section away first, then wipes its
//!   store, its member certificates and its member key, and restarts as a plain node. A store
//!   directory left without a section (a crash in between, or a join cut short) is wiped when
//!   `run` starts, the member key kept ([`wipe`]).
//!
//! A store whose cluster uid is not the section's never starts Raft.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberAction, MemberInstruction, MemberKind, MemberLeader};
use torngat_pki::{Ca, PeerCert};
use torngat_store::{ClusterUid, NodeId};

use crate::member_key::MemberKey;
use crate::seam_sockets::{PLATFORM, SERVE};
use crate::{NodeConfig, Res, Role};

/// The format version of `node.json`'s member section.
pub(crate) const VERSION: u32 = 1;

/// Where a member keeps its peer certificate (chain, PEM), its member key
/// ([`crate::member_key`]) and the controller program's own copy of its membership
/// ([`crate::kept`]): wiped with its store.
pub(crate) const MEMBER_DIR: &str = "member";
const PEER_FILE: &str = "peer.pem";

/// A peer certificate is renewed once this share of its life has passed (as node certificates).
const RENEW_AT: f64 = 2.0 / 3.0;
/// The wait before a failed renewal or a failed request is tried again.
const RETRY: Duration = Duration::from_secs(60);
/// The longest a renewal on the peer connection waits for the leader's answer.
const RENEW_WAIT: Duration = Duration::from_secs(10);

/// `node.json`'s member section: this node's membership of the store's Raft group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberConfig {
    pub version: u32,
    /// Its Raft id.
    pub id: NodeId,
    /// The cluster uid of its store (32 lowercase hex digits).
    pub cluster: String,
    pub kind: MemberKind,
    /// Its peer listener (a non-voting member: as its instruction said; the first controller
    /// takes its own from its record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// The leader its first data comes from, until its store has applied its own addition; then
    /// removed for good.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<MemberLeader>,
}

impl MemberConfig {
    /// A controller's that `init` or `restore` made: member `id` of the cluster `uid`, a voter.
    pub(crate) fn controller(id: NodeId, uid: ClusterUid) -> Self {
        Self {
            version: VERSION,
            id,
            cluster: uid.to_string(),
            kind: MemberKind::Controller,
            address: None,
            bootstrap: None,
        }
    }

    pub(crate) fn uid(&self) -> Res<ClusterUid> {
        parse_uid(&self.cluster)
            .ok_or_else(|| "node.json: the member section's cluster is not a uid".into())
    }
}

/// `node.json`'s mark of an ended membership (`cleared_member`): this node holds nothing of any
/// membership of that cluster at that id or below. Written in the same replace of `node.json` that
/// removes the section, by every end of a membership (RR-2, #240: a leave, with the id it was
/// told; a join of a later id M, with M - 1; the `left` of a controller recovered alone, with the
/// id held: [`end`], [`act_as_controller`], [`leave_as_controller`]) and by `torngatd member
/// reset` (the id held, or the mark already there). A join of that cluster at that id or a lower
/// one is stale, so that a node does not join again under an id whose log it no longer has. A join
/// of another cluster, or of a higher id of that cluster, is taken and removes the mark. Same
/// version as the member section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cleared {
    pub version: u32,
    /// The cluster uid of the membership cleared (32 lowercase hex digits).
    pub cluster: String,
    /// Its Raft id.
    pub id: NodeId,
}

impl Cleared {
    /// The mark of member `m`'s copy, cleared.
    pub(crate) fn of(m: &MemberConfig) -> Self {
        Self {
            version: VERSION,
            cluster: m.cluster.clone(),
            id: m.id,
        }
    }

    /// The mark an instruction of `cluster` that ends a membership leaves ([`ends`]): a leave's
    /// own id (the one held or a later one), or the id below a later join's.
    fn told(cluster: &str, action: MemberAction, told: NodeId) -> Self {
        Self {
            version: VERSION,
            cluster: cluster.to_owned(),
            id: match action {
                MemberAction::Leave => told,
                MemberAction::Join => told.saturating_sub(1),
            },
        }
    }

    /// Whether a join of `cluster` at `id` is one of the cleared membership's (stale). A mark of
    /// another version never reaches here: `node.json` with one is refused at start ([`of`]).
    fn covers(&self, cluster: &str, id: NodeId) -> bool {
        self.cluster == cluster && id <= self.id
    }
}

/// A cluster uid written as 32 lowercase hex digits.
pub(crate) fn parse_uid(s: &str) -> Option<ClusterUid> {
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut uid = [0u8; 16];
    for (i, b) in uid.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(ClusterUid::from_bytes(uid))
}

/// The member section of `cfg`, checked: of this version, a uid, a controller's on a controller
/// node, and a non-voting member's or a controller's (one that does not vote yet, a learner made
/// by the role `controller`) on any other. A controller node must have one. A mark of a cleared
/// membership (`cleared_member`) of another version is refused.
pub(crate) fn of(cfg: &NodeConfig) -> Res<Option<&MemberConfig>> {
    // A mark of a cleared membership that this release does not read is refused, as a member
    // section of another version is: a join it should have kept out would be taken.
    if let Some(c) = &cfg.cleared_member
        && c.version != VERSION
    {
        return Err(format!(
            "node.json: the mark of a cleared membership (cleared_member) has version {}, \
             unknown to this release (it reads {VERSION})",
            c.version
        )
        .into());
    }
    let Some(m) = &cfg.member else {
        return match cfg.role {
            Role::Controller => Err(
                "node.json has no member section: this controller was set up by an earlier \
                 version, which this one does not run (set it up again)"
                    .into(),
            ),
            Role::Agent => Ok(None),
        };
    };
    if m.version != VERSION {
        return Err(format!(
            "node.json: member section version {} is unknown to this release (it reads {VERSION})",
            m.version
        )
        .into());
    }
    m.uid()?;
    if cfg.role == Role::Controller && m.kind != MemberKind::Controller {
        return Err("node.json: the member section's kind is not this node's role".into());
    }
    Ok(Some(m))
}

pub(crate) fn store_dir(data: &Path) -> PathBuf {
    data.join("store")
}

/// The store's cluster uid, which must be `m`'s: a store without one, or of another cluster, never
/// starts Raft.
pub(crate) fn check_cluster(data: &Path, m: &MemberConfig) -> Res<ClusterUid> {
    let dir = store_dir(data);
    let want = m.uid()?;
    let file = dir.join(torngat_store::cluster::FILE);
    match ClusterUid::read(&dir).map_err(|e| format!("{}: {e}", file.display()))? {
        Some(uid) if uid == want => Ok(uid),
        Some(uid) => Err(format!(
            "{}: the store is of cluster {uid}, not of this node's cluster {want} (node.json): \
             Raft is not started",
            dir.display()
        )
        .into()),
        None => Err(format!(
            "{}: the store has no cluster uid (it was lost or never made): Raft is not started; \
             renew this member (`torngat member renew <node>` on the controller)",
            dir.display()
        )
        .into()),
    }
}

/// A chain in PEM as rustls takes it.
fn chain_der(pem: &str) -> Res<Vec<CertificateDer<'static>>> {
    Ok(torngat_pki::pem_certs(pem.as_bytes())?
        .into_iter()
        .map(CertificateDer::from)
        .collect())
}

fn not_after(chain: &[CertificateDer<'_>]) -> Res<OffsetDateTime> {
    let leaf = chain.first().ok_or("an empty certificate chain")?;
    Ok(torngat_pki::Validity::of(leaf)?.not_after)
}

/// Where this member's peer certificates come from.
pub(crate) enum Issuer {
    /// The cluster CA, held here (the first controller): for this node's name.
    Ca(Arc<Ca>, Name),
    /// The controller (`IssueMemberCertificates`, which the agent makes for the controller
    /// program on its control connection: `peer_certificate` of the local protocol), for member
    /// `id` of node `name`; kept in `data`'s member directory.
    Agent(Arc<crate::program::Agent>, PathBuf, Name, NodeId),
}

impl Issuer {
    /// A new peer certificate chain for `key` (this member's own): signed here with the CA, or
    /// asked of the controller through the agent (`IssueMemberCertificates`, with a CSR of `key`):
    /// the first one of a membership, and one asked again once the one held expired. The
    /// controller's is kept only once it is a peer certificate of this node for `key`.
    async fn issue(&self, key: &MemberKey) -> Res<Vec<CertificateDer<'static>>> {
        match self {
            Issuer::Ca(ca, name) => {
                let issued = ca.sign_peer(name, key.spki(), OffsetDateTime::now_utc())?;
                chain_der(&issued.chain_pem)
            }
            Issuer::Agent(agent, data, name, id) => {
                let pem = agent.peer_certificate(*id, &key.csr()?).await?;
                keep(data, name, key, &pem)
            }
        }
    }

    /// A renewal of the certificate held (valid until `until`) for `key`: signed here with the CA;
    /// asked of the leader on this member's peer connection (`wired`, `Cluster.RenewPeer`) while
    /// the one held is valid; through the control connection ([`Issuer::issue`]) once it expired.
    pub(crate) async fn renew(
        &self,
        key: &MemberKey,
        wired: Option<&torngat_peer::Wired>,
        until: OffsetDateTime,
    ) -> Res<Vec<CertificateDer<'static>>> {
        match (self, wired) {
            (Issuer::Agent(_, data, name, _), Some(w)) if OffsetDateTime::now_utc() < until => {
                let pem =
                    torngat_peer::renew::renew(&w.dialer, &w.store, key.csr()?, RENEW_WAIT).await?;
                keep(data, name, key, &pem)
            }
            _ => self.issue(key).await,
        }
    }

    /// The certificate kept on disk, if this issuer keeps one, it is a peer certificate for `key`
    /// and it is valid now.
    fn kept(&self, key: &MemberKey) -> Option<Vec<CertificateDer<'static>>> {
        let Issuer::Agent(_, data, name, _) = self else {
            return None;
        };
        let pem = std::fs::read_to_string(data.join(MEMBER_DIR).join(PEER_FILE)).ok()?;
        let chain = chain_der(&pem).ok()?;
        let leaf = chain.first()?;
        if !peer_cert_for(leaf, key, name).ok()? {
            return None;
        }
        torngat_pki::Validity::of(leaf)
            .ok()?
            .contains(OffsetDateTime::now_utc())
            .then_some(chain)
    }
}

/// Whether `leaf` is a peer certificate of node `ours` (`Err` if it is not a peer certificate or
/// names another node) for `key` (`false` for another key).
fn peer_cert_for(leaf: &[u8], key: &MemberKey, ours: &Name) -> Res<bool> {
    let name = torngat_pki::member::peer_name(leaf)?;
    if name != *ours {
        return Err(format!("a peer certificate for node {name}, not {ours}").into());
    }
    Ok(torngat_pki::digest_eq(
        &torngat_pki::spki_sha256(leaf)?,
        &key.spki_sha256(),
    ))
}

/// `pem`, a peer certificate chain the controller issued, kept in `data`'s member directory once
/// its leaf is a peer certificate of node `name` for `key`.
fn keep(data: &Path, name: &Name, key: &MemberKey, pem: &str) -> Res<Vec<CertificateDer<'static>>> {
    let chain = chain_der(pem)?;
    let leaf = chain.first().ok_or("an empty peer certificate chain")?;
    if !peer_cert_for(leaf, key, name)? {
        return Err(
            "the controller issued a peer certificate for another key than this member's own"
                .into(),
        );
    }
    let dir = data.join(MEMBER_DIR);
    crate::private_dir(&dir)?;
    crate::replace_private(&dir.join(PEER_FILE), pem.as_bytes())?;
    Ok(chain)
}

/// This member's peer certificate for `key`: the one kept if it is valid, else a new one; and when
/// it expires.
pub(crate) async fn peer_cert(
    issuer: &Issuer,
    key: &MemberKey,
) -> Res<(Arc<PeerCert>, OffsetDateTime)> {
    let chain = match issuer.kept(key) {
        Some(c) => c,
        None => issuer.issue(key).await?,
    };
    let until = not_after(&chain)?;
    Ok((Arc::new(PeerCert::new(chain, key.tls_key()?)?), until))
}

/// Renews `cert` (expiring at `until`) once two thirds of its life have passed, for ever: on the
/// peer connection of `wired` while it is valid (a member that does not hold the CA), else as
/// [`Issuer::renew`] says.
pub(crate) async fn renew(
    issuer: Issuer,
    key: MemberKey,
    cert: Arc<PeerCert>,
    mut until: OffsetDateTime,
    wired: Option<Arc<torngat_peer::Wired>>,
) {
    loop {
        let life = torngat_pki::member::MEMBER_LIFETIME;
        let due = until - life + life * RENEW_AT;
        let wait = (due - OffsetDateTime::now_utc()).max(time::Duration::ZERO);
        tokio::time::sleep(wait.try_into().unwrap_or(RETRY)).await;
        let renewed = async {
            let chain = issuer.renew(&key, wired.as_deref(), until).await?;
            let next = not_after(&chain)?;
            cert.replace(chain)?;
            Res::Ok(next)
        };
        match renewed.await {
            Ok(next) => {
                tracing::info!(not_after = %next, "peer certificate renewed");
                until = next;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot renew the peer certificate: tried again later");
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

/// The bootstrap leader as the peer transport takes it.
pub(crate) fn bootstrap(l: &MemberLeader) -> torngat_peer::Bootstrap {
    torngat_peer::Bootstrap {
        leader: torngat_peer::Member {
            id: l.id,
            node: l.node.clone(),
            address: l.address,
            spki_sha256: l.spki_sha256.clone(),
            kind: torngat_peer::Kind::Controller,
            removed: false,
            learns: false,
            removing: false,
        },
    }
}

/// Serves `listener` on `address` until `stop`, binding again after a failure (every 10 s, logged).
pub(crate) async fn listen(
    listener: impl Fn() -> torngat_peer::listen::PeerListener,
    address: impl Fn() -> Option<SocketAddr>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let stopped = |mut s: tokio::sync::watch::Receiver<bool>| async move {
        let _ = s.wait_for(|v| *v).await;
    };
    loop {
        // The address its record gives.
        let wait = match address() {
            None => Duration::from_secs(1),
            Some(addr) => {
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(tcp) => {
                        tracing::info!(%addr, "peer listener up");
                        match listener().serve(tcp, stopped(stop.clone())).await {
                            Ok(()) => return,
                            Err(e) => tracing::error!(%addr, error = %e, "peer listener stopped"),
                        }
                    }
                    Err(e) => tracing::error!(%addr, error = %e,
                        "cannot listen on the peer address (it must be one of this node's own \
                         addresses): tried again in 10 s"),
                }
                Duration::from_secs(10)
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stopped(stop.clone()) => return,
        }
    }
}

/// Held while `node.json`'s member section is written: the bootstrap latch (written by the agent
/// from the controller program's report) and an instruction never write over each other.
static SECTION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Rewrites `node.json` with `member` as its member section.
pub(crate) fn write_section(
    data: &Path,
    cfg: &NodeConfig,
    member: Option<MemberConfig>,
) -> Res<()> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cfg = NodeConfig {
        member,
        ..cfg.clone()
    };
    crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)
}

/// Changes the member section of `node.json` as it is on disk now (not as `run` read it), under
/// the lock every write of the section takes: `change` says whether to write, and what to answer.
/// `None` without a section.
fn update_section<T>(
    data: &Path,
    change: impl FnOnce(&mut MemberConfig) -> (bool, T),
) -> Res<Option<T>> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(data)?;
    let Some(m) = cfg.member.as_mut() else {
        return Ok(None);
    };
    let (write, answer) = change(m);
    if write {
        crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    }
    Ok(Some(answer))
}

/// Removes the bootstrap leader from member `id`'s section, if `node.json` still holds that
/// membership: from now on the member takes data only from the voters its store knows. The agent
/// does it when the controller program reports that member's store has applied its own addition.
pub(crate) fn clear_bootstrap(data: &Path, id: NodeId) -> Res<()> {
    update_section(data, |m| {
        let clear = m.id == id && m.bootstrap.is_some();
        if clear {
            m.bootstrap = None;
        }
        (clear, ())
    })?;
    Ok(())
}

/// What a corrected address did to member `id`'s section ([`correct_address`]).
#[derive(Debug, PartialEq, Eq)]
enum Address {
    /// The section has that address already, or another membership.
    Same,
    /// The section takes it: the member has no data yet.
    Moved,
    /// The member has data (its first leader is gone from its section): it keeps this one.
    Kept(Option<SocketAddr>),
}

/// Member `id` told that its address is `address`: taken only while its section still names its
/// first leader (it has no data yet), decided from the section on disk.
fn correct_address(data: &Path, id: NodeId, address: Option<SocketAddr>) -> Res<Address> {
    let answer = update_section(data, |m| {
        if m.id != id || m.address == address {
            (false, Address::Same)
        } else if m.bootstrap.is_some() {
            m.address = address;
            (true, Address::Moved)
        } else {
            (false, Address::Kept(m.address))
        }
    })?;
    Ok(answer.unwrap_or(Address::Same))
}

/// Member `id`'s section made a controller's (it was a standby's and is told it is a controller,
/// same id); whether it changed. Never the other way: a controller becomes a standby again only
/// under a new id.
fn promote(data: &Path, id: NodeId) -> Res<bool> {
    let changed = update_section(data, |m| {
        let promote = m.id == id && m.kind == MemberKind::NonVoting;
        if promote {
            m.kind = MemberKind::Controller;
        }
        (promote, promote)
    })?;
    Ok(changed == Some(true))
}

/// What the controller program runs a member that does not vote with (#144 step 1, S1-6): its
/// directory (where its member key is, [`crate::member_key`]), the cluster CA's certificate,
/// where member `id`'s peer certificates come from, how it asks the agent for its controller
/// certificate (a controller member that does not vote yet), and what it reports to the agent.
pub(crate) struct StandbyCtx {
    pub data: PathBuf,
    pub ca_der: Vec<u8>,
    pub issuer: Box<dyn Fn(NodeId) -> Issuer + Send + Sync>,
    /// `None`: it does not ask (tests that play the controller themselves).
    pub promotion: Option<Arc<crate::program::Agent>>,
    pub reports: crate::program::Reports,
    /// How many times its store could not start (each is logged, then tried again).
    pub failed_starts: Arc<std::sync::atomic::AtomicUsize>,
    /// Its serving program's socket (#144 S2-6e): the node's name, where the socket is, and this
    /// run of the controller program. `None`: it serves none (the agent's own tests of a member).
    pub seam: Option<(
        Name,
        crate::seam_sockets::SeamAt,
        torngat_seam::server::Program,
    )>,
    /// When a member with no data asks the leader it was named which leader it follows (#404).
    pub ask: torngat_peer::leader::AskTiming,
}

/// How often a member reads the cluster level from its own replica.
pub(crate) const LEVEL_EVERY: Duration = Duration::from_secs(5);

/// Makes `protocol`'s active number the one the level stored in `store` maps to. A store without
/// a level (or one this version does not read) leaves the number as it is: the lowest the member
/// accepts, which `Wired::open` sets before Raft starts ([`torngat_peer::Protocol::start_low`]).
pub(crate) async fn apply_level(
    store: &torngat_store::Store,
    protocol: &torngat_peer::Protocol,
) -> Res<()> {
    if let Some(stored) = torngat_peer::stored_level(store).await? {
        protocol.set_active(torngat_members::level::peer_protocol(stored.level))?;
    }
    Ok(())
}

/// [`apply_level`] every [`LEVEL_EVERY`], until the store has closed. A failure is logged once
/// until it passes.
pub(crate) async fn follow_level(
    store: torngat_store::Store,
    protocol: torngat_peer::Protocol,
    every: Duration,
) {
    let mut failing = false;
    loop {
        match apply_level(&store, &protocol).await {
            Ok(()) => failing = false,
            Err(e) => {
                if matches!(
                    e.downcast_ref::<torngat_store::StoreError>(),
                    Some(torngat_store::StoreError::Closed)
                ) {
                    return;
                }
                if !std::mem::replace(&mut failing, true) {
                    tracing::warn!(error = %e, "cannot follow the cluster level");
                }
            }
        }
        tokio::time::sleep(every).await;
    }
}

/// A non-voting member's store on the peer transport and its listener.
pub(crate) struct Standby {
    pub wired: Arc<torngat_peer::Wired>,
    stop: tokio::sync::watch::Sender<bool>,
    listener: tokio::task::JoinHandle<()>,
    level: tokio::task::JoinHandle<()>,
    /// A controller member's: its certificate and the keys ([`crate::promotion`]).
    promotion: Option<tokio::task::JoinHandle<()>>,
    /// The sockets of its serving program, whose API it is ([`crate::serve`]), and of the
    /// operators' program.
    seam: Vec<crate::seam_sockets::MemberSocket>,
    /// Its asks of the leader it was named, while it has no data (#404).
    asks: Option<tokio::task::JoinHandle<()>>,
    /// Whether its listener takes the leader its section names (tests).
    #[cfg(test)]
    named: bool,
}

impl Standby {
    /// Opens member `m`'s store (its cluster uid checked first) with its peer certificate (kept,
    /// or a new one), and serves its listener at its address. Its first data comes only from the
    /// leader its section names, until its store has applied its own addition (Q125 a); then the
    /// program reports it (`voters_known`) and the agent removes the section's leader for good. A
    /// store that knows a voter while the section still names the leader keeps taking it until
    /// then (its first data may stop before the leader's record). A store that knows no
    /// voter while the section names no leader is refused: this member lost its store, and is
    /// renewed (a new Raft id).
    ///
    /// The first start of a membership (#144 step 1, S1-6: the agent writes the section, the
    /// program makes the rest): a section that names its first leader and a store without its
    /// cluster uid (or none) makes its member key (written durably before its request leaves the node), asks its first
    /// peer certificate, then makes the store directory with the cluster uid, last.
    pub(crate) async fn start(ctx: &StandbyCtx, m: &MemberConfig) -> Res<Self> {
        let data = &ctx.data;
        let issuer = (ctx.issuer)(m.id);
        // A store directory without its cluster uid never took data: its uid is written before
        // Raft opens it, last of the first start.
        let unmade = ClusterUid::read(&store_dir(data))
            .map_err(|e| format!("{}: {e}", store_dir(data).display()))?
            .is_none();
        if m.bootstrap.is_some() && unmade {
            first_start(data, &issuer, m).await?;
        }
        let uid = check_cluster(data, m)?;
        let address = m
            .address
            .ok_or("node.json: a member section without a peer address")?;
        // Made at its first start, before its first request: a member without one was not
        // joined by this release.
        let key = MemberKey::load(data, m.id)?;
        let (cert, until) = peer_cert(&issuer, &key).await?;
        let wired = Arc::new(
            torngat_peer::Wired::open(
                &store_dir(data),
                m.id,
                uid,
                &ctx.ca_der,
                cert.clone(),
                torngat_store::default_config(),
            )
            .await?,
        );
        // A level this release's peer numbers cannot match: refused. A replica with no level yet
        // (its first join) asks nothing.
        let own = wired.dialer.protocol().own();
        match torngat_peer::stored_level(&wired.store).await {
            Ok(Some(stored)) => {
                if let Err(e) = crate::check_peer_number(own, stored.level) {
                    let _ = wired.store.shutdown().await;
                    return Err(e);
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "cannot read the cluster level"),
        }
        // Both from what the store loaded, not from its first metrics (which show no membership
        // until its core has reported). The leader named is taken until the store has applied
        // its own addition (Q125 a), not only until its first data: a store that has applied it
        // already takes it no more and reports it at once; one that has not keeps it, and the
        // task below reports it once applied.
        let loaded = async {
            let knows = torngat_peer::knows_voters(&wired.store).await?;
            let added = knows && torngat_peer::applied_own_addition_at_open(&wired.store).await?;
            Ok::<_, torngat_store::StoreError>((knows, added))
        };
        let loaded = loaded.await;
        let knows = matches!(loaded, Ok((true, _)));
        let bootstrap = match (loaded, &m.bootstrap) {
            (Ok((_, true)), Some(_)) => {
                ctx.reports.voters_known(data, m.id);
                None
            }
            (Ok((_, false)), Some(l)) => Some(bootstrap(l)),
            (Ok((true, _)), None) => None,
            (Ok((false, _)), None) => {
                wired.store.shutdown().await?;
                return Err(format!(
                    "member {} has no data and no leader to take it from (its store was lost): \
                     Raft is not started; renew it (`torngat member renew <node>` on the \
                     controller)",
                    m.id
                )
                .into());
            }
            (Err(e), _) => {
                let _ = wired.store.shutdown().await;
                return Err(e.into());
            }
        };
        if bootstrap.is_some() {
            // The latch: once the store has applied its own addition, the leader named is never
            // taken again, by this replica's listeners (closed here as well, so a later change
            // that hides the addition from them cannot leave them taking it) and, once reported,
            // by the next start.
            let (w, reports, id, data) = (wired.clone(), ctx.reports.clone(), m.id, data.clone());
            tokio::spawn(async move {
                let added = w
                    .store
                    .raft()
                    .wait(None)
                    .metrics(
                        torngat_peer::wired::applied_own_addition,
                        "own addition applied",
                    )
                    .await;
                if added.is_ok() {
                    w.end_bootstrap();
                    reports.voters_known(&data, id);
                }
            });
        }
        // A member with no data asks the leader it was named which leader it follows, and takes
        // the one it names for its first data (#404): the lead may have moved since the
        // instruction was made. Not on a start with data; it stops once a voter is known.
        let asks = bootstrap.as_ref().filter(|_| !knows).map(|b| {
            tokio::spawn(torngat_peer::leader::follow_named(
                wired.clone(),
                b.leader.clone(),
                address.ip(),
                ctx.ask,
            ))
        });
        tokio::spawn(renew(issuer, key, cert, until, Some(wired.clone())));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let w = wired.clone();
        #[cfg(test)]
        let named = bootstrap.is_some();
        let listener = tokio::spawn(listen(
            move || w.listener(bootstrap.clone()),
            move || Some(address),
            stopped,
        ));
        tracing::info!(member = m.id, %address, kind = ?m.kind, "member of the store that does not vote");
        let level = tokio::spawn(follow_level(
            wired.store.clone(),
            wired.dialer.protocol().clone(),
            LEVEL_EVERY,
        ));
        let promotion = match (&ctx.promotion, m.kind) {
            (Some(agent), MemberKind::Controller) => Some(tokio::spawn(crate::promotion::run(
                data.to_path_buf(),
                agent.clone(),
                wired.clone(),
                ctx.reports.clone(),
            ))),
            _ => None,
        };
        // The sockets of the two programs that have work here (mode no services): a failure to
        // bind one leaves the store running.
        let mut seam = Vec::new();
        if let Some((node, at, program)) = &ctx.seam {
            for which in [SERVE, PLATFORM] {
                let (w, ca_pem) = (wired.clone(), torngat_pki::cert_pem(&ctx.ca_der));
                let (node, program) = (node.clone(), *program);
                seam.push(crate::seam_sockets::MemberSocket::keep(
                    at.clone(),
                    which,
                    crate::standby_api::LISTEN_RETRY,
                    move || seam_server(&w, &node, which, ca_pem.clone(), program),
                ));
            }
        }
        Ok(Self {
            #[cfg(test)]
            named,
            wired,
            stop,
            listener,
            level,
            promotion,
            seam,
            asks,
        })
    }

    /// Stops its programs' sockets, then its listener, then its store.
    pub(crate) async fn stop(self) -> Res<()> {
        for socket in self.seam {
            socket.stop().await;
        }
        let _ = self.stop.send(true);
        self.level.abort();
        let _ = self.level.await;
        if let Some(a) = self.asks {
            a.abort();
            let _ = a.await;
        }
        if let Some(p) = self.promotion {
            p.abort();
            let _ = p.await;
        }
        let _ = self.listener.await;
        Ok(self.wired.store.shutdown().await?)
    }
}

/// The seam's server of a member that does not run the controller's services, on `wired`'s store
/// (#144 S2-6e), for the socket of directory `which`: its caller's handle with no operation that signs and none that uses a
/// cluster key, whose `Server.Certificate` asks the leader for the API's certificate on this
/// member's peer connection ([`torngat_seam::FromLeader`]).
fn seam_server(
    wired: &Arc<torngat_peer::Wired>,
    node: &Name,
    which: &str,
    ca_pem: String,
    program: torngat_seam::server::Program,
) -> Res<torngat_seam::server::Server> {
    let asking = wired.clone();
    let from_leader = torngat_seam::FromLeader::new(Arc::new(move |csr| {
        let w = asking.clone();
        Box::pin(async move {
            torngat_peer::api_cert::ask(&w.dialer, &w.store, csr, crate::standby_api::ASK_WAIT)
                .await
                .map_err(|e| {
                    if e.unknown_call() {
                        torngat_seam::OpError::Unimplemented(e.to_string())
                    } else {
                        torngat_seam::OpError::Unavailable(e.to_string())
                    }
                })
        })
    }));
    let seam = torngat_seam::Seam::serving(wired.store.clone(), Some(node.clone()))
        .with_server_certificates(Arc::new(from_leader));
    let seam = match which {
        PLATFORM => seam.for_operators(),
        _ => seam,
    };
    let source =
        torngat_peer::read::ReadIndexClient::new(wired.dialer.clone(), wired.store.clone());
    Ok(torngat_seam::server::Server::new(
        seam,
        Arc::new(source),
        crate::roster_records(wired),
        wired.cluster(),
        ca_pem,
        program,
    )?)
}

/// The first start of member `m` in the controller's directory `data`: its member key (made and
/// written durably first, or the one a start cut short made), its first peer certificate from
/// `issuer`, then an empty store directory with the cluster uid, last: a start cut before it
/// begins again, with the same key (the leader may have pinned it already).
pub(crate) async fn first_start(data: &Path, issuer: &Issuer, m: &MemberConfig) -> Res<()> {
    let uid = m.uid()?;
    let key = MemberKey::load_or_make(data, m.id)?;
    issuer.issue(&key).await?;
    let dir = store_dir(data);
    crate::private_dir(&dir)?;
    uid.create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    tracing::info!(member = m.id, kind = ?m.kind, "the first start of this membership: its store is made");
    Ok(())
}

/// How many instructions not taken (of each sort) a member remembers, to log each once.
const IGNORED: usize = 8;

/// Whether `item` is not among those remembered in `seen` (then remembered): at most [`IGNORED`]
/// are kept, all forgotten past that.
fn first_time<T: PartialEq>(seen: &std::sync::Mutex<Vec<T>>, item: T) -> bool {
    let mut seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if seen.contains(&item) {
        return false;
    }
    if seen.len() >= IGNORED {
        seen.clear();
    }
    seen.extend([item]);
    true
}

/// The directories of this node's membership: its store and its member certificates.
pub(crate) fn member_dirs(data: &Path) -> [PathBuf; 2] {
    [store_dir(data), data.join(MEMBER_DIR)]
}

/// Where a release before the serving program (#144 S2-6e) kept image uploads: in the controller
/// program's directory `data`. Nothing reads them any more; [`wipe`] removes them.
pub(crate) fn old_uploads(data: &Path) -> PathBuf {
    data.join("uploads")
}

/// Removes everything of this node's membership (it is gone, or was never complete): the keys a
/// leader needs if it was given them as a controller member, its store, the image uploads an
/// earlier release left ([`old_uploads`]), then its member
/// directory, its member key with it (a key serves one member id, [`crate::member_key`]), and the
/// controller program's own copy of its membership last ([`crate::kept`]: it holds the evidence
/// that let the wipe begin, so a wipe cut short is finished by the next one). Its section must be
/// gone from `node.json` first, and its store stopped. Refused on a node whose `node.json` on
/// disk gives it the controller's role (the first controller, a voter, a controller member that
/// runs the controller's services): its store and keys are the cluster's, and it leaves by
/// writing its role away first (a voter's leave, [`act_as_controller`]; the reset of a former
/// controller, [`crate::reset`]). The directories and files it removed.
///
/// In the controller's own directory (#144 step 1, S1-6) there is no `node.json`: the wipe
/// program (`torngatd controller-wipe`) asks the agent first, and refuses while the node holds a
/// membership or the controller's role, or without the program's own evidence that the
/// membership ended ([`crate::program::wipe`]).
///
/// What it removed is durable before it returns, in its order (RR-2, #240): `keys/` and the
/// directory are synced once the keys, the store and those uploads are gone, before the member directory (and
/// the copy with it) goes, and the directory again after it, so that a node that reports the
/// membership cleared once the wipe exited 0 does not find the keys back after a power cut.
pub(crate) fn wipe(data: &Path) -> Res<Vec<PathBuf>> {
    if role_on_disk(data)? == Some(Role::Controller) {
        return Err(
            "node.json gives this node the controller's role: its store and keys are not \
             removed"
                .into(),
        );
    }
    let mut removed = torngat_controller::key_files::remove(data)
        .map_err(|e| format!("{}: {e}", data.display()))?;
    for p in &removed {
        tracing::warn!(path = %p.display(), "removed (no longer a member)");
    }
    let [store, member] = member_dirs(data);
    remove_tree(&store, &mut removed)?;
    remove_tree(&old_uploads(data), &mut removed)?;
    sync_dir(&data.join("keys"))?;
    sync_dir(data)?;
    // Inside the member directory, all but the program's copy: the copy goes with the directory,
    // last.
    let copy = crate::kept::path(data);
    let inside = match std::fs::read_dir(&member) {
        Ok(entries) => entries
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| format!("{}: {e}", member.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", member.display()).into()),
    };
    for p in inside.into_iter().filter(|p| *p != copy) {
        let gone = if p.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        gone.map_err(|e| format!("{}: {e}", p.display()))?;
    }
    remove_tree(&member, &mut removed)?;
    sync_dir(data)?;
    Ok(removed)
}

#[cfg(test)]
thread_local! {
    /// The directories [`sync_dir`] synced on this thread, each with whether `keys/platform.key`,
    /// the store or [`old_uploads`], and the member directory were still there then (tests of the
    /// wipe's order).
    pub(crate) static SYNCED: std::cell::RefCell<Vec<(PathBuf, [bool; 3])>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Syncs the directory `dir`, if it is there: what was removed in it is durable.
fn sync_dir(dir: &Path) -> Res<()> {
    match std::fs::File::open(dir) {
        Ok(d) => d
            .sync_all()
            .map_err(|e| format!("{}: {e}", dir.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display()).into()),
    }
    #[cfg(test)]
    SYNCED.with(|s| {
        let data = if dir.ends_with("keys") {
            dir.parent().unwrap_or(dir)
        } else {
            dir
        };
        let [store, member] = member_dirs(data);
        let there = [
            data.join("keys").join("platform.key").exists(),
            store.exists() || old_uploads(data).exists(),
            member.exists(),
        ];
        s.borrow_mut().extend([(dir.to_path_buf(), there)]);
    });
    Ok(())
}

/// Removes `p` whole, a directory or anything else, if it is there (noted in `removed`). A
/// symbolic link is removed, never followed (`remove_dir_all` follows none, at any depth).
pub(crate) fn remove_tree(p: &Path, removed: &mut Vec<PathBuf>) -> Res<()> {
    let gone = p.symlink_metadata().and_then(|m| {
        if m.is_dir() {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        }
    });
    match gone {
        Ok(()) => {
            tracing::warn!(path = %p.display(), "removed (no longer a member)");
            removed.extend([p.to_path_buf()]);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display()).into()),
    }
}

/// The role `node.json` gives this node on disk now (`None`: there is no `node.json`).
fn role_on_disk(data: &Path) -> Res<Option<Role>> {
    match std::fs::read(data.join("node.json")) {
        Ok(json) => Ok(Some(serde_json::from_slice::<NodeConfig>(&json)?.role)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", data.join("node.json").display()).into()),
    }
}

/// The leave guard an instruction that ends a membership passes: [`crate::meeting::Guard`] on
/// the process of a replica; the agent's reads what the controller program reports of its own
/// (#144 step 1, S1-6: [`crate::agent_side`]).
pub(crate) trait Allows: Send + Sync {
    /// Whether member `id` (a voter when `votes`) may act on an instruction that ends its
    /// membership; `Err`: why not, to be tried again.
    fn allows(&self, id: NodeId, votes: bool) -> Res<()>;
    /// How long before an instruction that failed with `e` is tried again.
    fn retry_after(
        &self,
        e: &(dyn std::error::Error + Send + Sync + 'static),
        other: Duration,
    ) -> Duration;
}

impl Allows for crate::meeting::Guard {
    fn allows(&self, id: NodeId, votes: bool) -> Res<()> {
        Ok(crate::meeting::Guard::allows(self, id, votes)?)
    }

    fn retry_after(
        &self,
        e: &(dyn std::error::Error + Send + Sync + 'static),
        other: Duration,
    ) -> Duration {
        crate::meeting::Guard::retry_after(self, e, other)
    }
}

/// What the agent acts on its membership with (#144 step 1, S1-6): the node's state directory,
/// `node.json` as `run` read it, the leave guard, and whether the controller program reports the
/// keys a leader needs. It never opens the controller's directory.
pub(crate) struct Ctx {
    pub data: PathBuf,
    pub cfg: NodeConfig,
    /// Addresses of instructions that differed from the section's and were not taken, each logged
    /// once ([`first_time`]).
    pub ignored_addresses: std::sync::Mutex<Vec<Option<SocketAddr>>>,
    /// Joins of another cluster, or of a cleared membership (its uid and the id told) refused,
    /// each logged once.
    pub ignored_joins: std::sync::Mutex<Vec<(String, NodeId)>>,
    /// The leave guard of this member.
    pub guard: Arc<dyn Allows>,
    /// Whether the controller program's last report gives both key ids a leader needs.
    pub keys_held: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Tests only: instructions name loopback addresses, which [`MemberInstruction::validate`]
    /// refuses; they are checked with a reachable address in their place.
    #[cfg(test)]
    pub on_loopback: bool,
}

/// What an instruction changed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing.
    Stay,
    /// This node is to be a new member: the controller's directory is emptied first, then its
    /// section written ([`join`]) and the controller program started.
    Joins(Box<MemberConfig>),
    /// Its peer address was corrected (its section written): the program restarts to listen
    /// there.
    Moved,
    /// The standby it is became a controller member under the same id (its section written):
    /// the program restarts to run as one.
    Promoted,
    /// This node's membership ended (its section, and on a controller its role, written away):
    /// the program is stopped and the controller's directory emptied.
    Ended,
    /// This controller member's `node.json` gives it the controller's role now (it holds the
    /// keys): the program restarts to run the controller's services, before it can vote.
    Switched,
}

/// Acts on `json`, what the controller tells this node of its membership. A leave, or a join of
/// the membership this node holds, counts only in this node's cluster; a join of a later id, or a
/// leave of its id or a later one ([`ends`]), ends
/// the membership held. On a node whose role is the controller's, only the instructions that end
/// its membership count ([`act_as_controller`]).
pub(crate) fn act(ctx: &Ctx, json: &[u8]) -> Res<Outcome> {
    if ctx.cfg.role == Role::Controller {
        return act_as_controller(&ctx.data, &instruction(ctx, json)?, ctx.guard.as_ref());
    }
    let i = instruction(ctx, json)?;
    let held = ctx.cfg.member.as_ref();
    let same_cluster = held.is_some_and(|m| m.cluster == i.cluster_uid);
    match (i.action, held.map(|m| m.id)) {
        // Its address was corrected (while `adding`): the listener moves there, but only while the
        // member has not applied its addition yet (its section still names its first leader,
        // which goes then); later, a lagging controller could make it flap.
        (MemberAction::Join, Some(id)) if id == i.id && same_cluster => {
            // A standby given the role `controller`: its record became a controller's.
            if i.kind == MemberKind::Controller && promote(&ctx.data, id)? {
                return Ok(Outcome::Promoted);
            }
            // A controller member that holds the keys: it runs the controller's services.
            if i.run_controller && switch(&ctx.data, id, &i.cluster_uid, (ctx.keys_held)())? {
                return Ok(Outcome::Switched);
            }
            match correct_address(&ctx.data, id, i.address)? {
                Address::Same => Ok(Outcome::Stay),
                Address::Moved => Ok(Outcome::Moved),
                Address::Kept(kept) => {
                    if first_time(&ctx.ignored_addresses, i.address) {
                        tracing::warn!(member = id, told = ?i.address, ?kept,
                            "told of another peer address for this member, which has data: kept its own");
                    }
                    Ok(Outcome::Stay)
                }
            }
        }
        // A join of another cluster, whatever its id: refused, the replica and its section kept
        // (a replica is wiped only on an instruction of its own cluster).
        (MemberAction::Join, Some(id)) if !same_cluster => {
            if first_time(&ctx.ignored_joins, (i.cluster_uid.clone(), i.id)) {
                tracing::warn!(member = id, told = i.id, cluster = %i.cluster_uid,
                    "told to join another cluster while a member of this node's own: refused, its replica kept");
            }
            Ok(Outcome::Stay)
        }
        // An earlier membership of this cluster (ids only grow in a cluster): a lagging
        // controller's, not taken.
        (MemberAction::Join, Some(id)) if i.id < id => Ok(Outcome::Stay),
        // A later membership of this cluster: the one held is over.
        (MemberAction::Join, Some(id)) => end(ctx, id, &i),
        // The membership whose copy was cleared here (`torngatd member reset`), still current in
        // its cluster: joining it again under that id, with no log, is not taken.
        (MemberAction::Join, None)
            if ctx
                .cfg
                .cleared_member
                .as_ref()
                .is_some_and(|c| c.covers(&i.cluster_uid, i.id)) =>
        {
            if first_time(&ctx.ignored_joins, (i.cluster_uid.clone(), i.id)) {
                tracing::warn!(told = i.id, cluster = %i.cluster_uid,
                    "told to join a membership whose copy was cleared on this node \
                     (`torngatd member reset`): not taken; give it a new one with \
                     `torngat member renew <node>` on the controller");
            }
            Ok(Outcome::Stay)
        }
        (MemberAction::Join, None) => {
            let uid = parse_uid(&i.cluster_uid).ok_or("an instruction without a cluster uid")?;
            Ok(Outcome::Joins(Box::new(MemberConfig {
                version: VERSION,
                id: i.id,
                cluster: uid.to_string(),
                kind: i.kind,
                address: i.address,
                bootstrap: i.leader.clone(),
            })))
        }
        (MemberAction::Leave, Some(id)) if same_cluster && ends(i.action, i.id, id) => {
            end(ctx, id, &i)
        }
        (MemberAction::Leave, _) => Ok(Outcome::Stay),
    }
}

/// Whether an instruction of the node's own cluster for member `told` ends the membership `held`:
/// a join of a later id (the one held is over), or a leave of its id or a later one. The controller
/// names the node's latest record in a leave, which may be one the node never took (renewed and
/// removed while it was stopped, #144 Q10, owner's decision Q10-1 b); a leave is sent only once
/// every record of the node is removed, and ids only grow, so a later id's leave ends the one held
/// too. A leave of a lower id is an earlier membership's: nothing.
pub(crate) fn ends(action: MemberAction, told: NodeId, held: NodeId) -> bool {
    match action {
        MemberAction::Leave => told >= held,
        MemberAction::Join => told > held,
    }
}

/// Makes this controller member's `node.json` give it the controller's role (member `id` of
/// `cluster`), read and written back from disk under the section's lock, only when its role is an
/// agent's, its section is that membership's, a controller's, and it holds the keys a leader needs
/// (`keys_held`: `keys_held` of the controller program's last report, at most 30 s old, which the
/// program sets only once both files are there, the CA certificate beside them its own CA's, the
/// platform key readable: [`torngat_controller::key_files::held`]; the program's word, D1). Whether it wrote it. Its `controller`
/// address stays: its agent tries it after its own endpoint and its list.
fn switch(data: &Path, id: NodeId, cluster: &str, keys_held: bool) -> Res<bool> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(data)?;
    let ours = cfg
        .member
        .as_ref()
        .is_some_and(|m| m.id == id && m.cluster == cluster && m.kind == MemberKind::Controller);
    if cfg.role != Role::Agent || !ours {
        return Ok(false);
    }
    if !keys_held {
        tracing::warn!(
            member = id,
            "told to run the controller's services without holding the keys: not yet"
        );
        return Ok(false);
    }
    cfg.role = Role::Controller;
    crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    tracing::warn!(
        member = id,
        "this node runs the controller's services from its next start"
    );
    Ok(true)
}

/// On a node whose role is the controller's, the instructions that count are those that end its
/// membership, in its own cluster: a leave of its own id or a later one, which the controller sends
/// only once every record of the node is removed, and a join for a later id (ids only grow in a
/// cluster: the one held is over, as for a member that does not vote, [`act`]; [`ends`]). The
/// cluster's first controller is no exception. Its `node.json` is written back from disk with the
/// role of an agent and no section, before anything is wiped (then the controller program is
/// stopped and its directory emptied, as a plain node's: [`wipe`]). Only when the list of
/// controllers it keeps names another controller ([`crate::listed_controller`], the address its
/// agent takes when `node.json` has no `controller` address): this is checked whatever `node.json`
/// holds, a `controller` address included. Without such a name a leave or join is refused with an
/// error, and tried again (the list comes in the same stream as the instruction). It is also
/// refused, and tried again, while the leave guard does not allow it (`guard`,
/// [`crate::meeting::Guard::allows`]: no evidence yet that its membership ended, from its replica
/// or the leader; the agent reads it from the controller program's report). Anything else changes
/// nothing.
pub(crate) fn act_as_controller(
    data: &Path,
    i: &MemberInstruction,
    guard: &dyn Allows,
) -> Res<Outcome> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(data)?;
    let Some(held) = cfg.member.as_ref().filter(|m| m.cluster == i.cluster_uid) else {
        return Ok(Outcome::Stay);
    };
    if cfg.role != Role::Controller || !ends(i.action, i.id, held.id) {
        return Ok(Outcome::Stay);
    }
    guard.allows(held.id, true)?;
    let why = format!("{:?} of member {}", i.action, i.id);
    let mark = Cleared::told(&i.cluster_uid, i.action, i.id);
    end_as_controller(data, &mut cfg, &why, mark)?;
    Ok(Outcome::Ended)
}

/// Ends this controller's membership on disk, as a leave does ([`act_as_controller`], under the
/// section's lock): `node.json` written back with the role of an agent and no section, only when
/// its list of controllers names another one, and only for member `id` (the one the controller
/// program reports). For the meeting rule's `left` ([`crate::meeting::OldVoter`]), which the
/// guard does not hold back. `None`: whatever member it is (tests of one process).
pub(crate) fn leave_as_controller(data: &Path, id: Option<NodeId>) -> Res<()> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(data)?;
    let held = cfg
        .member
        .as_ref()
        .filter(|m| id.is_none_or(|id| m.id == id))
        .map(Cleared::of);
    let Some(mark) = held.filter(|_| cfg.role == Role::Controller) else {
        return Err("this node is not that controller member".into());
    };
    // No instruction: the mark is of the id held.
    end_as_controller(data, &mut cfg, "told by a controller recovered alone", mark)
}

/// `cfg` (a controller's, read under the section's lock) written back as a plain node's, with
/// `mark` ([`Cleared`]) in the same replace, if its list names another controller; `why` says what
/// ended it.
fn end_as_controller(data: &Path, cfg: &mut NodeConfig, why: &str, mark: Cleared) -> Res<()> {
    if crate::listed_controller(cfg, data).is_err() {
        return Err(format!(
            "told its membership of its cluster ended ({why}) while its list of controllers \
             names no other controller: tried again once it does"
        )
        .into());
    }
    cfg.role = Role::Agent;
    cfg.member = None;
    cfg.cleared_member = Some(mark);
    crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&*cfg)?)?;
    tracing::warn!(
        why,
        "this controller's membership of the store ended: its controller program is stopped and \
         its directory emptied; it runs on as a plain node"
    );
    Ok(())
}

/// `json` as an instruction, checked ([`MemberInstruction::validate`]).
fn instruction(ctx: &Ctx, json: &[u8]) -> Res<MemberInstruction> {
    let i: MemberInstruction = serde_json::from_slice(json)?;
    #[cfg(test)]
    if ctx.on_loopback {
        let reachable = SocketAddr::from(([192, 0, 2, 1], 7445));
        let mut checked = i.clone();
        checked.address = checked.address.map(|_| reachable);
        if let Some(l) = checked.leader.as_mut() {
            l.address = SocketAddr::from(([192, 0, 2, 2], 7445));
        }
        checked.validate()?;
        return Ok(i);
    }
    #[cfg(not(test))]
    let _ = ctx;
    i.validate()?;
    Ok(i)
}

/// Ends member `id`'s membership on disk, on the instruction `i` of its cluster, if the leave guard
/// allows it (else an error, tried again): its section is written away with the mark of the id `i`
/// names ([`Cleared::told`]) in the same replace (the program is stopped and the controller's
/// directory emptied then, by the agent). `node.json` is read again from disk under the section's
/// lock, as [`act_as_controller`] does, and written back only while its section is still that
/// membership (else nothing: it is not this node's to end any more), so that nothing written
/// since the agent's start (the first leader's removal) is written over.
fn end(ctx: &Ctx, id: NodeId, i: &MemberInstruction) -> Res<Outcome> {
    ctx.guard.allows(id, false)?;
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(&ctx.data)?;
    if !cfg
        .member
        .as_ref()
        .is_some_and(|m| m.id == id && m.cluster == i.cluster_uid)
    {
        // Ended meanwhile (another told end, or the controller program's): the mark written then
        // stays, even when this instruction's id is higher; as `act_as_controller` does with no
        // section. The next instruction of a higher id writes nothing either: there is no section.
        return Ok(Outcome::Stay);
    }
    cfg.member = None;
    cfg.cleared_member = Some(Cleared::told(&i.cluster_uid, i.action, i.id));
    crate::replace_private(
        &ctx.data.join("node.json"),
        &serde_json::to_vec_pretty(&cfg)?,
    )?;
    Ok(Outcome::Ended)
}

/// Makes this node `member` ([`Outcome::Joins`]): its section, written once the controller's
/// directory is emptied of what an earlier membership left. The program makes the rest at its
/// first start (its member key, its first peer certificate, its store: [`Standby::start`]).
pub(crate) fn join(ctx: &Ctx, member: MemberConfig) -> Res<()> {
    let id = member.id;
    let kind = member.kind;
    // A membership taken: the mark of a cleared one goes.
    let cfg = NodeConfig {
        cleared_member: None,
        ..ctx.cfg.clone()
    };
    write_section(&ctx.data, &cfg, Some(member))?;
    tracing::info!(member = id, kind = ?kind,
        "this node is now a member of the store that does not vote: its controller program starts");
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn uid(b: u8) -> ClusterUid {
        ClusterUid::from_bytes([b; 16])
    }

    fn at(k: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, k], 7445))
    }

    /// The asks of a member with no data, made soon (#404): the tests do not wait 10 s.
    pub(crate) const ASK_SOON: torngat_peer::leader::AskTiming = torngat_peer::leader::AskTiming {
        first: Duration::from_millis(200),
        every: Duration::from_millis(200),
        wait: Duration::from_secs(2),
        quiet: Duration::from_secs(60),
    };

    /// The peer protocol's active number follows the stored cluster level, through the one
    /// mapping: no level, or one that cannot be read, leaves it as it is.
    #[tokio::test]
    async fn the_active_peer_protocol_follows_the_cluster_level() {
        use torngat_members::level::{self, Level};
        for (year, release) in [(2026, 1), (2026, 9), (2030, 2)] {
            // Literals: a later release raising the constant does not move these levels.
            assert_eq!(
                torngat_members::level::peer_protocol(Level::new(year, release).unwrap()),
                1
            );
        }
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), crate::Cluster::New, 1)
            .await
            .unwrap();
        // A member of a later release (own number 2, which also accepts 1), not yet decided.
        let protocol = torngat_peer::Protocol::new(2).unwrap();
        assert_eq!(protocol.active(), 2, "the transport's own start");
        // How a member starts (`Wired::open`): the lowest number it accepts, until the level says
        // more.
        protocol.start_low();
        assert_eq!(protocol.active(), 1);
        apply_level(&store, &protocol).await.unwrap();
        assert_eq!(protocol.active(), 1, "no level read: still the lowest");
        let first = torngat_peer::Protocol::current();
        first.start_low();
        assert_eq!((first.own(), first.active()), (1, 1));

        level::write_first(&store, Level::new(2026, 1).unwrap())
            .await
            .unwrap();
        apply_level(&store, &protocol).await.unwrap();
        assert_eq!(
            protocol.active(),
            torngat_members::level::peer_protocol(Level::new(2026, 1).unwrap())
        );
        assert_eq!(protocol.active(), 1, "a level that maps to 1 stays 1");

        // Back to 2, then a value this version does not read: an error, and unchanged.
        protocol.set_active(2).unwrap();
        store
            .put(
                level::key().unwrap(),
                b"{}".to_vec(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        assert!(apply_level(&store, &protocol).await.is_err());
        assert_eq!(protocol.active(), 2);
        store.shutdown().await.unwrap();
    }

    /// The loop that follows the level ends once the store has closed.
    #[tokio::test]
    async fn the_level_loop_ends_when_the_store_closes() {
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), crate::Cluster::New, 1)
            .await
            .unwrap();
        let task = tokio::spawn(follow_level(
            store.clone(),
            torngat_peer::Protocol::current(),
            Duration::from_millis(20),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished());
        store.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the loop ends")
            .unwrap();
    }

    /// A store of another cluster than the member section's, or one without its uid, never
    /// opens: Raft is not started.
    #[test]
    fn a_store_of_another_cluster_never_starts_raft() {
        let data = tempfile::tempdir().unwrap();
        let m = MemberConfig::controller(torngat_members::FIRST_ID, uid(1));
        let e = check_cluster(data.path(), &m).unwrap_err().to_string();
        assert!(
            e.contains("no cluster uid") && e.contains("not started"),
            "{e}"
        );
        let dir = store_dir(data.path());
        crate::private_dir(&dir).unwrap();
        uid(2).create(&dir).unwrap();
        let e = check_cluster(data.path(), &m).unwrap_err().to_string();
        assert!(
            e.contains("not of this node's cluster") && e.contains("not started"),
            "{e}"
        );
        let other = MemberConfig {
            cluster: uid(2).to_string(),
            ..m
        };
        assert_eq!(check_cluster(data.path(), &other).unwrap(), uid(2));
    }

    fn node(member: Option<MemberConfig>, role: Role) -> NodeConfig {
        NodeConfig {
            role,
            name: Name::new("s2").unwrap(),
            controller: Some("192.0.2.1:7443".into()),
            key: crate::node_key::KeyConfig::File,
            member,
            cleared_member: None,
        }
    }

    /// Keeps in `data` a list of controllers of these nodes (node, id, last byte of 192.0.2.x), as
    /// the agent keeps one it took from the leader.
    pub(crate) fn list(data: &Path, entries: &[(&str, u64, u8)]) {
        let controllers = entries
            .iter()
            .map(|(node, id, k)| torngat_api::node::ListedController {
                node: Name::new(*node).unwrap(),
                id: *id,
                kind: torngat_api::node::ListedKind::Controller,
                address: SocketAddr::from(([192, 0, 2, *k], 7443)),
                streams: false,
            })
            .collect();
        let json = serde_json::to_vec(&torngat_api::node::ControllerList {
            version: torngat_api::node::ControllerList::VERSION,
            controllers,
        })
        .unwrap();
        torngat_agent::controllers::write_list(data, &json).unwrap();
    }

    /// A node in one process and one directory (#144 step 1, S1-6: the agent's part and the
    /// controller program's, which a node runs as two programs in two directories): the agent's
    /// context for `node.json` as it is in `data` now, and the program's for its standby, whose
    /// peer certificates come from the CA (in place of the controller).
    pub(crate) struct Node {
        pub agent: Ctx,
        pub standby: Arc<StandbyCtx>,
        /// The leave guard, its replica followed while the standby runs.
        pub replica: crate::meeting::Guard,
    }

    impl std::ops::Deref for Node {
        type Target = Ctx;
        fn deref(&self) -> &Ctx {
            &self.agent
        }
    }

    /// Whether `data` holds the keys a leader needs, as the program reports it
    /// ([`torngat_controller::key_files::held`]).
    pub(crate) fn keys_in(data: &Path) -> bool {
        std::fs::read_to_string(data.join("identity").join("ca.pem"))
            .ok()
            .and_then(|ca| {
                torngat_controller::key_files::held(data, &ca)
                    .ok()
                    .flatten()
            })
            .is_some()
    }

    /// The agent's context for `node.json` in `data` (that of a controller without a section if
    /// there is none), with `guard`.
    pub(crate) fn agent_ctx(data: &Path, guard: Arc<dyn Allows>) -> Ctx {
        let cfg = crate::node_config(data).unwrap_or_else(|_| node(None, Role::Controller));
        let dir = data.to_path_buf();
        Ctx {
            data: data.to_path_buf(),
            cfg,
            ignored_addresses: std::sync::Mutex::default(),
            ignored_joins: std::sync::Mutex::default(),
            guard,
            keys_held: Arc::new(move || keys_in(&dir)),
            on_loopback: false,
        }
    }

    /// A [`Node`] for `node.json` as it is in `data` now, whose peer certificates come from `ca`.
    pub(crate) fn ctx(data: &Path, ca: &Arc<Ca>) -> Node {
        let replica = crate::meeting::Guard::open();
        let agent = agent_ctx(data, Arc::new(replica.clone()));
        let (ca2, name) = (ca.clone(), agent.cfg.name.clone());
        Node {
            agent,
            standby: Arc::new(StandbyCtx {
                data: data.to_path_buf(),
                ca_der: ca.cert_der().to_vec(),
                issuer: Box::new(move |_| Issuer::Ca(ca2.clone(), name.clone())),
                promotion: None,
                reports: crate::program::Reports::default(),
                failed_starts: Arc::default(),
                seam: None,
                ask: ASK_SOON,
            }),
            replica,
        }
    }

    /// [`super::act`] as a node acts on it: a join empties the directory, writes the section and
    /// makes the member's first start's files (its key, its first certificate, its store), as the
    /// agent and then its program do.
    pub(crate) async fn act(c: &Node, json: &[u8]) -> Res<Outcome> {
        let o = super::act(&c.agent, json)?;
        if let Outcome::Joins(m) = &o {
            joins(c, m).await?;
        }
        Ok(o)
    }

    /// What a node does to become member `m`: the directory emptied, the section written, then
    /// the program's first start's files.
    async fn joins(c: &Node, m: &MemberConfig) -> Res<()> {
        wipe(&c.data)?;
        join(&c.agent, m.clone())?;
        first_start(&c.data, &(c.standby.issuer)(m.id), m).await
    }

    /// [`joins`] the membership `i` names, as told (no check of the section held).
    pub(crate) async fn join_as(c: &Node, i: &MemberInstruction) -> Res<()> {
        let m = MemberConfig {
            version: VERSION,
            id: i.id,
            cluster: i.cluster_uid.clone(),
            kind: i.kind,
            address: i.address,
            bootstrap: i.leader.clone(),
        };
        joins(c, &m).await
    }

    /// What a standby's leave does once its section is gone: its store stopped (`standby`), then
    /// the directory emptied with its member key, as the agent has its program do.
    pub(crate) async fn leave(standby: Option<Standby>, data: &Path) -> Res<()> {
        if let Some(s) = standby {
            s.stop().await?;
        }
        wipe(data).map(drop)
    }

    /// The controller program's standby, in this process ([`crate::agent_side::Program`]): started
    /// from the section on disk, as the program from its `hello`.
    pub(crate) struct Here {
        node: Arc<StandbyCtx>,
        replica: crate::meeting::Guard,
        running: tokio::sync::Mutex<Option<Loop>>,
    }

    /// A standby loop running, and its stop.
    type Loop = (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<Res<()>>,
    );

    impl Here {
        pub(crate) fn new(c: &Node) -> Arc<Self> {
            Arc::new(Self {
                node: c.standby.clone(),
                replica: c.replica.clone(),
                running: tokio::sync::Mutex::default(),
            })
        }
    }

    impl crate::agent_side::Program for Here {
        fn start(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async move {
                let mut running = self.running.lock().await;
                if running.is_some() {
                    return Ok(());
                }
                let Some(m) = crate::node_config(&self.node.data)?.member else {
                    return Ok(());
                };
                // Its first start's files before it runs (the program's first attempt).
                let unmade = ClusterUid::read(&store_dir(&self.node.data))?.is_none();
                if m.bootstrap.is_some() && unmade {
                    let _ = first_start(&self.node.data, &(self.node.issuer)(m.id), &m).await;
                }
                let (stop, mut stopped) = tokio::sync::watch::channel(false);
                let (node, replica) = (self.node.clone(), self.replica.clone());
                let task = tokio::spawn(async move {
                    let stop = async move {
                        let _ = stopped.wait_for(|s| *s).await;
                    };
                    crate::program::standby_loop(&node, &m, &replica, stop).await
                });
                *running = Some((stop, task));
                Ok(())
            })
        }

        fn stop(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async move {
                if let Some((stop, task)) = self.running.lock().await.take() {
                    let _ = stop.send(true);
                    task.await??;
                }
                Ok(())
            })
        }

        fn wipe(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async move { wipe(&self.node.data).map(drop) })
        }
    }

    /// The agent's membership loop for `c` with `program`, told on `told`, until `stopped`; the
    /// program stopped when it ends, as the agent's child is.
    pub(crate) fn membership(
        c: Node,
        program: Arc<dyn crate::agent_side::Program>,
        told: tokio::sync::watch::Receiver<Option<Vec<u8>>>,
        left: tokio::sync::watch::Receiver<bool>,
        stopped: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<Res<Option<&'static str>>> {
        tokio::spawn(async move {
            let supervisor = crate::agent_side::Supervisor::Test(program);
            // The node's directory is the program's here: always there.
            let clearing =
                crate::agent_side::Clearing::new(&c.agent.data, &c.agent.cfg, true, true);
            let r = crate::agent_side::membership(
                c.agent,
                &supervisor,
                &clearing,
                true,
                told,
                left,
                stopped,
            )
            .await;
            supervisor.at_agent_stop().await?;
            r
        })
    }

    /// The program of a controller's tests: it runs nothing.
    pub(crate) struct Nothing;

    impl crate::agent_side::Program for Nothing {
        fn start(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async { Ok(()) })
        }
        fn stop(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async { Ok(()) })
        }
        fn wipe(&self) -> crate::agent_side::Pending<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    /// The agent's membership loop on the controller whose `node.json` is in `data`, its program
    /// running nothing ([`Nothing`]): why it ended (an error once stopped).
    pub(crate) fn follow_as_controller(
        data: PathBuf,
        told: tokio::sync::watch::Receiver<Option<Vec<u8>>>,
        guard: crate::meeting::Guard,
        left: tokio::sync::watch::Receiver<bool>,
    ) -> impl std::future::Future<Output = Res<&'static str>> {
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let c = Node {
            agent: agent_ctx(&data, Arc::new(guard.clone())),
            standby: ctx(&data, &Arc::new(Ca::generate().unwrap())).standby,
            replica: guard,
        };
        let run = membership(c, Arc::new(Nothing), told, left, stopped);
        async move {
            let _stop = _stop;
            run.await??.ok_or_else(|| "stopped".into())
        }
    }

    fn instruction(id: NodeId, cluster: u8, action: MemberAction) -> MemberInstruction {
        let join = action == MemberAction::Join;
        MemberInstruction {
            id,
            cluster_uid: uid(cluster).to_string(),
            kind: MemberKind::NonVoting,
            action,
            address: join.then(|| at(2)),
            leader: join.then(|| MemberLeader {
                id: 1,
                node: Name::new("ctl").unwrap(),
                address: at(1),
                spki_sha256: "ab".repeat(32),
            }),
            run_controller: false,
        }
    }

    fn told(id: NodeId, action: MemberAction) -> Vec<u8> {
        serde_json::to_vec(&instruction(id, 1, action)).unwrap()
    }

    /// Member `id` of cluster 1, as its section, its store directory and its member key (made by
    /// its join) hold it (an empty store: with `bootstrap`, a new member; without, one that lost
    /// its store).
    fn member(data: &Path, id: NodeId, bootstrap: bool) {
        let m = MemberConfig {
            version: VERSION,
            id,
            cluster: uid(1).to_string(),
            kind: MemberKind::NonVoting,
            address: Some(at(2)),
            bootstrap: instruction(id, 1, MemberAction::Join)
                .leader
                .filter(|_| bootstrap),
        };
        wipe(data).unwrap();
        let cfg = node(Some(m), Role::Agent);
        write_section(data, &cfg, cfg.member.clone()).unwrap();
        let dir = store_dir(data);
        crate::private_dir(&dir).unwrap();
        uid(1).create(&dir).unwrap();
        crate::private_dir(&data.join(MEMBER_DIR)).unwrap();
        MemberKey::load_or_make(data, id).unwrap();
    }

    fn plain(data: &Path) {
        wipe(data).unwrap();
        let cfg = node(None, Role::Agent);
        write_section(data, &cfg, None).unwrap();
    }

    /// #144 Q10 (owner's decision Q10-1 b): the comparison. A leave ends the membership held for
    /// its id or a later one, a join only for a later one; a lower id is an earlier membership's.
    #[test]
    fn a_leave_ends_the_membership_held_for_its_id_or_a_later_one() {
        use MemberAction::{Join, Leave};
        for (action, told, ends_it) in [
            (Leave, 5, true),
            (Leave, 6, true),
            (Leave, 4, false),
            (Join, 6, true),
            (Join, 5, false),
            (Join, 4, false),
        ] {
            assert_eq!(ends(action, told, 5), ends_it, "{action:?} of {told}");
        }
    }

    /// #144 Q10: a standby told to leave a later id of its own cluster (its latest record, which
    /// it never took) leaves; a later id of another cluster does not; and so does a controller
    /// member, once its guard allows the end of the id it holds.
    #[tokio::test]
    async fn a_leave_of_a_later_id_of_its_own_cluster_ends_the_membership_held() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let c = ctx(d, &ca);
        let other = serde_json::to_vec(&instruction(3, 9, MemberAction::Leave)).unwrap();
        assert_eq!(act(&c, &other).await.unwrap(), Outcome::Stay);
        assert!(crate::node_config(d).unwrap().member.is_some());
        assert_eq!(
            act(&c, &told(3, MemberAction::Leave)).await.unwrap(),
            Outcome::Ended
        );
        assert!(crate::node_config(d).unwrap().member.is_none());

        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        controller_member(d, &ca);
        let later = MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(3, 1, MemberAction::Leave)
        };
        let held =
            crate::meeting::Guard::new(tokio::time::Instant::now(), crate::meeting::Timing::QUICK);
        assert!(
            act_as_controller(d, &later, &held).is_err(),
            "the guard asked"
        );
        assert_eq!(
            act_as_controller(d, &later, &crate::meeting::Guard::open()).unwrap(),
            Outcome::Ended
        );
        assert!(crate::node_config(d).unwrap().member.is_none());
    }

    /// What a member does with what it is told: its own membership again changes nothing; its
    /// removal, or another membership than its own, ends it (its section written away; the store
    /// is wiped once the standby stopped); a leave of a lower id, or of its id in another cluster,
    /// changes nothing (before Q10: a leave of any other id); a join of another cluster, whatever
    /// its id, is refused, its replica and
    /// section kept as they are (owner's decision); a controller node takes no instruction.
    #[tokio::test]
    async fn a_member_leaves_only_its_own_membership_in_its_own_cluster() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let c = ctx(d, &ca);
        let other_cluster = |a| serde_json::to_vec(&instruction(2, 9, a)).unwrap();
        for json in [
            told(2, MemberAction::Join),
            told(1, MemberAction::Leave),
            other_cluster(MemberAction::Leave),
        ] {
            assert_eq!(act(&c, &json).await.unwrap(), Outcome::Stay);
            assert!(crate::node_config(d).unwrap().member.is_some());
            assert!(store_dir(d).exists());
        }
        let section = std::fs::read(d.join("node.json")).unwrap();
        assert_eq!(
            act(&c, &other_cluster(MemberAction::Join)).await.unwrap(),
            Outcome::Stay
        );
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), section);
        assert!(store_dir(d).exists() && d.join(MEMBER_DIR).exists());
        // Its own membership at another address: kept while it has data (no first leader left in
        // its section); taken while it has none, nothing else changing.
        let mut moved = instruction(2, 1, MemberAction::Join);
        moved.address = Some(at(7));
        let json = serde_json::to_vec(&moved).unwrap();
        for _ in 0..2 {
            assert_eq!(act(&c, &json).await.unwrap(), Outcome::Stay);
            let m = crate::node_config(d).unwrap().member.unwrap();
            assert_eq!(m.address, Some(at(2)));
        }
        member(d, 2, true);
        let c = ctx(d, &ca);
        assert_eq!(act(&c, &json).await.unwrap(), Outcome::Moved);
        let m = crate::node_config(d).unwrap().member.unwrap();
        assert_eq!((m.id, m.address), (2, Some(at(7))));
        assert!(store_dir(d).exists());
        // An earlier membership of its cluster (a lower id): stale, nothing done; another
        // membership of another cluster: refused, the replica and its section kept (owner's
        // decision: a replica is wiped only on an instruction of its own cluster).
        member(d, 5, false);
        let c = ctx(d, &ca);
        assert_eq!(
            act(&c, &told(3, MemberAction::Join)).await.unwrap(),
            Outcome::Stay
        );
        assert_eq!(crate::node_config(d).unwrap().member.unwrap().id, 5);
        let section = std::fs::read(d.join("node.json")).unwrap();
        let elsewhere = serde_json::to_vec(&instruction(3, 9, MemberAction::Join)).unwrap();
        assert_eq!(act(&c, &elsewhere).await.unwrap(), Outcome::Stay);
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), section);
        assert!(store_dir(d).exists() && d.join(MEMBER_DIR).exists());
        for json in [told(2, MemberAction::Leave), told(5, MemberAction::Join)] {
            member(d, 2, false);
            let c = ctx(d, &ca);
            assert_eq!(act(&c, &json).await.unwrap(), Outcome::Ended);
            assert_eq!(crate::node_config(d).unwrap().member, None);
            // Wiped only once its standby has stopped: `leave`.
            assert!(store_dir(d).exists());
        }
        // Not a member: a leave changes nothing.
        plain(d);
        let c = ctx(d, &ca);
        assert_eq!(
            act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
            Outcome::Stay
        );
        // An instruction not of its form: refused, nothing done.
        assert!(act(&c, b"{}").await.is_err());
        // A controller node: nothing, unless its membership ends (a later id of its cluster:
        // `a_voter_told_of_a_later_membership_of_its_cluster_writes_its_role_away`).
        let ctl = node(
            Some(MemberConfig::controller(torngat_members::FIRST_ID, uid(1))),
            Role::Controller,
        );
        write_section(d, &ctl, ctl.member.clone()).unwrap();
        let c = ctx(d, &ca);
        let other_cluster = serde_json::to_vec(&instruction(2, 9, MemberAction::Join)).unwrap();
        assert_eq!(act(&c, &other_cluster).await.unwrap(), Outcome::Stay);
        // A leave of a later id of its cluster ends its membership (#144 Q10; before: nothing):
        // here refused, its list naming no other controller, and nothing written.
        let before = std::fs::read(d.join("node.json")).unwrap();
        assert!(act(&c, &told(2, MemberAction::Leave)).await.is_err());
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
    }

    /// A running node ([`running`]): the sender of instructions, the stop and the task.
    type Running = (
        tokio::sync::watch::Sender<Option<Vec<u8>>>,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<Res<Option<&'static str>>>,
        Arc<std::sync::atomic::AtomicUsize>,
    );

    /// Runs the node for `data` as it is now (the agent's membership loop, its program's standby
    /// in this process: [`Here`]); with the count of its standby's failed starts.
    fn running(data: &Path, ca: &Arc<Ca>) -> Running {
        let (tell, told) = tokio::sync::watch::channel(None);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (_left, left) = tokio::sync::watch::channel(false);
        let c = ctx(data, ca);
        let failed = c.standby.failed_starts.clone();
        let program = Here::new(&c);
        let task = membership(c, program, told, left, stopped);
        (tell, stop, task, failed)
    }

    async fn ended(
        task: tokio::task::JoinHandle<Res<Option<&'static str>>>,
    ) -> Option<&'static str> {
        tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("run ends")
            .unwrap()
            .unwrap()
    }

    /// A member that lost its store does not start its copy, and keeps running and acting on what
    /// it is told: told to leave, once its leave guard allows it (opened by this test: with no
    /// replica it has no evidence, and in a real run only `torngatd member reset` clears it since
    /// S1-6b), it wipes its store and member directory and restarts as a plain node; told then to
    /// join under a new id, it becomes that member, whose copy starts (empty, from its leader).
    /// Renamed in S1-6b fix round 1 (was `a_member_that_lost_its_store_still_leaves_and_joins_again`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_that_lost_its_store_leaves_once_its_guard_allows_and_joins_again() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let (tell, _stop, task, failed) = running(d, &ca);
        // The copy is refused (no data, no leader): the loop has reported it and waits to try
        // again, still running.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while failed.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(tokio::time::Instant::now() < deadline, "no failed start");
            assert!(
                !task.is_finished(),
                "a standby that cannot start ends nothing"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !task.is_finished(),
            "a standby that cannot start ends nothing"
        );
        tell.send_replace(Some(told(2, MemberAction::Leave)));
        assert!(ended(task).await.is_some());
        assert_eq!(crate::node_config(d).unwrap().member, None);
        assert!(!store_dir(d).exists() && !d.join(MEMBER_DIR).exists());

        // As a plain node: a join under a new id.
        let (tell, _stop, task, _) = running(d, &ca);
        tell.send_replace(Some(told(5, MemberAction::Join)));
        assert!(ended(task).await.is_some());
        let m = crate::node_config(d).unwrap().member.unwrap();
        assert_eq!((m.id, m.address), (5, Some(at(2))));
        assert!(m.bootstrap.is_some());
        assert_eq!(ClusterUid::read(&store_dir(d)).unwrap(), Some(uid(1)));

        // That member's copy starts: its store is opened (Raft's files made) and runs until
        // stopped.
        let (_tell, stop, task, failed) = running(d, &ca);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !store_dir(d).join("sm").exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the copy never opened"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!task.is_finished());
        assert_eq!(
            failed.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "it started"
        );
        stop.send_replace(true);
        assert_eq!(ended(task).await, None);
    }

    /// A member told to leave while its copy runs stops the copy (its store closed) before the
    /// store and the member directory are removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_that_leaves_stops_its_store_before_wiping_it() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        let store = standby.wired.store.clone();
        assert_eq!(
            act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
            Outcome::Ended
        );
        leave(Some(standby), d).await.unwrap();
        let k = torngat_store::Key::new("compute", ["x"]).unwrap();
        let closed = store
            .put(k, Vec::new(), torngat_store::Precondition::None)
            .await;
        assert!(
            matches!(closed, Err(torngat_store::StoreError::Closed)),
            "{closed:?}"
        );
        assert!(!store_dir(d).exists() && !d.join(MEMBER_DIR).exists());
    }

    /// A member whose store has data starts again without its leader, read from the state Raft
    /// loaded (not from its first metrics, which show no membership): never taken for one that
    /// lost its store. Opened again and again right after the store opens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_with_data_is_never_taken_for_one_that_lost_its_store() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        // Its store knows voters (openraft initializes only a membership with this replica in it).
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        let node = torngat_store::Node::default;
        s.initialize(std::collections::BTreeMap::from([(1, node()), (2, node())]))
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        for _ in 0..10 {
            let standby = Standby::start(&c.standby, &m).await.unwrap();
            standby.stop().await.unwrap();
        }
    }

    /// A member with data whose section still names its first leader (#144 step 1, S1-6: the
    /// program never writes `node.json`; before, its start wrote the latch itself and failed when
    /// it could not): its store has applied its own addition (Q125 a; its data made it its own
    /// only voter), so the start, a restart after the addition, decides from what the store
    /// loaded, before Raft's first metrics: its listener does not take the leader, and it reports
    /// at once, for the agent to remove the leader; it writes nothing in the node's directory
    /// (read-only here); its store is shut down when it stops (it opens again at once).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_with_data_reports_its_latch_and_writes_no_section() {
        use std::os::unix::fs::PermissionsExt;
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.initialize(std::collections::BTreeMap::from([(
            2,
            torngat_store::Node::default(),
        )]))
        .await
        .unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(20)))
            .metrics(torngat_peer::wired::applied_own_addition, "applied")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let before = std::fs::read(d.join("node.json")).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o500)).unwrap();
        let started = Standby::start(&c.standby, &m).await;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let standby = started.unwrap();
        // Decided at the start, from what the store loaded: not taken, reported at once.
        assert!(
            !standby.named,
            "the leader named is taken after the addition"
        );
        assert_eq!(c.standby.reports.now().voters_known, Some(2));
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
        standby.stop().await.unwrap();
        let again = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        again.shutdown().await.unwrap();
    }

    /// A member whose store knows a voter but has not applied its own addition (its first data
    /// stopped before it: here a membership of two voters that its store alone cannot commit)
    /// keeps its first leader (Q125 a): the start does not report the latch, so neither the agent
    /// nor the program removes the leader's name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_with_data_short_of_its_addition_keeps_its_first_leader() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        let node = torngat_store::Node::default;
        s.initialize(std::collections::BTreeMap::from([(1, node()), (2, node())]))
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        assert!(standby.named);
        assert!(
            torngat_peer::knows_voters(&standby.wired.store)
                .await
                .unwrap()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(c.standby.reports.now().voters_known, None);
        standby.stop().await.unwrap();
    }

    /// Log id `index` of member 1 leading in term 1.
    fn log_of_1(index: u64) -> openraft::alias::LogIdOf<torngat_store::TypeConfig> {
        openraft::alias::LogIdOf::<torngat_store::TypeConfig>::new(
            openraft::impls::leader_id_adv::LeaderId {
                term: 1,
                node_id: 1,
            },
            index,
        )
    }

    /// A membership entry at `index`: member 1 the voter, `learners` the learners.
    fn membership_at(
        index: u64,
        learners: Vec<NodeId>,
    ) -> openraft::alias::EntryOf<torngat_store::TypeConfig> {
        openraft::alias::EntryOf::<torngat_store::TypeConfig> {
            log_id: log_of_1(index),
            payload: openraft::EntryPayload::Membership(openraft::alias::MembershipOf::<
                torngat_store::TypeConfig,
            >::new_with_defaults(
                vec![std::collections::BTreeSet::from([1])],
                learners,
            )),
        }
    }

    /// Appends `entries` after `prev` to `store`, as member 1 leading in term 1 sends them, with
    /// `commit` the last entry it has committed.
    async fn append_from_1(
        store: &torngat_store::Store,
        prev: Option<u64>,
        entries: Vec<openraft::alias::EntryOf<torngat_store::TypeConfig>>,
        commit: Option<u64>,
    ) {
        let r = store
            .raft()
            .append_entries(openraft::raft::AppendEntriesRequest {
                vote: openraft::alias::VoteOf::<torngat_store::TypeConfig>::new_committed(1, 1),
                prev_log_id: prev.map(log_of_1),
                entries,
                leader_commit: commit.map(log_of_1),
            })
            .await
            .unwrap();
        assert!(r.is_ok(), "{r:?}");
        if let Some(c) = commit {
            store
                .raft()
                .wait(Some(Duration::from_secs(20)))
                .applied_index_at_least(Some(c), "applied")
                .await
                .unwrap();
        }
    }

    /// Q132 a, Q137. A member that starts with data whose addition is applied and committed, and
    /// a later change (its removal) appended but not committed: the effective membership Raft
    /// loads no longer names it, the committed one does, so the start sees the addition applied
    /// (`applied_own_addition_at_open` reads both): its listener does not take the leader, and it
    /// reports at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_sees_its_addition_applied_under_a_later_change_not_committed() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        // Its addition (a learner) at 0, committed and applied; its removal at 1, not committed.
        append_from_1(
            &s,
            None,
            vec![membership_at(0, vec![2]), membership_at(1, vec![])],
            Some(0),
        )
        .await;
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        assert!(
            !standby.named,
            "the leader named is taken after the addition"
        );
        assert_eq!(c.standby.reports.now().voters_known, Some(2));
        standby.stop().await.unwrap();
    }

    /// Q132 a, Q137. A member that starts named (its addition appended, not committed): once its
    /// leader commits the addition, the program's watcher sees it applied and ends the bootstrap
    /// rule on the replica's listeners itself (no call reaches them here, so nothing else would).
    /// The latch is one-way (`bootstrap_ends_for_good_once_its_addition_is_applied` in
    /// `crates/peer`), so a later change cannot reopen it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_watcher_ends_the_bootstrap_rule_once_the_addition_is_applied() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        append_from_1(&s, None, vec![membership_at(0, vec![2])], None).await;
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        assert!(standby.named);
        assert!(!standby.wired.bootstrap_ended());
        append_from_1(&standby.wired.store, Some(0), vec![], Some(0)).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while c.standby.reports.now().voters_known.is_none() {
            assert!(tokio::time::Instant::now() < deadline, "never reported");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            standby.wired.bootstrap_ended(),
            "the watcher saw the addition applied and left the rule open"
        );
        standby.stop().await.unwrap();
    }

    /// Member 2 of cluster 1 with no data, as [`member`] makes it, its peer address and its
    /// named leader's (member 1) on loopback: `own` and `leader`.
    fn member_on_loopback(data: &Path, own: SocketAddr, leader: SocketAddr) {
        member(data, 2, true);
        let mut cfg = crate::node_config(data).unwrap();
        let m = cfg.member.as_mut().unwrap();
        m.address = Some(own);
        if let Some(l) = m.bootstrap.as_mut() {
            l.address = leader;
        }
        write_section(data, &cfg, cfg.member.clone()).unwrap();
    }

    /// A free port on loopback address `127.0.0.<k>`.
    fn loopback(k: u8) -> SocketAddr {
        let l = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, k], 0))).unwrap();
        l.local_addr().unwrap()
    }

    /// Waits up to `wait` for a connection on `leader`: where it came from.
    async fn asked(leader: &tokio::net::TcpListener, wait: Duration) -> Option<std::net::IpAddr> {
        tokio::time::timeout(wait, leader.accept())
            .await
            .ok()
            .map(|a| a.unwrap().1.ip())
    }

    /// #404 T1. A standby with no data, named to a leader, asks that leader from its section's own
    /// peer address (here the named leader is a bare socket: the ask fails, and is made again);
    /// once stopped, it asks no more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standby_with_no_data_asks_its_named_leader_from_its_own_address_until_stopped() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        let leader = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 11], 0)))
            .await
            .unwrap();
        member_on_loopback(d, loopback(12), leader.local_addr().unwrap());
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        let from = asked(&leader, Duration::from_secs(10)).await;
        assert_eq!(from, Some(std::net::IpAddr::from([127, 0, 0, 12])));
        standby.stop().await.unwrap();
        // Connections made before the stop may still wait in the backlog.
        while asked(&leader, Duration::from_millis(50)).await.is_some() {}
        assert_eq!(asked(&leader, Duration::from_secs(1)).await, None);
    }

    /// #404 T2 (edges 9 and 10). A standby restarted while it has no data asks its named leader
    /// again; one that starts with data (it knows a voter) asks no one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standby_restarted_while_joining_asks_its_named_leader_again() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        let leader = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 13], 0)))
            .await
            .unwrap();
        member_on_loopback(d, loopback(14), leader.local_addr().unwrap());
        for _ in 0..2 {
            let c = ctx(d, &ca);
            let m = c.cfg.member.clone().unwrap();
            let standby = Standby::start(&c.standby, &m).await.unwrap();
            assert!(asked(&leader, Duration::from_secs(10)).await.is_some());
            standby.stop().await.unwrap();
            while asked(&leader, Duration::from_millis(50)).await.is_some() {}
        }
        // With data: a membership of two voters its store alone cannot commit.
        let s = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        let node = torngat_store::Node::default;
        s.initialize(std::collections::BTreeMap::from([(1, node()), (2, node())]))
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let standby = Standby::start(&c.standby, &m).await.unwrap();
        assert!(standby.named);
        assert_eq!(asked(&leader, Duration::from_secs(1)).await, None);
        standby.stop().await.unwrap();
    }

    /// A start that fails after its store opened (here: no data and no first leader to take it
    /// from, a lost store) shuts the store down on that path: it opens again at once. (The point
    /// of `a_start_that_fails_on_its_section_shuts_its_store_down`, whose failure, the section
    /// written by the start, no longer exists since #144 step 1, S1-6.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_that_fails_after_its_store_opened_shuts_it_down() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let c = ctx(d, &ca);
        let m = c.cfg.member.clone().unwrap();
        let e = Standby::start(&c.standby, &m).await.err().unwrap();
        assert!(e.to_string().contains("no data and no leader"), "{e}");
        let again = torngat_store::Store::open(
            store_dir(d),
            2,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        again.shutdown().await.unwrap();
    }

    /// An address correction decides from the section on disk, not from `node.json` as `run`
    /// read it: once the first leader's name is gone (the member has data), a correction neither
    /// moves the member nor writes the name back.
    #[tokio::test]
    async fn an_address_correction_reads_the_section_on_disk() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        // As `run` read it: with its first leader.
        let c = ctx(d, &ca);
        assert!(c.cfg.member.as_ref().unwrap().bootstrap.is_some());
        // Its store knows a voter since: the name goes.
        clear_bootstrap(d, 2).unwrap();
        let mut moved = instruction(2, 1, MemberAction::Join);
        moved.address = Some(at(7));
        let json = serde_json::to_vec(&moved).unwrap();
        assert_eq!(act(&c, &json).await.unwrap(), Outcome::Stay);
        let m = crate::node_config(d).unwrap().member.unwrap();
        assert_eq!((m.address, m.bootstrap), (Some(at(2)), None));
    }

    /// A standby told that its membership (same id, same cluster) is now a controller's: its
    /// section becomes a controller's, and `torngatd` restarts to run as one; told again, nothing.
    /// A controller's section is never made a standby's again (that takes a new id), and a node
    /// with a controller's section that does not vote yet is not refused at start.
    #[tokio::test]
    async fn a_standby_told_it_is_a_controller_becomes_one_under_its_id() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, true);
        let promoted = MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(2, 1, MemberAction::Join)
        };
        let json = serde_json::to_vec(&promoted).unwrap();
        // Another id, or another cluster: not this membership.
        let other = MemberInstruction {
            cluster_uid: uid(2).to_string(),
            ..promoted.clone()
        };
        assert_eq!(
            act(&ctx(d, &ca), &serde_json::to_vec(&other).unwrap())
                .await
                .unwrap(),
            Outcome::Stay
        );
        assert_eq!(
            crate::node_config(d).unwrap().member.unwrap().kind,
            MemberKind::NonVoting
        );
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Promoted);
        let cfg = crate::node_config(d).unwrap();
        let m = of(&cfg).unwrap().unwrap();
        assert_eq!((m.id, m.kind), (2, MemberKind::Controller));
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Stay);
        // Told it is a standby again under the same id: kept a controller.
        let json = told(2, MemberAction::Join);
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Stay);
        assert_eq!(
            crate::node_config(d).unwrap().member.unwrap().kind,
            MemberKind::Controller
        );
    }

    /// A controller member that does not vote, told its membership ended (its role taken away
    /// before it voted): its section goes first, then its store, its member certificates and the
    /// keys a leader needs that it was given; its identity stays.
    #[tokio::test]
    async fn a_controller_member_that_leaves_wipes_the_keys_it_was_given() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        update_section(d, |m| {
            m.kind = MemberKind::Controller;
            (true, ())
        })
        .unwrap();
        for f in [
            "pki/ca.pem",
            "pki/ca.key",
            "keys/platform.key",
            "identity/ca.pem",
        ] {
            let p = d.join(f);
            crate::private_dir(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "x").unwrap();
        }
        let ended = MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(2, 1, MemberAction::Leave)
        };
        let json = serde_json::to_vec(&ended).unwrap();
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Ended);
        assert!(crate::node_config(d).unwrap().member.is_none());
        leave(None, d).await.unwrap();
        for gone in ["pki", "keys/platform.key", "store", "member"] {
            assert!(!d.join(gone).exists(), "{gone}");
        }
        assert!(d.join("identity/ca.pem").exists());
    }

    /// A standby back after its peer certificate expired does not present it: the one kept on
    /// disk is used only while it is valid, for its member key (not one for the node key, #144
    /// S1-3) and for its node's name, otherwise a new one is asked of the controller (here
    /// unreachable: the start fails and is tried again, as `run` does).
    #[tokio::test]
    async fn an_expired_peer_certificate_is_not_kept() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        write_section(d, &node(None, Role::Agent), None).unwrap();
        let ca = Ca::generate().unwrap();
        let node_key = torngat_pki::ca::node_key().unwrap();
        let node_key = torngat_agent::NodeKey::File(node_key.serialize_pem().into_bytes());
        let key = MemberKey::load_or_make(d, 2).unwrap();
        let s2 = Name::new("s2").unwrap();
        let unreachable =
            crate::program::Agent::unreachable(&d.join("agent.sock"), ca.cert_pem(), 2).unwrap();
        let issuer = Issuer::Agent(Arc::new(unreachable), d.to_path_buf(), s2.clone(), 2);
        let kept_as = |name: &Name, spki: &[u8], at: OffsetDateTime| {
            let issued = ca.sign_peer(name, spki, at).unwrap();
            crate::private_dir(&d.join(MEMBER_DIR)).unwrap();
            crate::replace_private(
                &d.join(MEMBER_DIR).join(PEER_FILE),
                issued.chain_pem.as_bytes(),
            )
            .unwrap();
        };
        let kept_for = |spki: &[u8], at| kept_as(&s2, spki, at);
        let kept = |at| kept_for(key.spki(), at);
        let now = OffsetDateTime::now_utc();
        kept(now);
        let (_, until) = peer_cert(&issuer, &key).await.unwrap();
        assert!(until > now, "a valid one is kept");
        kept(now - time::Duration::days(31));
        assert!(issuer.kept(&key).is_none());
        assert!(
            peer_cert(&issuer, &key).await.is_err(),
            "an expired one is not used: a new one is asked for"
        );
        kept_for(&node_key.spki().unwrap(), now);
        assert!(issuer.kept(&key).is_none(), "one for the node key is not");
        kept_as(&Name::new("s3").unwrap(), key.spki(), now);
        assert!(issuer.kept(&key).is_none(), "one for another node is not");
        let other = ca
            .sign_peer(&Name::new("s3").unwrap(), key.spki(), now)
            .unwrap();
        let e = keep(d, &s2, &key, &other.chain_pem)
            .unwrap_err()
            .to_string();
        assert!(e.contains("for node s3, not s2"), "{e}");
    }

    /// #144 S1-3, J2: a first start cut short after its CSR left (the leader may have pinned its
    /// key) asks again with the same member key: nothing removes it while its section is the
    /// node's. S1-6b: the key is member 5's alone; a later membership of the node (member 6) makes
    /// another, and every wipe removes the member directory, the key with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_certificate_cut_short_is_asked_again_for_the_same_key() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        plain(d);
        let c = ctx(d, &ca);
        // The join: its section written, then its first start, cut after its request left (its
        // key made, no store directory yet).
        let Outcome::Joins(m) = super::act(&c.agent, &told(5, MemberAction::Join)).unwrap() else {
            panic!("not a join");
        };
        join(&c.agent, (*m).clone()).unwrap();
        let first = MemberKey::load_or_make(d, 5).unwrap().spki_sha256();
        assert!(!store_dir(d).exists());
        // Started again: the same key asks, and the first start completes.
        first_start(d, &(c.standby.issuer)(5), &m).await.unwrap();
        assert_eq!(MemberKey::load(d, 5).unwrap().spki_sha256(), first);
        assert!(store_dir(d).exists());
        // Its membership ends: the key goes with it.
        write_section(d, &crate::node_config(d).unwrap(), None).unwrap();
        leave(None, d).await.unwrap();
        assert!(!d.join(MEMBER_DIR).exists());
        // A later membership has a key of its own; `member reset`'s wipe removes it too.
        let c = ctx(d, &ca);
        assert!(matches!(
            act(&c, &told(6, MemberAction::Join)).await.unwrap(),
            Outcome::Joins(_)
        ));
        assert!(MemberKey::load(d, 5).is_err(), "member 5's key is gone");
        assert_ne!(MemberKey::load(d, 6).unwrap().spki_sha256(), first);
        write_section(d, &crate::node_config(d).unwrap(), None).unwrap();
        wipe(d).unwrap();
        assert!(!crate::member_key::path(d, 6).exists());
    }

    /// The bootstrap leader is removed from the section once, and only from the membership it
    /// was written for.
    #[test]
    fn the_bootstrap_leader_is_cleared_for_its_membership_only() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        member(d, 2, true);
        clear_bootstrap(d, 3).unwrap();
        assert!(
            crate::node_config(d)
                .unwrap()
                .member
                .unwrap()
                .bootstrap
                .is_some()
        );
        clear_bootstrap(d, 2).unwrap();
        let m = crate::node_config(d).unwrap().member.unwrap();
        assert_eq!((m.id, m.bootstrap), (2, None));
    }

    #[test]
    fn a_uid_is_read_back_as_written() {
        let uid = ClusterUid::from_bytes([0xab; 16]);
        assert_eq!(parse_uid(&uid.to_string()), Some(uid));
        for bad in [
            "",
            "ab",
            &"AB".repeat(16),
            &"ab".repeat(17),
            &"zz".repeat(16),
        ] {
            assert_eq!(parse_uid(bad), None, "{bad:?}");
        }
    }

    /// A node whose copy was cleared (`torngatd member reset`) as member 3 of cluster 1 does not
    /// join member 3 again, nor an earlier id there (logged once); it joins a later id of that
    /// cluster, and any id of another cluster, and the mark then goes.
    #[tokio::test]
    async fn a_cleared_membership_is_not_joined_again() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        let marked = |d: &Path| {
            plain(d);
            let cfg = NodeConfig {
                cleared_member: Some(Cleared {
                    version: VERSION,
                    cluster: uid(1).to_string(),
                    id: 3,
                }),
                ..node(None, Role::Agent)
            };
            write_section(d, &cfg, None).unwrap();
        };
        marked(d);
        let c = ctx(d, &ca);
        for id in [3, 2, 3] {
            assert_eq!(
                act(&c, &told(id, MemberAction::Join)).await.unwrap(),
                Outcome::Stay
            );
            assert!(crate::node_config(d).unwrap().member.is_none());
            assert!(!store_dir(d).exists());
        }
        assert_eq!(c.ignored_joins.lock().unwrap().len(), 2, "each logged once");
        for json in [
            told(4, MemberAction::Join),
            serde_json::to_vec(&instruction(3, 9, MemberAction::Join)).unwrap(),
        ] {
            marked(d);
            let c = ctx(d, &ca);
            assert!(matches!(act(&c, &json).await.unwrap(), Outcome::Joins(_)));
            let cfg = crate::node_config(d).unwrap();
            assert!(cfg.member.is_some() && cfg.cleared_member.is_none());
        }
    }

    /// A mark of a cleared membership of a version this release does not read fails closed:
    /// `node.json` is refused at start (`of`), as a member section of another version is, so no
    /// join it should keep out is ever taken.
    #[test]
    fn a_mark_of_another_version_is_refused_at_start() {
        let mark = |version| Cleared {
            version,
            cluster: uid(1).to_string(),
            id: 3,
        };
        let cfg = NodeConfig {
            cleared_member: Some(mark(2)),
            ..node(None, Role::Agent)
        };
        let e = of(&cfg).unwrap_err().to_string();
        assert!(
            e.contains("cleared_member") && e.contains("version 2"),
            "{e}"
        );
        let cfg = NodeConfig {
            cleared_member: Some(mark(VERSION)),
            ..node(None, Role::Agent)
        };
        assert!(of(&cfg).unwrap().is_none());
    }

    /// The mark of a cleared membership in `node.json`, version 1. Known answer: only ever added
    /// to.
    #[test]
    fn the_cleared_member_mark_known_answer() {
        let c = Cleared::of(&MemberConfig {
            id: 4,
            kind: MemberKind::NonVoting,
            ..MemberConfig::controller(
                torngat_members::FIRST_ID,
                ClusterUid::from_bytes([0x22; 16]),
            )
        });
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(
            json,
            r#"{"version":1,"cluster":"22222222222222222222222222222222","id":4}"#
        );
        assert_eq!(serde_json::from_str::<Cleared>(&json).unwrap(), c);
        assert!(serde_json::from_str::<Cleared>(&json.replace('}', r#","x":1}"#)).is_err());
        let cfg = NodeConfig {
            cleared_member: Some(c),
            ..node(None, Role::Agent)
        };
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(text.contains(r#""cleared_member":{"version":1,"#), "{text}");
        let plain = serde_json::to_string(&node(None, Role::Agent)).unwrap();
        assert!(
            !plain.contains("cleared_member"),
            "absent when there is none"
        );
    }

    /// The member section's stored form, version 1. Known answer: only ever added to.
    #[test]
    fn the_member_section_known_answer() {
        let m = MemberConfig::controller(
            torngat_members::FIRST_ID,
            ClusterUid::from_bytes([0x11; 16]),
        );
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(
            json,
            r#"{"version":1,"id":1,"cluster":"11111111111111111111111111111111","kind":"controller"}"#
        );
        assert_eq!(serde_json::from_str::<MemberConfig>(&json).unwrap(), m);
        assert!(serde_json::from_str::<MemberConfig>(&json.replace('}', r#","x":1}"#)).is_err());
    }

    /// Writes the files of the keys a leader needs as a controller member holds them: the CA's
    /// certificate and key beside the node's own copy of the certificate, and a platform key.
    fn hold_keys(data: &Path, ca: &Ca) {
        for dir in ["pki", "keys", "identity"] {
            crate::private_dir(&data.join(dir)).unwrap();
        }
        ca.save(&data.join("pki")).unwrap();
        std::fs::write(data.join("identity/ca.pem"), ca.cert_pem()).unwrap();
        torngat_keys::PlatformKey::generate()
            .unwrap()
            .save(&data.join("keys/platform.key"))
            .unwrap();
    }

    /// A controller member told to run the controller's services writes the controller's role in
    /// `node.json` (from disk, its section and `controller` address kept) only for its own
    /// membership, as a controller's, and once it holds the keys; then it is a controller and the
    /// same instruction changes nothing more.
    #[tokio::test]
    async fn a_controller_member_switches_to_the_controllers_role_once_it_holds_the_keys() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let run = MemberInstruction {
            kind: MemberKind::Controller,
            run_controller: true,
            ..instruction(2, 1, MemberAction::Join)
        };
        let json = serde_json::to_vec(&run).unwrap();
        // A standby's section: made a controller's first (the instruction says so), no switch.
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Promoted);
        // Without the keys (its identity holds the CA certificate, as every node's): not yet.
        crate::private_dir(&d.join("identity")).unwrap();
        std::fs::write(d.join("identity/ca.pem"), ca.cert_pem()).unwrap();
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Stay);
        assert_eq!(crate::node_config(d).unwrap().role, Role::Agent);
        hold_keys(d, &ca);
        // Another cluster's: refused, nothing written.
        let other = MemberInstruction {
            cluster_uid: uid(2).to_string(),
            ..run.clone()
        };
        let other = serde_json::to_vec(&other).unwrap();
        assert_eq!(act(&ctx(d, &ca), &other).await.unwrap(), Outcome::Stay);
        assert_eq!(crate::node_config(d).unwrap().role, Role::Agent);
        let before = crate::node_config(d).unwrap();
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Switched);
        let after = crate::node_config(d).unwrap();
        assert_eq!(after.role, Role::Controller);
        assert_eq!(
            (after.member, after.controller),
            (before.member, before.controller)
        );
        // As a controller now: only its own leave counts.
        assert_eq!(act(&ctx(d, &ca), &json).await.unwrap(), Outcome::Stay);
        assert!(!switch(d, 2, &uid(1).to_string(), keys_in(d)).unwrap());
    }

    /// A controller member of cluster 1 in `d` (member 2), holding the keys, whose list names
    /// another controller: what a leave acts on.
    fn controller_member(d: &Path, ca: &Ca) {
        member(d, 2, false);
        update_section(d, |m| {
            m.kind = MemberKind::Controller;
            (true, ())
        })
        .unwrap();
        hold_keys(d, ca);
        let mut cfg = crate::node_config(d).unwrap();
        cfg.role = Role::Controller;
        write_section(d, &cfg, cfg.member.clone()).unwrap();
        list(d, &[("ctl", 1, 1)]);
    }

    /// A controller's leave of its own membership, as the controller tells it.
    fn own_leave() -> Vec<u8> {
        serde_json::to_vec(&MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(2, 1, MemberAction::Leave)
        })
        .unwrap()
    }

    /// A controller that answered `left` to a controller recovered alone (its `node.json` written
    /// by then) ends its run on that signal (#234, 10c).
    #[tokio::test]
    async fn a_controller_that_answered_left_ends_its_run() {
        let data = tempfile::tempdir().unwrap();
        let (_told, instructions) = tokio::sync::watch::channel(None::<Vec<u8>>);
        let (left, left_rx) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(follow_as_controller(
            data.path().to_path_buf(),
            instructions,
            crate::meeting::Guard::open(),
            left_rx,
        ));
        left.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(ended.contains("recovered alone"), "{ended}");
    }

    /// Code review N9 (10c round 1): once the `left` signal's sender is gone, its branch is off and
    /// the controller still acts on what it is told (before, it waited forever there).
    #[tokio::test]
    async fn a_controller_acts_on_its_leave_once_the_left_signal_is_gone() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        controller_member(d, &Ca::generate().unwrap());
        let (told, instructions) = tokio::sync::watch::channel(None::<Vec<u8>>);
        let (left, left_rx) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(follow_as_controller(
            d.to_path_buf(),
            instructions,
            crate::meeting::Guard::open(),
            left_rx,
        ));
        drop(left);
        tokio::task::yield_now().await;
        told.send_replace(Some(own_leave()));
        let ended = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("still waiting")
            .unwrap();
        assert!(ended.is_ok(), "{ended:?}");
        let cfg = crate::node_config(d).unwrap();
        assert_eq!((cfg.role, cfg.member), (Role::Agent, None));
    }

    /// A standby's leave held by the guard (its process just started, no replica yet) is refused
    /// with the guard's error and tried again at the guard's pace, not at [`RETRY`]; once the guard
    /// allows it, the same leave ends its membership.
    #[tokio::test]
    async fn a_standby_s_leave_held_by_the_guard_is_tried_again_at_its_pace() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let timing = crate::meeting::Timing::QUICK;
        let mut held = ctx(d, &ca);
        held.agent.guard = Arc::new(crate::meeting::Guard::new(
            tokio::time::Instant::now(),
            timing,
        ));
        let e = act(&held, &told(2, MemberAction::Leave)).await.unwrap_err();
        assert!(e.is::<crate::meeting::Held>(), "{e}");
        assert_eq!(held.guard.retry_after(&*e, RETRY), timing.sample);
        let other: Box<dyn std::error::Error + Send + Sync> = "another failure".into();
        assert_eq!(held.guard.retry_after(&*other, RETRY), RETRY);
        assert!(
            crate::node_config(d).unwrap().member.is_some(),
            "nothing written"
        );
        let c = ctx(d, &ca);
        assert_eq!(
            act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
            Outcome::Ended
        );
        assert!(crate::node_config(d).unwrap().member.is_none());
    }

    /// A node whose role is the controller's (a voter) leaves only on a leave of its own
    /// membership in its own cluster, and only once its list names another controller:
    /// `node.json` is written with the role of an agent and no section, and nothing is wiped yet
    /// (the store is open until `torngatd` restarts as a plain node). Before that, `wipe` refuses
    /// to remove a controller's store and keys.
    #[tokio::test]
    async fn a_voter_leaves_only_its_own_membership_and_writes_its_role_away_first() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Ca::generate().unwrap();
        member(d, 2, false);
        update_section(d, |m| {
            m.kind = MemberKind::Controller;
            (true, ())
        })
        .unwrap();
        hold_keys(d, &ca);
        let mut cfg = crate::node_config(d).unwrap();
        cfg.role = Role::Controller;
        write_section(d, &cfg, cfg.member.clone()).unwrap();
        let e = wipe(d).unwrap_err().to_string();
        assert!(e.contains("controller's role"), "{e}");
        let leave_of = |id, cluster| MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(id, cluster, MemberAction::Leave)
        };
        let join = MemberInstruction {
            kind: MemberKind::Controller,
            ..instruction(2, 1, MemberAction::Join)
        };
        for other in [join, leave_of(1, 1), leave_of(2, 2)] {
            assert_eq!(
                act_as_controller(d, &other, &crate::meeting::Guard::open()).unwrap(),
                Outcome::Stay,
                "{other:?}"
            );
            assert_eq!(
                std::fs::read(d.join("node.json")).unwrap(),
                serde_json::to_vec_pretty(&cfg).unwrap()
            );
        }
        // No list naming another controller yet: refused, to be tried again, nothing written.
        assert!(act_as_controller(d, &leave_of(2, 1), &crate::meeting::Guard::open()).is_err());
        assert_eq!(
            std::fs::read(d.join("node.json")).unwrap(),
            serde_json::to_vec_pretty(&cfg).unwrap()
        );
        list(d, &[("ctl", 1, 1)]);
        assert_eq!(
            act_as_controller(d, &leave_of(2, 1), &crate::meeting::Guard::open()).unwrap(),
            Outcome::Ended
        );
        let left = crate::node_config(d).unwrap();
        assert_eq!((left.role, left.member), (Role::Agent, None));
        assert_eq!(left.controller, cfg.controller);
        for kept in ["pki/ca.key", "keys/platform.key", "store"] {
            assert!(d.join(kept).exists(), "{kept}");
        }
        // At its next start, as a plain node: all of it, its member key included (a key serves
        // one member id, #144 S1-6b).
        wipe(d).unwrap();
        for gone in ["pki", "keys/platform.key", "store", MEMBER_DIR] {
            assert!(!d.join(gone).exists(), "{gone}");
        }
    }

    /// A node whose role is the controller's, told of a later membership of its own cluster (a
    /// join for a higher id: the one it holds is over), writes its role and section away first and
    /// restarts, as it does on a leave; an earlier membership, or one of another cluster, changes
    /// nothing. Only once its list names another controller: before, through `act` (what
    /// `member::run` calls) as through [`act_as_controller`], it is refused, nothing written.
    #[tokio::test]
    async fn a_voter_told_of_a_later_membership_of_its_cluster_writes_its_role_away() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 5, false);
        update_section(d, |m| {
            m.kind = MemberKind::Controller;
            (true, ())
        })
        .unwrap();
        hold_keys(d, &ca);
        let mut cfg = crate::node_config(d).unwrap();
        cfg.role = Role::Controller;
        write_section(d, &cfg, cfg.member.clone()).unwrap();
        for other in [
            instruction(4, 1, MemberAction::Join),
            instruction(9, 2, MemberAction::Join),
        ] {
            assert_eq!(
                act_as_controller(d, &other, &crate::meeting::Guard::open()).unwrap(),
                Outcome::Stay,
                "{other:?}"
            );
            assert_eq!(
                std::fs::read(d.join("node.json")).unwrap(),
                serde_json::to_vec_pretty(&cfg).unwrap()
            );
        }
        let json = serde_json::to_vec(&instruction(9, 1, MemberAction::Join)).unwrap();
        assert!(act(&ctx(d, &ca), &json).await.is_err());
        assert_eq!(
            std::fs::read(d.join("node.json")).unwrap(),
            serde_json::to_vec_pretty(&cfg).unwrap()
        );
        list(d, &[("ctl", 1, 1)]);
        assert_eq!(
            act_as_controller(
                d,
                &instruction(9, 1, MemberAction::Join),
                &crate::meeting::Guard::open()
            )
            .unwrap(),
            Outcome::Ended
        );
        let left = crate::node_config(d).unwrap();
        assert_eq!((left.role, left.member), (Role::Agent, None));
        for kept in ["pki/ca.key", "keys/platform.key", "store"] {
            assert!(d.join(kept).exists(), "{kept}");
        }
    }

    /// Spec case 23, the node's side: a controller, the cluster's first one (member 1) as any
    /// other, ends its membership on a leave of its own id or a join for a later id only when the
    /// list of controllers it keeps names another controller, somewhere to go as a plain node.
    /// Without a list, with one that cannot be used, or with one that names only this node: the
    /// instruction is refused with an error (tried again), `node.json` and the keys as they were.
    /// Then it ends: the role of an agent, no section; its `node.json` has no `controller` address
    /// (as the first controller's never has), and its agent dials the other controller of its
    /// list.
    #[tokio::test]
    async fn a_controller_leaves_only_with_somewhere_to_go() {
        let ca = Arc::new(Ca::generate().unwrap());
        let first = NodeConfig {
            controller: None,
            ..node(
                Some(MemberConfig::controller(torngat_members::FIRST_ID, uid(1))),
                Role::Controller,
            )
        };
        for told in [
            instruction(torngat_members::FIRST_ID, 1, MemberAction::Leave),
            instruction(7, 1, MemberAction::Join),
        ] {
            let data = tempfile::tempdir().unwrap();
            let d = data.path();
            write_section(d, &first, first.member.clone()).unwrap();
            hold_keys(d, &ca);
            let before = std::fs::read(d.join("node.json")).unwrap();
            let refused = |why: &str| {
                let e = act_as_controller(d, &told, &crate::meeting::Guard::open())
                    .unwrap_err()
                    .to_string();
                assert!(e.contains("names no other controller"), "{why}: {e}");
                assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before, "{why}");
                for kept in ["pki/ca.key", "keys/platform.key"] {
                    assert!(d.join(kept).exists(), "{why}: {kept}");
                }
            };
            refused("no list");
            std::fs::write(d.join(torngat_agent::controllers::LIST_FILE), b"{").unwrap();
            refused("a list that cannot be used");
            list(d, &[("s2", 1, 9)]);
            refused("a list of this node only");
            // Through `act` (what `member::run` calls) alike.
            let json = serde_json::to_vec(&told).unwrap();
            assert!(act(&ctx(d, &ca), &json).await.is_err(), "{told:?}");
            assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);

            list(d, &[("s2", 1, 9), ("c3", 3, 10)]);
            assert_eq!(
                act_as_controller(d, &told, &crate::meeting::Guard::open()).unwrap(),
                Outcome::Ended,
                "{told:?}"
            );
            let left = crate::node_config(d).unwrap();
            assert_eq!(
                (left.role, left.member.as_ref(), left.controller.as_deref()),
                (Role::Agent, None, None)
            );
            assert_eq!(
                crate::controller_url(&left, d, SocketAddr::from(([0, 0, 0, 0], 7443))).unwrap(),
                "https://192.0.2.10:7443"
            );
        }
    }

    /// The wipe that follows a leave (a controller's at its next start as a plain node, a
    /// standby's at once) removes the store, the member certificates and the keys, never the list
    /// of controllers nor the fence: the plain node it becomes dials its list (a former first
    /// controller has no other address), and keeps the store history and revision it last acted
    /// on.
    #[test]
    fn the_wipe_of_a_leave_keeps_the_list_of_controllers_and_the_fence() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Ca::generate().unwrap();
        member(d, 2, false);
        hold_keys(d, &ca);
        list(d, &[("c1", 1, 1), ("c3", 3, 3)]);
        let fence = torngat_agent::controllers::Fence::after(None, b"history", 42);
        torngat_agent::controllers::write_fence(d, &fence).unwrap();
        let kept = [
            torngat_agent::controllers::LIST_FILE,
            torngat_agent::controllers::FENCE_FILE,
        ]
        .map(|f| (f, std::fs::read(d.join(f)).unwrap()));
        write_section(d, &crate::node_config(d).unwrap(), None).unwrap();
        let removed = wipe(d).unwrap();
        for gone in ["pki/ca.key", "keys/platform.key", "store"] {
            assert!(!d.join(gone).exists(), "{gone}");
        }
        assert!(!d.join(MEMBER_DIR).exists(), "the member key goes too");
        for (f, bytes) in kept {
            assert_eq!(std::fs::read(d.join(f)).unwrap(), bytes, "{f}");
            assert!(!removed.contains(&d.join(f)), "{f}");
        }
    }

    /// The mark of cluster 1 at `id`, as `node.json` holds it.
    fn mark(id: NodeId) -> Option<Cleared> {
        Some(Cleared {
            version: VERSION,
            cluster: uid(1).to_string(),
            id,
        })
    }

    /// RR-2 (#240, spec row 5; SECURITY-NOTES 43): a plain node's leave writes, in the replace of
    /// `node.json` that removes its section, the mark of the id it was told (the one held, or a
    /// later one: the controller names the node's latest record); a join of that cluster at that
    /// id or below is then stale (not taken), one above it is taken.
    #[tokio::test]
    async fn an_end_writes_the_mark_of_the_id_it_was_told() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        for told_id in [2, 4] {
            member(d, 2, false);
            let c = ctx(d, &ca);
            assert_eq!(
                act(&c, &told(told_id, MemberAction::Leave)).await.unwrap(),
                Outcome::Ended
            );
            let cfg = crate::node_config(d).unwrap();
            assert_eq!(cfg.member, None);
            assert_eq!(cfg.cleared_member, mark(told_id), "leave of {told_id}");
            let c = ctx(d, &ca);
            for stale in [2, told_id] {
                assert_eq!(
                    act(&c, &told(stale, MemberAction::Join)).await.unwrap(),
                    Outcome::Stay,
                    "join of {stale} after the leave of {told_id}"
                );
            }
            let later = told(told_id + 1, MemberAction::Join);
            assert!(matches!(act(&c, &later).await.unwrap(), Outcome::Joins(_)));
            assert_eq!(crate::node_config(d).unwrap().cleared_member, None);
        }
        // An end the guard holds back writes neither the section's end nor the mark.
        member(d, 2, false);
        let held = Node {
            agent: agent_ctx(d, Arc::new(Refuses)),
            ..ctx(d, &ca)
        };
        let before = std::fs::read(d.join("node.json")).unwrap();
        assert!(act(&held, &told(2, MemberAction::Leave)).await.is_err());
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
    }

    /// A leave guard that never allows an end.
    struct Refuses;

    impl Allows for Refuses {
        fn allows(&self, _id: NodeId, _votes: bool) -> Res<()> {
            Err("not yet".into())
        }
        fn retry_after(
            &self,
            _e: &(dyn std::error::Error + Send + Sync + 'static),
            other: Duration,
        ) -> Duration {
            other
        }
    }

    /// RR-2 (#240, spec row 5): a join of a later id M of its own cluster ends the membership held
    /// with the mark of M - 1: the node holds nothing of that cluster below M, and M itself is
    /// taken.
    #[tokio::test]
    async fn a_join_of_a_later_id_marks_the_id_below_it() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let c = ctx(d, &ca);
        assert_eq!(
            act(&c, &told(5, MemberAction::Join)).await.unwrap(),
            Outcome::Ended
        );
        assert_eq!(crate::node_config(d).unwrap().cleared_member, mark(4));
        let c = ctx(d, &ca);
        assert_eq!(
            act(&c, &told(4, MemberAction::Join)).await.unwrap(),
            Outcome::Stay
        );
        assert!(matches!(
            act(&c, &told(5, MemberAction::Join)).await.unwrap(),
            Outcome::Joins(_)
        ));
    }

    /// A controller member 5 of cluster 1 whose `node.json` gives it the controller's role and
    /// whose list names another controller.
    fn voter(data: &Path, ca: &Ca) {
        member(data, 5, false);
        update_section(data, |m| {
            m.kind = MemberKind::Controller;
            (true, ())
        })
        .unwrap();
        hold_keys(data, ca);
        let mut cfg = crate::node_config(data).unwrap();
        cfg.role = Role::Controller;
        write_section(data, &cfg, cfg.member.clone()).unwrap();
        list(data, &[("ctl", 1, 1)]);
    }

    /// RR-2 (#240, M1): a controller's end writes the mark by the same rule, from the instruction:
    /// a leave of its id or a later one with that id, a join of a later id M with M - 1, with its
    /// role and section written away in the same replace.
    #[test]
    fn a_controller_s_end_writes_the_mark_of_the_id_it_was_told() {
        let ca = Ca::generate().unwrap();
        for (action, told_id, marked) in [
            (MemberAction::Leave, 5, 5),
            (MemberAction::Leave, 7, 7),
            (MemberAction::Join, 9, 8),
        ] {
            let data = tempfile::tempdir().unwrap();
            let d = data.path();
            voter(d, &ca);
            let i = instruction(told_id, 1, action);
            assert_eq!(
                act_as_controller(d, &i, &crate::meeting::Guard::open()).unwrap(),
                Outcome::Ended
            );
            let cfg = crate::node_config(d).unwrap();
            assert_eq!((cfg.role, cfg.member), (Role::Agent, None));
            assert_eq!(cfg.cleared_member, mark(marked), "{action:?} of {told_id}");
        }
    }

    /// RR-2 (#240, M1): the `left` of a controller recovered alone (the program's report, no
    /// instruction) marks the id held; for another id nothing is written.
    #[test]
    fn a_controller_s_left_marks_the_id_it_held() {
        let ca = Ca::generate().unwrap();
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        voter(d, &ca);
        let before = std::fs::read(d.join("node.json")).unwrap();
        assert!(leave_as_controller(d, Some(6)).is_err());
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
        leave_as_controller(d, Some(5)).unwrap();
        let cfg = crate::node_config(d).unwrap();
        assert_eq!((cfg.role, cfg.member), (Role::Agent, None));
        assert_eq!(cfg.cleared_member, mark(5));
    }

    /// RR-2 (#240, M5, spec row 4): what the wipe removed is durable in its order before it
    /// returns: `keys/` synced once the platform key is gone, the directory once the store is gone
    /// and before the member directory (with the program's copy, the evidence a wipe cut short is
    /// finished on) goes, and the directory again last, once that is gone too.
    #[test]
    fn the_wipe_syncs_its_directory_before_it_exits() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Ca::generate().unwrap();
        member(d, 2, false);
        hold_keys(d, &ca);
        std::fs::create_dir(old_uploads(d)).unwrap();
        SYNCED.with(|s| s.borrow_mut().clear());
        wipe(d).unwrap();
        let synced = SYNCED.with(|s| s.take());
        let keys = d.join("keys");
        assert!(
            synced
                .iter()
                .any(|(p, [key, _, member])| *p == keys && !key && *member),
            "{synced:?}"
        );
        assert!(
            synced
                .iter()
                .any(|(p, [_, store, member])| p == d && !store && *member),
            "{synced:?}"
        );
        assert_eq!(
            synced.last(),
            Some(&(d.to_path_buf(), [false, false, false])),
            "{synced:?}"
        );
    }

    /// S6-N5 (#144 S2-6f): the wipe also removes the image uploads a release before the serving
    /// program left in the controller program's directory, whatever stands in their place, and
    /// follows no link out of it. Uploads that cannot be removed fail it, with the member
    /// directory (the evidence the next wipe is allowed on) still there; the next one finishes it.
    #[test]
    fn the_wipe_removes_the_uploads_of_an_earlier_release() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let data = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let kept = elsewhere.path().join("kept");
        std::fs::write(&kept, "x").unwrap();
        let d = data.path();
        let uploads = d.join("uploads");
        let filled = || {
            member(d, 2, false);
            std::fs::create_dir_all(uploads.join("0b")).unwrap();
            std::fs::write(uploads.join("0b/part"), "x").unwrap();
            symlink(elsewhere.path(), uploads.join("0b/link")).unwrap();
        };
        let mode = |m| {
            let m = std::fs::Permissions::from_mode(m);
            std::fs::set_permissions(uploads.join("0b"), m).unwrap();
        };
        filled();
        mode(0o500);
        let e = wipe(d).unwrap_err().to_string();
        mode(0o700);
        assert!(e.contains("uploads"), "{e}");
        assert!(uploads.join("0b/part").exists() && d.join(MEMBER_DIR).exists());
        assert!(wipe(d).unwrap().contains(&uploads));
        assert!(!uploads.exists() && !d.join(MEMBER_DIR).exists());
        // Left alone there, by a wipe of the earlier release.
        std::fs::create_dir(&uploads).unwrap();
        assert_eq!(wipe(d).unwrap(), std::slice::from_ref(&uploads));
        // A link in its place.
        symlink(elsewhere.path(), &uploads).unwrap();
        assert_eq!(wipe(d).unwrap(), std::slice::from_ref(&uploads));
        assert!(uploads.symlink_metadata().is_err());
        assert_eq!(std::fs::read(&kept).unwrap(), b"x");
    }

    /// RR-2 fix round 1: an end reads `node.json` again under the section's lock: what was written
    /// since the agent read it at its start stays (here its controller address), and a section
    /// that is no longer that membership is not ended again (nothing written).
    #[tokio::test]
    async fn an_end_reads_node_json_again_under_the_section_s_lock() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Arc::new(Ca::generate().unwrap());
        member(d, 2, false);
        let c = ctx(d, &ca);
        let mut now = crate::node_config(d).unwrap();
        now.controller = Some("192.0.2.9:7443".into());
        write_section(d, &now, now.member.clone()).unwrap();
        assert_eq!(
            act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
            Outcome::Ended
        );
        let after = crate::node_config(d).unwrap();
        assert_eq!(after.controller.as_deref(), Some("192.0.2.9:7443"));
        assert_eq!((after.member, after.cleared_member), (None, mark(2)));
        // The section gone meanwhile (the agent's context still names it): nothing written.
        member(d, 2, false);
        let c = ctx(d, &ca);
        plain(d);
        let before = std::fs::read(d.join("node.json")).unwrap();
        assert_eq!(
            act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
            Outcome::Stay
        );
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
        // The section on disk another membership's (another id, another cluster) while the
        // agent's context names member 2 of cluster 1: nothing written.
        for other in [3, 0] {
            member(d, 2, false);
            let c = ctx(d, &ca);
            let mut now = crate::node_config(d).unwrap();
            let mut m = now.member.clone().unwrap();
            if other == 0 {
                m.cluster = uid(2).to_string();
            } else {
                m.id = other;
            }
            now.member = Some(m.clone());
            write_section(d, &now, Some(m)).unwrap();
            let before = std::fs::read(d.join("node.json")).unwrap();
            assert_eq!(
                act(&c, &told(2, MemberAction::Leave)).await.unwrap(),
                Outcome::Stay,
                "{other}"
            );
            assert_eq!(std::fs::read(d.join("node.json")).unwrap(), before);
        }
    }
}

//! This node's membership of the store's Raft group: its section of `node.json`, the check of its
//! store's cluster uid, its peer certificate, its peer listener, and what it does with what the
//! controller tells it (`torngat_api::node::MemberInstruction`, in its `Sync` stream).
//!
//! - The first controller (`init`, `restore`) is member 1, a controller; its section is written
//!   with its store. It signs its own peer certificate with the cluster CA it holds.
//! - A node told to join as a non-voting member gets its peer certificate from the controller
//!   (`IssueMemberCertificates`), makes an empty store directory with the cluster uid, and writes
//!   its section last (with the leader to take its first data from), then `torngatd` restarts
//!   (instances run in units of their own and are not touched). From then on `run` opens its store
//!   on the peer transport and its listener. The leader named is taken once: the section's
//!   `bootstrap` is removed for good once the store knows a voter, and a member whose section has
//!   none and whose store knows no voter (it lost its store) does not start Raft: it is made a
//!   member again through the role (a new Raft id).
//! - A node told that its membership is removed writes its section away first, then wipes its
//!   store and its member certificates, and restarts as a plain node. A store directory left
//!   without a section (a crash in between) is wiped when `run` starts.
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

use crate::{NodeConfig, Res, Role};

/// The format version of `node.json`'s member section.
pub(crate) const VERSION: u32 = 1;

/// Where a non-voting member keeps its peer certificate (chain, PEM): its member certificates,
/// wiped with its store. The key is the node's own.
const MEMBER_DIR: &str = "member";
const PEER_FILE: &str = "peer.pem";

/// A peer certificate is renewed once this share of its life has passed (as node certificates).
const RENEW_AT: f64 = 2.0 / 3.0;
/// The wait before a failed renewal or a failed request is tried again.
const RETRY: Duration = Duration::from_secs(60);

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
    /// The leader its first data comes from, until its store knows a voter; then removed for good.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<MemberLeader>,
}

impl MemberConfig {
    /// The first controller's: member 1 of the cluster `uid`.
    pub(crate) fn first(uid: ClusterUid) -> Self {
        Self {
            version: VERSION,
            id: torngat_members::FIRST_ID,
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

/// A cluster uid written as 32 lowercase hex digits.
fn parse_uid(s: &str) -> Option<ClusterUid> {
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
/// node and a non-voting member's on any other. A controller node must have one.
pub(crate) fn of(cfg: &NodeConfig) -> Res<Option<&MemberConfig>> {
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
    let kind = match cfg.role {
        Role::Controller => MemberKind::Controller,
        Role::Agent => MemberKind::NonVoting,
    };
    if m.kind != kind {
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
             this member must be made again (its role taken away, then given back)",
            dir.display()
        )
        .into()),
    }
}

/// The node key as a peer key (it signs in the TPM for a TPM key).
fn peer_key(key: &torngat_agent::NodeKey) -> Res<Arc<dyn rustls::sign::SigningKey>> {
    Ok(key.tls_key(&torngat_pki::tls::provider())?)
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
    /// The controller (`IssueMemberCertificates`), for member `id`; kept in `data`'s member
    /// directory.
    Controller(Box<torngat_agent::AgentConfig>, PathBuf, NodeId),
}

impl Issuer {
    /// A new peer certificate chain for `key`.
    async fn issue(&self, key: &torngat_agent::NodeKey) -> Res<Vec<CertificateDer<'static>>> {
        match self {
            Issuer::Ca(ca, name) => {
                let issued = ca.sign_peer(name, &key.spki()?, OffsetDateTime::now_utc())?;
                chain_der(&issued.chain_pem)
            }
            Issuer::Controller(cfg, data, id) => {
                let (pem, got) = torngat_agent::member_certificates(cfg).await?;
                if got != *id {
                    return Err(format!(
                        "the controller issued member certificates for member {got}, not {id}"
                    )
                    .into());
                }
                let chain = chain_der(&pem)?;
                let dir = data.join(MEMBER_DIR);
                crate::private_dir(&dir)?;
                crate::replace_private(&dir.join(PEER_FILE), pem.as_bytes())?;
                Ok(chain)
            }
        }
    }

    /// The certificate kept on disk, if this issuer keeps one and it is valid now.
    fn kept(&self) -> Option<Vec<CertificateDer<'static>>> {
        let Issuer::Controller(_, data, _) = self else {
            return None;
        };
        let pem = std::fs::read_to_string(data.join(MEMBER_DIR).join(PEER_FILE)).ok()?;
        let chain = chain_der(&pem).ok()?;
        let leaf = chain.first()?;
        torngat_pki::member::peer_name(leaf).ok()?;
        torngat_pki::Validity::of(leaf)
            .ok()?
            .contains(OffsetDateTime::now_utc())
            .then_some(chain)
    }
}

/// This member's peer certificate for `key`: the one kept if it is valid, else a new one; and when
/// it expires.
pub(crate) async fn peer_cert(
    issuer: &Issuer,
    key: &torngat_agent::NodeKey,
) -> Res<(Arc<PeerCert>, OffsetDateTime)> {
    let chain = match issuer.kept() {
        Some(c) => c,
        None => issuer.issue(key).await?,
    };
    let until = not_after(&chain)?;
    Ok((Arc::new(PeerCert::new(chain, peer_key(key)?)?), until))
}

/// Renews `cert` (expiring at `until`) once two thirds of its life have passed, for ever.
pub(crate) async fn renew(
    issuer: Issuer,
    key: torngat_agent::NodeKey,
    cert: Arc<PeerCert>,
    mut until: OffsetDateTime,
) {
    loop {
        let life = torngat_pki::member::MEMBER_LIFETIME;
        let due = until - life + life * RENEW_AT;
        let wait = (due - OffsetDateTime::now_utc()).max(time::Duration::ZERO);
        tokio::time::sleep(wait.try_into().unwrap_or(RETRY)).await;
        let renewed = async {
            let chain = issuer.issue(&key).await?;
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
        },
    }
}

/// Serves `listener` on `address` until `stop`, binding again after a failure.
pub(crate) async fn listen(
    listener: impl Fn() -> torngat_peer::listen::PeerListener,
    address: impl Fn() -> Option<SocketAddr>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let stopped = |mut s: tokio::sync::watch::Receiver<bool>| async move {
        let _ = s.wait_for(|v| *v).await;
    };
    loop {
        if *stop.borrow() {
            return;
        }
        // The address its record gives (the first controller's once it is set).
        let Some(addr) = address() else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        match tokio::net::TcpListener::bind(addr).await {
            Ok(tcp) => {
                tracing::info!(%addr, "peer listener up");
                match listener().serve(tcp, stopped(stop.clone())).await {
                    Ok(()) => return,
                    Err(e) => tracing::error!(%addr, error = %e, "peer listener stopped"),
                }
            }
            Err(e) => {
                tracing::error!(%addr, error = %e, "cannot listen on the peer address: tried again")
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Held while `node.json`'s member section is written: the bootstrap latch and an instruction
/// never write over each other.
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

/// Removes the bootstrap leader from member `id`'s section, if `node.json` still holds that
/// membership: from now on the member takes data only from the voters its store knows.
fn clear_bootstrap(data: &Path, id: NodeId) -> Res<()> {
    let _held = SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cfg = crate::node_config(data)?;
    let Some(m) = cfg
        .member
        .as_mut()
        .filter(|m| m.id == id && m.bootstrap.is_some())
    else {
        return Ok(());
    };
    m.bootstrap = None;
    crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)
}

/// A non-voting member's store on the peer transport and its listener.
pub(crate) struct Standby {
    pub wired: Arc<torngat_peer::Wired>,
    stop: tokio::sync::watch::Sender<bool>,
    listener: tokio::task::JoinHandle<()>,
}

impl Standby {
    /// Opens member `m`'s store (its cluster uid checked first) with its peer certificate (kept,
    /// or asked of the controller), and serves its listener at its address. Its first data comes
    /// only from the leader its section names, until its store knows a voter; then the section's
    /// leader is removed for good. A store that knows no voter while the section names no leader
    /// is refused: this member lost its store, and is made again through the role.
    pub(crate) async fn start(
        data: &Path,
        m: &MemberConfig,
        agent: &torngat_agent::AgentConfig,
    ) -> Res<Self> {
        let uid = check_cluster(data, m)?;
        let address = m
            .address
            .ok_or("node.json: a member section without a peer address")?;
        let issuer = Issuer::Controller(Box::new(agent.clone()), data.to_path_buf(), m.id);
        let (cert, until) = peer_cert(&issuer, &agent.key).await?;
        let ca = chain_der(std::str::from_utf8(&agent.ca_pem)?)?;
        let ca = ca.first().ok_or("identity/ca.pem holds no certificate")?;
        let wired = Arc::new(
            torngat_peer::Wired::open(
                &store_dir(data),
                m.id,
                uid,
                ca,
                cert.clone(),
                torngat_store::default_config(),
            )
            .await?,
        );
        let bootstrap = match (torngat_peer::knows_voters(&wired.store), &m.bootstrap) {
            (true, Some(_)) => {
                clear_bootstrap(data, m.id)?;
                None
            }
            (true, None) => None,
            (false, Some(l)) => Some(bootstrap(l)),
            (false, None) => {
                wired.store.shutdown().await?;
                return Err(format!(
                    "member {} has no data and no leader to take it from (its store was lost): \
                     Raft is not started; make it a member again (take its role away, then give \
                     it back)",
                    m.id
                )
                .into());
            }
        };
        if bootstrap.is_some() {
            // The latch: once the store knows a voter, the leader named is never taken again.
            let (store, data, id) = (wired.store.clone(), data.to_path_buf(), m.id);
            tokio::spawn(async move {
                let first = store
                    .raft()
                    .wait(None)
                    .metrics(|_| torngat_peer::knows_voters(&store), "first data")
                    .await;
                if first.is_ok()
                    && let Err(e) = clear_bootstrap(&data, id)
                {
                    tracing::error!(error = %e, "cannot write node.json's member section");
                }
            });
        }
        tokio::spawn(renew(issuer, agent.key.clone(), cert, until));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let w = wired.clone();
        let listener = tokio::spawn(listen(
            move || w.listener(bootstrap.clone()),
            move || Some(address),
            stopped,
        ));
        tracing::info!(member = m.id, %address, "non-voting member of the store");
        Ok(Self {
            wired,
            stop,
            listener,
        })
    }

    /// Stops its listener, then its store.
    pub(crate) async fn stop(self) -> Res<()> {
        let _ = self.stop.send(true);
        let _ = self.listener.await;
        Ok(self.wired.store.shutdown().await?)
    }
}

/// Acts on what the controller tells this node of its membership, as it changes, until a change
/// of membership: then why `torngatd` restarts. A failure is tried again after a while.
pub(crate) async fn follow(
    data: PathBuf,
    cfg: NodeConfig,
    agent: torngat_agent::AgentConfig,
    mut told: tokio::sync::watch::Receiver<Option<Vec<u8>>>,
) -> &'static str {
    loop {
        let json = told.borrow_and_update().clone();
        if let Some(json) = json {
            match act(&data, &cfg, &agent, &json).await {
                Ok(Outcome::Stay) => {}
                Ok(Outcome::Restart(why)) => return why,
                Err(e) => {
                    tracing::error!(error = %e, "cannot act on this node's membership: tried again");
                    let _ = tokio::time::timeout(RETRY, told.changed()).await;
                    continue;
                }
            }
        }
        if told.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// Removes this node's store and member certificates (its membership is gone, or was never
/// complete). Its section must be gone from `node.json` first.
pub(crate) fn wipe(data: &Path) -> Res<()> {
    for dir in [store_dir(data), data.join(MEMBER_DIR)] {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => tracing::warn!(dir = %dir.display(), "removed (no longer a member)"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", dir.display()).into()),
        }
    }
    Ok(())
}

/// What the daemon does after an instruction.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing changes.
    Stay,
    /// This node's membership changed on disk: `torngatd` restarts to run as it now is.
    Restart(&'static str),
}

/// Acts on `json`, what the controller tells this node of its membership, given `node.json` as
/// `cfg` (never on a controller node, whose membership `init` and `restore` make).
pub(crate) async fn act(
    data: &Path,
    cfg: &NodeConfig,
    agent: &torngat_agent::AgentConfig,
    json: &[u8],
) -> Res<Outcome> {
    if cfg.role == Role::Controller {
        return Ok(Outcome::Stay);
    }
    let i: MemberInstruction = serde_json::from_slice(json)?;
    i.validate()?;
    let current = cfg.member.as_ref().map(|m| m.id);
    match (i.action, current) {
        (MemberAction::Join, Some(id)) if id == i.id => Ok(Outcome::Stay),
        (MemberAction::Join, None) => {
            join(data, cfg, agent, &i).await?;
            Ok(Outcome::Restart("this node became a member of the store"))
        }
        // Its membership is removed, or it holds another one than the one it is told of.
        (MemberAction::Leave, Some(id)) if id == i.id => end(data, cfg),
        (MemberAction::Join, Some(_)) => end(data, cfg),
        (MemberAction::Leave, _) => Ok(Outcome::Stay),
    }
}

/// Ends this node's membership: its section first, then its store and member certificates.
fn end(data: &Path, cfg: &NodeConfig) -> Res<Outcome> {
    write_section(data, cfg, None)?;
    wipe(data)?;
    Ok(Outcome::Restart(
        "this node's membership of the store ended",
    ))
}

/// Makes this node member `i.id`: its peer certificate, an empty store directory with the cluster
/// uid, then its section (written last: what is left of a crash before it is wiped at the next
/// start).
async fn join(
    data: &Path,
    cfg: &NodeConfig,
    agent: &torngat_agent::AgentConfig,
    i: &MemberInstruction,
) -> Res<()> {
    let uid = parse_uid(&i.cluster_uid).ok_or("an instruction without a cluster uid")?;
    // Whatever an earlier membership left.
    wipe(data)?;
    let issuer = Issuer::Controller(Box::new(agent.clone()), data.to_path_buf(), i.id);
    issuer.issue(&agent.key).await?;
    let dir = store_dir(data);
    crate::private_dir(&dir)?;
    uid.create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let member = MemberConfig {
        version: VERSION,
        id: i.id,
        cluster: uid.to_string(),
        kind: i.kind,
        address: i.address,
        bootstrap: i.leader.clone(),
    };
    write_section(data, cfg, Some(member))?;
    tracing::info!(
        member = i.id,
        "this node is now a non-voting member of the store: restarting"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn uid(b: u8) -> ClusterUid {
        ClusterUid::from_bytes([b; 16])
    }

    /// A store of another cluster than the member section's, or one without its uid, never
    /// opens: Raft is not started.
    #[test]
    fn a_store_of_another_cluster_never_starts_raft() {
        let data = tempfile::tempdir().unwrap();
        let m = MemberConfig::first(uid(1));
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
        }
    }

    fn agent() -> torngat_agent::AgentConfig {
        torngat_agent::AgentConfig {
            controller_url: "https://192.0.2.1:7443".into(),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: Vec::new(),
            cert_pem: Vec::new(),
            key: torngat_agent::NodeKey::File(Vec::new()),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy::AGENT,
            member: None,
        }
    }

    fn told(id: NodeId, action: MemberAction) -> Vec<u8> {
        let join = action == MemberAction::Join;
        let i = MemberInstruction {
            id,
            cluster_uid: uid(1).to_string(),
            kind: MemberKind::NonVoting,
            action,
            address: join.then(|| SocketAddr::from(([192, 0, 2, 2], 7445))),
            leader: join.then(|| MemberLeader {
                id: 1,
                node: Name::new("ctl").unwrap(),
                address: SocketAddr::from(([192, 0, 2, 1], 7445)),
                spki_sha256: "ab".repeat(32),
            }),
        };
        serde_json::to_vec(&i).unwrap()
    }

    /// Member 2 of the cluster, as its section and its store directory hold it.
    fn member_two(data: &Path) -> NodeConfig {
        let m = MemberConfig {
            version: VERSION,
            id: 2,
            cluster: uid(1).to_string(),
            kind: MemberKind::NonVoting,
            address: Some(SocketAddr::from(([192, 0, 2, 2], 7445))),
            bootstrap: None,
        };
        let cfg = node(Some(m), Role::Agent);
        wipe(data).unwrap();
        write_section(data, &cfg, cfg.member.clone()).unwrap();
        let dir = store_dir(data);
        crate::private_dir(&dir).unwrap();
        uid(1).create(&dir).unwrap();
        crate::private_dir(&data.join(MEMBER_DIR)).unwrap();
        cfg
    }

    /// What a member does with what it is told: its own membership again changes nothing; its
    /// removal, or another membership than its own, ends it (its section first, then its store
    /// and member certificates), and it restarts as a plain node; a leave of another id changes
    /// nothing; a controller node takes no instruction.
    #[tokio::test]
    async fn a_member_leaves_only_its_own_membership_and_wipes_its_store() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = member_two(d);
        let a = agent();
        for json in [told(2, MemberAction::Join), told(3, MemberAction::Leave)] {
            assert_eq!(act(d, &cfg, &a, &json).await.unwrap(), Outcome::Stay);
            assert!(crate::node_config(d).unwrap().member.is_some());
            assert!(store_dir(d).exists());
        }
        for json in [told(2, MemberAction::Leave), told(5, MemberAction::Join)] {
            let cfg = member_two(d);
            let out = act(d, &cfg, &a, &json).await.unwrap();
            assert!(matches!(out, Outcome::Restart(_)), "{out:?}");
            assert_eq!(crate::node_config(d).unwrap().member, None);
            assert!(!store_dir(d).exists() && !d.join(MEMBER_DIR).exists());
        }
        // Not a member: a leave changes nothing.
        let plain = node(None, Role::Agent);
        let out = act(d, &plain, &a, &told(2, MemberAction::Leave)).await;
        assert_eq!(out.unwrap(), Outcome::Stay);
        // A controller node: nothing, whatever it is told.
        let ctl = node(Some(MemberConfig::first(uid(1))), Role::Controller);
        for json in [told(2, MemberAction::Leave), told(2, MemberAction::Join)] {
            assert_eq!(act(d, &ctl, &a, &json).await.unwrap(), Outcome::Stay);
        }
        // An instruction not of its form: refused, nothing done.
        assert!(act(d, &plain, &a, b"{}").await.is_err());
    }

    /// The bootstrap leader is removed from the section once, and only from the membership it
    /// was written for.
    #[test]
    fn the_bootstrap_leader_is_cleared_for_its_membership_only() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let mut cfg = member_two(d);
        if let Some(m) = cfg.member.as_mut() {
            m.bootstrap = Some(MemberLeader {
                id: 1,
                node: Name::new("ctl").unwrap(),
                address: SocketAddr::from(([192, 0, 2, 1], 7445)),
                spki_sha256: "ab".repeat(32),
            });
        }
        write_section(d, &cfg, cfg.member.clone()).unwrap();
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

    /// The member section's stored form, version 1. Known answer: only ever added to.
    #[test]
    fn the_member_section_known_answer() {
        let m = MemberConfig::first(ClusterUid::from_bytes([0x11; 16]));
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(
            json,
            r#"{"version":1,"id":1,"cluster":"11111111111111111111111111111111","kind":"controller"}"#
        );
        assert_eq!(serde_json::from_str::<MemberConfig>(&json).unwrap(), m);
        assert!(serde_json::from_str::<MemberConfig>(&json.replace('}', r#","x":1}"#)).is_err());
    }
}

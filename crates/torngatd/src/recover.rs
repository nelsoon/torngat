//! `torngatd recover-store` (#234): a stopped controller whose cluster lost its majority goes on
//! as the only voter of its store, the cluster uid and its Raft id kept, a new store history
//! started. Disaster recovery only.
//!
//! The command works on a copy of the store, never on the original:
//!
//! 1. The copy (`store.new/`) is made while the original's locks are held for the whole copy, its
//!    files and directories synced. A leftover copy is removed first.
//! 2. The copy is started once with no network and stopped, so that Raft repairs what it repairs
//!    at a start; then its summary and its applied rows are read.
//! 3. Checks, the probe of the other voters (any answer refuses), the prompt, the typed
//!    confirmation (the first 8 hex digits of the cluster uid). A refusal changes nothing on the
//!    node but the copy, which is removed.
//! 4. The copy is forced ([`torngat_store::force_single_voter`], with the vote and the last entry
//!    of the summary shown), forced again with the same arguments, which must write nothing, and
//!    only then is phase `forced` recorded in `recover.json`.
//! 5. The copy is started alone with no network, leads, and is fixed up through Raft: the recovery
//!    record first, the members, the roles, the tokens, the administrator key, a new history last.
//!    It is stopped and synced.
//! 6. A directory is made for the original under `replaced/` and phase `swap` is recorded; the
//!    original `store/` and `member/` are moved there untouched, the copy is renamed `store/`, and
//!    `recover.json` is removed.
//!
//! A forced copy either becomes the store (phase `swap`, which only finishing completes) or is
//! destroyed (phase `forced`, or no state file: a run that finds it removes the copy and starts
//! again with a new copy and a new prompt). The set-aside original is never forced. `torngatd run`
//! and the commands that change the store refuse while `recover.json` exists ([`refuse_if_cut`]).

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::Role as NodeRole;
use torngat_apiserver::admin_keys::AdminKeys;
use torngat_controller::keys;
use torngat_members::recovery::{OldVoter, OldVoterState, Recovered, Recovery, RecoveryState};
use torngat_members::{Members, RestoredController};
use torngat_pki::{Ca, PeerCert};
use torngat_store::{Key, LogPosition, NodeId, Precondition, Prefix, Store, Summary};
use zeroize::Zeroizing;

use crate::{NodeConfig, Res, Role, member, replaced};

/// The state file of a recovery under way, in the state directory ([`State`]).
pub(crate) const STATE_FILE: &str = "recover.json";
/// The copy of the store a recovery works on, in the state directory.
const COPY: &str = "store.new";
/// The format version of [`State`].
const VERSION: u32 = 1;
/// How long the probe waits for a TCP connection, then for a TLS handshake, to each other voter.
const PROBE_CONNECT: Duration = Duration::from_secs(3);
const PROBE_HANDSHAKE: Duration = Duration::from_secs(5);

/// A log entry's position as `recover.json` holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    term: u64,
    leader: NodeId,
    index: u64,
}

impl From<LogPosition> for Position {
    fn from(p: LogPosition) -> Self {
        Self {
            term: p.term,
            leader: p.leader,
            index: p.index,
        }
    }
}

/// `recover.json`: a recovery under way (0600, no secret). Each phase names the membership it is
/// of (the cluster uid and this controller's Raft id, as `node.json`'s member section has them)
/// and the forced entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum State {
    /// The copy is forced (and may have been started): it is thrown away by the next run.
    Forced {
        version: u32,
        cluster: String,
        id: NodeId,
        forced: Position,
    },
    /// The copy is fixed up and stopped; `aside` (a directory of `replaced/`) is made: the next
    /// run finishes the swap.
    Swap {
        version: u32,
        cluster: String,
        id: NodeId,
        forced: Position,
        aside: String,
    },
}

impl State {
    fn head(&self) -> (u32, &str, NodeId) {
        match self {
            State::Forced {
                version,
                cluster,
                id,
                ..
            }
            | State::Swap {
                version,
                cluster,
                id,
                ..
            } => (*version, cluster, *id),
        }
    }
}

/// Refuses while a recovery is under way on the state directory `data` (`recover.json`): what
/// opens or changes the store (`run`, the offline commands, `member reset`, a restore in place)
/// must not start on a store a recovery has not finished swapping.
pub(crate) fn refuse_if_cut(data: &Path) -> Res<()> {
    let path = data.join(STATE_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Err(format!(
            "{}: a recovery of the store (`torngatd recover-store`) was cut short on this node: \
             run `torngatd recover-store` again, which finishes it, or throws its copy away if it \
             was cut before its swap",
            path.display()
        )
        .into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// The recovery under way on `data`, of member `m`; `None` without one. A file of another
/// version or shape, or of another membership, is refused: nothing is done from it.
fn read_state(data: &Path, m: &member::MemberConfig) -> Res<Option<State>> {
    let path = data.join(STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    };
    let state: State = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "{}: not a recovery state this release reads ({:?}): nothing is done",
            path.display(),
            e.classify()
        )
    })?;
    let (version, cluster, id) = state.head();
    if version != VERSION {
        return Err(format!(
            "{}: version {version}, unknown to this release (it reads {VERSION}): nothing is done",
            path.display()
        )
        .into());
    }
    if cluster != m.cluster || id != m.id {
        return Err(format!(
            "{}: a recovery of member {id} of cluster {cluster}, not of this node's membership \
             (node.json): nothing is done",
            path.display()
        )
        .into());
    }
    if let State::Swap { aside, .. } = &state
        && (aside.is_empty() || aside.contains('/') || aside.starts_with('.'))
    {
        return Err(format!("{}: not a directory name: {aside:?}", path.display()).into());
    }
    Ok(Some(state))
}

/// Writes `state` as `recover.json`, whole and durably.
fn write_state(data: &Path, state: &State) -> Res<()> {
    crate::replace_private(&data.join(STATE_FILE), &serde_json::to_vec_pretty(state)?)
}

/// Removes `recover.json` and syncs the state directory.
fn remove_state(data: &Path) -> Res<()> {
    crate::remove_if_any(&data.join(STATE_FILE))?;
    fsync(data)?;
    Ok(())
}

/// Removes the copy, if there is one, and syncs the state directory. Whether there was one.
fn remove_copy(data: &Path) -> Res<bool> {
    let copy = data.join(COPY);
    match std::fs::remove_dir_all(&copy) {
        Ok(()) => {
            fsync(data)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", copy.display()).into()),
    }
}

/// Copies the stopped store of `data` to [`COPY`] (a leftover removed first), holding the
/// original's locks for the whole copy: every file and directory synced, then the state
/// directory. The original is only read.
fn copy_store(data: &Path) -> Res<PathBuf> {
    let store = member::store_dir(data);
    let copy = data.join(COPY);
    remove_copy(data)?;
    let held = torngat_store::lock(&store)
        .map_err(|e| format!("{e}: is torngatd running? Stop it first"))?;
    copy_tree(&store, &copy)
        .map_err(|e| format!("copying {} to {}: {e}", store.display(), copy.display()))?;
    drop(held);
    fsync(data)?;
    Ok(copy)
}

/// Copies the directory `from` to the new directory `to` (0700), file by file, each file and
/// directory synced. Anything but files and directories is refused.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let kind = e.file_type()?;
        if kind.is_dir() {
            copy_tree(&src, &dst)?;
        } else if kind.is_file() {
            std::fs::copy(&src, &dst)?;
            fsync(&dst)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: neither a file nor a directory", src.display()),
            ));
        }
    }
    fsync(to)
}

/// Syncs the file or directory `path` to disk.
fn fsync(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

/// Syncs every file and directory under `dir`, and `dir`.
fn sync_tree(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            sync_tree(&p)?;
        } else {
            fsync(&p)?;
        }
    }
    fsync(dir)
}

/// Opens the store in `dir` as `id` with no network.
async fn open_alone(dir: &Path, id: NodeId) -> Res<Store> {
    Ok(Store::open(
        dir,
        id,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await?)
}

/// What the stopped copy holds: its summary, its applied rows under `platform/` and its platform
/// key record. Started once with no network and stopped first (Raft repairs at a start what it
/// repairs: [`torngat_store::OfflineError::LogBehindApplied`]); then read with no Raft core. The
/// rows are what its state machine applied: the entries after them are applied once it is forced
/// and started, and the members are checked again then.
struct Held {
    summary: Summary,
    rows: Vec<(Key, Vec<u8>)>,
    platform_key: Option<Vec<u8>>,
}

async fn read_copy(copy: &Path, id: NodeId) -> Res<Held> {
    open_alone(copy, id).await?.shutdown().await?;
    let summary = torngat_store::summary(copy).await?;
    let rows = torngat_store::applied_rows(copy, &Prefix::new("platform", [])?)?
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect();
    let platform_key = keys::platform_key()?;
    let platform_key = torngat_store::applied_rows(copy, &Prefix::new("keys", ["platform"])?)?
        .into_iter()
        .find(|(k, _)| *k == platform_key)
        .map(|(_, v)| v.value);
    Ok(Held {
        summary,
        rows,
        platform_key,
    })
}

impl Held {
    fn value(&self, key: &Key) -> Option<&[u8]> {
        self.rows
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
    }

    fn members(&self) -> Members {
        Members::from_rows(self.rows.iter().map(|(k, v)| {
            let v = torngat_store::Versioned {
                revision: 0,
                value: v.clone(),
            };
            (k.clone(), v)
        }))
    }
}

/// What the command is asked for besides its state directory.
pub(crate) struct Asked {
    /// The node of each other voter, which the recovery goes on without (`--without`).
    pub without: BTreeSet<Name>,
    /// The standby controllers whose node keeps its role (`--keep-standby`).
    pub keep: BTreeSet<Name>,
    /// The recovered cluster's one administrator key (`--admin-key`).
    pub admin_keys: AdminKeys,
}

/// Another voter of the memberships the copy holds, as its record names it.
#[derive(Debug, Clone)]
struct Other {
    id: NodeId,
    node: Name,
    address: Option<SocketAddr>,
    spki_sha256: String,
}

/// What the probe found of one other voter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Probed {
    /// A TLS handshake in which it proved its recorded key: it runs.
    Answered,
    /// No such handshake, and why.
    Silent(String),
    /// Not dialed, and why.
    NotMade(String),
}

/// This controller's peer certificate for the probe, as `run` makes it (from the CA it holds, for
/// its node key), and the CA's certificate. `Err` says why the probe cannot be made.
async fn probe_cert(data: &Path, cfg: &NodeConfig, ca: Ca) -> Res<(Arc<PeerCert>, Vec<u8>)> {
    let ca_der = ca.cert_der().to_vec();
    let key = crate::node_key::load(&data.join("identity"), &cfg.key)?;
    let issuer = member::Issuer::Ca(Arc::new(ca), cfg.name.clone());
    let (cert, _) = member::peer_cert(&issuer, &key).await?;
    Ok((cert, ca_der))
}

/// Dials `other` at its recorded peer address from `source` (this controller's own recorded
/// address, which the other members' listeners admit), with this controller's peer certificate,
/// and verifies it as the peer transport does: its peer certificate of the cluster CA, for its
/// node name and the key its record names.
async fn probe(
    cert: &Res<(Arc<PeerCert>, Vec<u8>)>,
    source: Option<IpAddr>,
    other: &Other,
) -> Probed {
    let Some(address) = other.address else {
        return Probed::NotMade("its record has no peer address".into());
    };
    let (cert, ca_der) = match cert {
        Ok(c) => c,
        Err(e) => return Probed::NotMade(format!("no peer certificate to dial with ({e})")),
    };
    let config = torngat_pki::member::peer_client_config(
        ca_der,
        cert.clone(),
        &other.node,
        &other.spki_sha256,
    );
    let mut config = match config {
        Ok(c) => c,
        Err(e) => return Probed::NotMade(e.to_string()),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    let name =
        rustls::pki_types::ServerName::try_from(torngat_pki::member::peer_dns_name(&other.node));
    let Ok(name) = name else {
        return Probed::NotMade("its node name is not a server name".into());
    };
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    };
    let socket = match socket {
        Ok(s) => s,
        Err(e) => return Probed::NotMade(e.to_string()),
    };
    if let Some(ip) = source
        && let Err(e) = socket.bind(SocketAddr::new(ip, 0))
    {
        return Probed::NotMade(format!(
            "cannot dial from this controller's peer address {ip}: {e}"
        ));
    }
    let tcp = match tokio::time::timeout(PROBE_CONNECT, socket.connect(address)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Probed::Silent(format!("{address}: {e}")),
        Err(_) => return Probed::Silent(format!("{address}: no connection within 3 s")),
    };
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    match tokio::time::timeout(PROBE_HANDSHAKE, tls.connect(name, tcp)).await {
        Ok(Ok(_)) => Probed::Answered,
        Ok(Err(e)) => Probed::Silent(format!("{address}: no TLS handshake ({e})")),
        Err(_) => Probed::Silent(format!("{address}: no TLS handshake within 5 s")),
    }
}

/// A summary's Raft state, as the prompt and `--show` print it: log positions only.
fn shown(s: &Summary) -> Vec<String> {
    let pos = |p: Option<LogPosition>| p.map_or_else(|| "none".to_owned(), |p| p.to_string());
    let vote = s.vote.map_or_else(|| "none".to_owned(), |v| v.to_string());
    let mut lines = vec![
        format!("  vote: {vote}"),
        format!(
            "  log: last entry {} (term-leader-index), applied {}, commit recorded {}; {} \
             entries after the applied one",
            pos(s.last_log),
            pos(s.applied),
            pos(s.committed),
            s.tail_len()
        ),
    ];
    for m in &s.memberships {
        let voters: Vec<String> = m
            .voters
            .iter()
            .map(|set| {
                let ids: Vec<String> = set.iter().map(ToString::to_string).collect();
                format!("{{{}}}", ids.join(", "))
            })
            .collect();
        lines.push(format!(
            "  membership at {}: voters {}{}",
            pos(m.at),
            voters.join(" and "),
            if m.learners.is_empty() {
                String::new()
            } else {
                let ids: Vec<String> = m.learners.iter().map(ToString::to_string).collect();
                format!(", learners {}", ids.join(", "))
            }
        ));
    }
    lines
}

/// `torngatd recover-store --show`: what this stopped controller's store holds of its Raft state,
/// read from a copy made as the recovery makes it and removed after (the original is only read):
/// to choose, among several surviving controllers, the one to recover (the highest last entry:
/// term first, then index). Refused while a recovery is under way.
async fn show(data: &Path, m: &member::MemberConfig) -> Res<()> {
    refuse_if_cut(data)?;
    member::check_cluster(data, m)?;
    let copy = copy_store(data)?;
    let read = read_copy(&copy, m.id).await;
    let removed = remove_copy(data);
    let held = read?;
    removed?;
    let members = held.members();
    let names = |ids: BTreeSet<NodeId>| -> Vec<String> {
        ids.into_iter()
            .map(|id| match members.records().find(|(i, _)| *i == id) {
                Some((_, r)) => format!("{} (member {id})", r.node),
                None => format!("member {id} (no record)"),
            })
            .collect()
    };
    println!("Cluster {}, this controller member {}:", m.cluster, m.id);
    for line in shown(&held.summary) {
        println!("{line}");
    }
    println!("  voters: {}", names(held.summary.voters()).join(", "));
    println!("Nothing was changed.");
    Ok(())
}

/// `torngatd recover-store`: [`recover_with`] the operator's answer on standard input; `None`
/// is `--show`.
pub(crate) async fn recover_store(data: PathBuf, asked: Option<Asked>) -> Res<()> {
    recover_with(&data, asked, crate::read_line).await
}

/// The recovery of the stopped controller in `data` (see the module), with the operator's typed
/// confirmation from `answer`; `asked` `None` is `--show`.
async fn recover_with(
    data: &Path,
    asked: Option<Asked>,
    mut answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<()> {
    let _held = crate::hold_state(data)?;
    let cfg = crate::node_config(data)?;
    if cfg.role != Role::Controller {
        return Err(
            "this node is not a controller: a recovery runs on a controller that was a \
                    voter of its store"
                .into(),
        );
    }
    let m = member::of(&cfg)?
        .ok_or("this controller has no member section")?
        .clone();
    let Some(asked) = asked else {
        return show(data, &m).await;
    };
    match read_state(data, &m)? {
        Some(State::Swap { aside, forced, .. }) => {
            let to = finish_swap(data, &aside)?;
            println!(
                "The recovery cut short was finished: this controller's store is the recovered \
                 one (forced entry {}-{}-{}); the store before it is set aside in {}. Start \
                 torngatd, then make a backup.",
                forced.term,
                forced.leader,
                forced.index,
                to.display()
            );
            return Ok(());
        }
        Some(State::Forced { .. }) => {
            remove_copy(data)?;
            remove_state(data)?;
            eprintln!(
                "A recovery cut short before its swap was found: its copy was thrown away, and \
                 this controller's store is as it was. The recovery starts again."
            );
        }
        None => {}
    }
    member::check_cluster(data, &m)?;
    let copy = copy_store(data)?;
    match recover_copy(data, &cfg, &m, &asked, &mut answer, &copy).await {
        Ok(done) => {
            let to = finish_swap(data, &done.aside)?;
            print_done(&cfg.name, &m, &asked, &done, &to);
            Ok(())
        }
        Err(e) => Err(abandon(data, e)),
    }
}

/// After a failure before the swap: the copy and `recover.json` are removed, so that the node is
/// as it was. A `recover.json` that says `swap` (its write was done when the failure came) is
/// left, for the next run to finish.
fn abandon(
    data: &Path,
    e: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    let swapping = std::fs::read(data.join(STATE_FILE))
        .ok()
        .and_then(|raw| serde_json::from_slice::<State>(&raw).ok())
        .is_some_and(|s| matches!(s, State::Swap { .. }));
    if swapping {
        return format!("{e} (the recovery is at its swap: run `torngatd recover-store` again)")
            .into();
    }
    match remove_copy(data).and_then(|_| remove_state(data)) {
        Ok(()) => e,
        Err(r) => format!(
            "{e} (removing the copy then failed too: {r}; run `torngatd recover-store` again, \
             which removes it)"
        )
        .into(),
    }
}

/// What a recovery made, for its last words.
struct Done {
    aside: String,
    forced: LogPosition,
    others: Vec<Other>,
    members: Recovered,
    roles_taken: Vec<Name>,
    controller_roles_taken: Vec<Name>,
}

/// Steps 2 to 6 of the module, up to the swap: the copy read, checked, probed, confirmed,
/// forced, fixed up and stopped, a directory made for the original and phase `swap` recorded.
async fn recover_copy(
    data: &Path,
    cfg: &NodeConfig,
    m: &member::MemberConfig,
    asked: &Asked,
    answer: &mut impl FnMut() -> Res<Zeroizing<String>>,
    copy: &Path,
) -> Res<Done> {
    let id = m.id;
    let held = read_copy(copy, id).await?;
    let s = &held.summary;
    let (Some(vote), Some(last)) = (s.vote, s.last_log) else {
        return Err("this controller's store was never initialized: nothing to recover".into());
    };
    let voters = s.voters();
    if voters == BTreeSet::from([id]) {
        return Err(
            "nothing to recover: this controller is the only voter of its store (start \
                    torngatd)"
                .into(),
        );
    }
    if !s.votes_in_each(id) {
        return Err(format!(
            "this controller (member {id}) is not a voter in every membership its store holds \
             (its last ones: {}): a recovery onto it would not hold what the cluster had. Recover \
             another surviving voter, or restore a backup (`torngatd restore`)",
            shown(s).join(";")
        )
        .into());
    }
    let members = held.members();
    let me = members.recoverable(id, &asked.keep)?;
    let mut others = Vec::new();
    for other in voters.iter().filter(|v| **v != id) {
        let (_, r) = members
            .records()
            .find(|(i, _)| i == other)
            .ok_or_else(|| format!("voter {other} has no member record in this store"))?;
        others.push(Other {
            id: *other,
            node: r.node.clone(),
            address: r.address,
            spki_sha256: r.spki_sha256.clone(),
        });
    }
    let named: BTreeSet<Name> = others.iter().map(|o| o.node.clone()).collect();
    if named != asked.without {
        let list: Vec<String> = others
            .iter()
            .map(|o| format!("--without {}", o.node))
            .collect();
        return Err(format!(
            "--without must name the node of every other voter, and no other: {}",
            list.join(" ")
        )
        .into());
    }
    check_keys(data, &held)?;
    let holders = crate::backup::role_holders_in(
        &held.rows,
        NodeRole::StandbyController,
        ("this store", "the recovery"),
    )?;
    if let Some(n) = asked.keep.iter().find(|n| !holders.contains(n)) {
        return Err(format!(
            "node {n}, named to be kept, does not hold the role standby-controller: it would not \
             be made a member again (give it the role after the recovery instead)"
        )
        .into());
    }
    let controllers: Vec<Name> = crate::backup::role_holders_in(
        &held.rows,
        NodeRole::Controller,
        ("this store", "the recovery"),
    )?
    .into_iter()
    .filter(|n| *n != me.node)
    .collect();

    // The probe: any other voter that answers refuses the recovery.
    let ca = Ca::load(&data.join("pki"))?;
    let cert = probe_cert(data, cfg, ca).await;
    let source = members
        .records()
        .find(|(i, _)| *i == id)
        .and_then(|(_, r)| r.address)
        .map(|a| a.ip());
    let mut probed = Vec::new();
    for o in &others {
        probed.push(probe(&cert, source, o).await);
    }
    let answering: Vec<String> = others
        .iter()
        .zip(&probed)
        .filter(|(_, p)| **p == Probed::Answered)
        .map(|(o, _)| format!("{} (member {})", o.node, o.id))
        .collect();
    if !answering.is_empty() {
        return Err(format!(
            "refused: other voters answer: {}. If a majority of the voters is up, start torngatd \
             on this controller instead; if not, stop the ones that answer first. A recovery \
             next to a running voter would make two clusters",
            answering.join(", ")
        )
        .into());
    }

    let uid = m.uid()?.to_string();
    let typed = uid.get(..8).ok_or("a cluster uid shorter than 8 digits")?;
    prompt(&cfg.name, m, s, &others, &probed, asked);
    let given = answer()?;
    if given.trim().to_ascii_lowercase() != typed {
        return Err(
            "not recovered: the confirmation was not the first 8 digits of the cluster \
                    uid"
            .into(),
        );
    }

    // The forced write, then the same again, which must find it there and write nothing.
    let forced = torngat_store::force_single_voter(copy, id, last, vote).await?;
    let again = torngat_store::force_single_voter(copy, id, last, vote).await?;
    if !forced.written || again.written || (again.vote, again.entry) != (forced.vote, forced.entry)
    {
        return Err("the copy was not forced as expected: it is thrown away".into());
    }
    write_state(
        data,
        &State::Forced {
            version: VERSION,
            cluster: m.cluster.clone(),
            id,
            forced: forced.entry.into(),
        },
    )?;

    let store = open_alone(copy, id).await?;
    let fixed = async {
        crate::leading(&store).await?;
        let recovery = Recovery {
            generation: 1,
            time: OffsetDateTime::now_utc(),
            id,
            forced: forced.entry,
            vote_before: vote,
            old_voters: others
                .iter()
                .map(|o| OldVoter {
                    id: o.id,
                    node: o.node.clone(),
                    address: o.address,
                    spki_sha256: o.spki_sha256.clone(),
                    state: OldVoterState::Waiting,
                })
                .collect(),
            state: RecoveryState::Active,
        };
        fix_up(&store, &me.node, asked, recovery, (holders, controllers)).await
    }
    .await;
    let stopped = store.shutdown().await;
    let (members, roles_taken, controller_roles_taken) = fixed?;
    stopped?;
    sync_tree(copy)?;

    let to = replaced::prepare(data, cfg, Some(m.uid()?), OffsetDateTime::now_utc())?;
    let aside = to
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("a set-aside directory without a name")?
        .to_owned();
    write_state(
        data,
        &State::Swap {
            version: VERSION,
            cluster: m.cluster.clone(),
            id,
            forced: forced.entry.into(),
            aside: aside.clone(),
        },
    )?;
    Ok(Done {
        aside,
        forced: forced.entry,
        others,
        members,
        roles_taken,
        controller_roles_taken,
    })
}

/// The node holds both keys of this cluster: the CA key of `pki/` is the CA of its
/// `identity/ca.pem`, and its platform key is the one the store records. Its stored settings are
/// ones this release reads.
fn check_keys(data: &Path, held: &Held) -> Res<()> {
    crate::check_stored_settings(
        crate::StoredSettings {
            roots: held.value(&torngat_controller::tpm_roots::key()?),
            level: held.value(&torngat_members::level::key()?),
        },
        "this controller's store",
    )?;
    let ca = Ca::load(&data.join("pki"))?;
    let file = data.join("identity").join("ca.pem");
    let own = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    if torngat_pki::pem_certs(&own)?.first().map(Vec::as_slice) != Some(ca.cert_der()) {
        return Err(format!(
            "{}: the CA this node holds is not the one of its own identity",
            data.join("pki").display()
        )
        .into());
    }
    let path = crate::platform_key_path(data);
    let key = torngat_keys::PlatformKey::load(&path)?
        .ok_or_else(|| format!("{}: no platform key on this controller", path.display()))?;
    let record: torngat_controller::volume_keys::PlatformKeyRecord = serde_json::from_slice(
        held.platform_key
            .as_deref()
            .ok_or("the store has no platform key record")?,
    )?;
    if record.id != key.id() {
        return Err(format!(
            "{} is not the platform key the store records",
            path.display()
        )
        .into());
    }
    Ok(())
}

/// Step 5 of the module, on the forced store, which leads alone: each write a compare-and-swap,
/// in this order: the recovery record, the members, the roles, the tokens, the administrator key,
/// a new history. What [`torngat_members::recovery::recover`] made and the roles taken.
async fn fix_up(
    store: &Store,
    name: &Name,
    asked: &Asked,
    recovery: Recovery,
    roles: (Vec<Name>, Vec<Name>),
) -> Res<(Recovered, Vec<Name>, Vec<Name>)> {
    let id = recovery.id;
    torngat_members::recovery::write_recovery(store, recovery).await?;
    // Written through Raft: every entry before it, the forced one included, is committed.
    let (voters, nodes): (BTreeSet<NodeId>, BTreeSet<NodeId>) = store
        .raft()
        .with_raft_state(|st| {
            let m = st.membership_state.committed().membership();
            (
                m.voter_ids().collect(),
                m.nodes().map(|(i, _)| *i).collect(),
            )
        })
        .await?;
    if voters != BTreeSet::from([id]) || nodes != voters {
        return Err(format!(
            "the forced store's committed membership is {voters:?} (members {nodes:?}), not this \
             controller alone"
        )
        .into());
    }
    let members =
        torngat_members::recovery::recover(store, id, &asked.keep, OffsetDateTime::now_utc())
            .await?;
    let (roles_taken, controller_roles_taken) =
        crate::backup::set_roles(store, name, &asked.keep, roles, None).await?;
    let (tokens, _) = store.read_prefixes(&[keys::join_tokens()?]).await?;
    for (k, v) in tokens {
        store.delete(k, Precondition::Revision(v.revision)).await?;
    }
    let (identities, _) = store.read_prefixes(&[keys::node_identities()?]).await?;
    for (k, v) in identities {
        let without = crate::backup::restored_value(&k, v.value.clone())?;
        if without != v.value {
            store
                .put(k, without, Precondition::Revision(v.revision))
                .await?;
        }
    }
    crate::replace_admin_keys(store, &asked.admin_keys).await?;
    torngat_controller::sync_history::replace_history(store).await?;
    Ok((members, roles_taken, controller_roles_taken))
}

/// Step 6 of the module, run again after a cut: the original `store/` and `member/` moved into
/// `replaced/<aside>/` (those still there), the copy renamed `store/`, `recover.json` removed,
/// each step synced. Where the original is.
fn finish_swap(data: &Path, aside: &str) -> Res<PathBuf> {
    let to = data.join(replaced::DIR).join(aside);
    let copy = data.join(COPY);
    let store = member::store_dir(data);
    if copy.exists() {
        if !to.is_dir() {
            return Err(format!(
                "{}: the directory for the store before the recovery is missing: nothing is moved",
                to.display()
            )
            .into());
        }
        replaced::move_in(data, &to)?;
        std::fs::rename(&copy, &store)
            .map_err(|e| format!("{} to {}: {e}", copy.display(), store.display()))?;
        fsync(data)?;
    } else if !(store.is_dir() && to.join("store").is_dir()) {
        return Err(format!(
            "{} is not there, and the store was not swapped ({} has no store): nothing is moved; \
             see the operator documentation, \"A recovery cut short\"",
            copy.display(),
            to.display()
        )
        .into());
    }
    remove_state(data)?;
    Ok(to)
}

/// The prompt: what the recovery does and loses, the copy's Raft state, the other voters and what
/// the probe found, and the confirmation asked for. Names and positions only: no key, digest or
/// token.
fn prompt(
    name: &Name,
    m: &member::MemberConfig,
    s: &Summary,
    others: &[Other],
    probed: &[Probed],
    asked: &Asked,
) {
    eprintln!(
        "Recovery of cluster {}: controller {name} (member {}) goes on as the only voter of its \
         store, with what its copy holds. Its copy:",
        m.cluster, m.id
    );
    for line in shown(s) {
        eprintln!("{line}");
    }
    eprintln!("It goes on without:");
    for (o, p) in others.iter().zip(probed) {
        let found = match p {
            Probed::Answered => "answers".to_owned(),
            Probed::Silent(why) => format!("no answer ({why})"),
            Probed::NotMade(why) => format!("not probed: {why}"),
        };
        eprintln!("  {} (member {}): {found}", o.node, o.id);
    }
    if !asked.keep.is_empty() {
        let kept: Vec<&str> = asked.keep.iter().map(Name::as_str).collect();
        eprintln!("Standby controllers kept: {}.", kept.join(", "));
    }
    eprintln!(
        "No answer proves nothing: if the other controllers are only cut off from this machine, \
         check from a machine that reaches them (`torngat` against their API) before you go on. \
         They must be off for good: if one runs with a majority, there will be two clusters. \
         Writes they accepted that this copy does not hold are lost: instances, volumes and \
         deletes made since, nodes removed, roles changed (see the operator documentation). Each \
         of them keeps the cluster's CA key and platform key until it is reset. Join and renewal \
         tokens are dropped; the administrator key is the one given, alone; nodes start a new \
         history. The store as it is now is set aside, untouched, under {}/.",
        replaced::DIR
    );
    eprint!("To go on, type the first 8 digits of the cluster uid shown above: ");
}

/// The last words of a recovery made: what was set aside, the old voters and standbys, and what
/// to do now.
fn print_done(name: &Name, m: &member::MemberConfig, asked: &Asked, done: &Done, to: &Path) {
    println!(
        "Recovered: controller {name} (member {}) is the only voter of cluster {}, its forced \
         entry {}. Administrator key: {}.",
        m.id,
        m.cluster,
        done.forced,
        asked
            .admin_keys
            .keys()
            .iter()
            .map(|k| format!("{} ({})", k.fingerprint, k.name))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "The store before the recovery is set aside, untouched, in {} (deleted only by \
         `torngatd member reset --replaced`).",
        to.display()
    );
    let ended = |c: &RestoredController| {
        let role = if done.controller_roles_taken.contains(&c.node) {
            "; its role controller taken away"
        } else {
            ""
        };
        format!("    {} (member {}): membership ended{role}", c.node, c.old)
    };
    if !done.others.is_empty() || !done.members.removing_controllers.is_empty() {
        println!(
            "Controllers it went on without: keep each off. Before one starts again, run \
             `torngatd member reset` on it (it removes its copy of the store and the two keys it \
             holds); then give it the role controller again to make it a member under a new id:"
        );
    }
    for c in &done.members.controllers {
        println!("{}", ended(c));
    }
    for c in &done.members.removing_controllers {
        println!(
            "    {} (member {}): being removed, ended by this controller once it runs",
            c.node, c.old
        );
    }
    for s in &done.members.standbys {
        let what = if s.kept {
            "kept: once this controller runs, it makes the node a member again under a new id"
        } else {
            "not kept: its role standby-controller taken away; it leaves when it next reaches \
             this controller"
        };
        println!("    standby {} (member {}): {what}", s.node, s.old);
    }
    let others: Vec<&str> = done
        .controller_roles_taken
        .iter()
        .chain(&done.roles_taken)
        .filter(|n| {
            !done.members.controllers.iter().any(|c| &c.node == *n)
                && !done.members.standbys.iter().any(|s| &s.node == *n)
        })
        .map(Name::as_str)
        .collect();
    if !others.is_empty() {
        println!(
            "Roles controller or standby-controller also taken away from: {}",
            others.join(", ")
        );
    }
    println!(
        "Ids of new members start at {}. Start torngatd, then make a backup now.",
        done.members.next
    );
}

#[cfg(test)]
mod tests;

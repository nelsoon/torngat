//! `torngatd recover-store` (#234): a stopped controller whose cluster lost its majority goes on
//! as the only voter of its store, the cluster uid and its Raft id kept, a new store history
//! started. Disaster recovery only.
//!
//! What follows runs in the command's controller half, as the controller's user (#144 step 1,
//! S1-7a, [`crate::offline`]): its node half (root) holds the node's state directory, refuses a
//! node that is not a controller, sends `node.json` and the node's `identity/ca.pem`, and shows
//! the prompt and reads the confirmation for it.
//!
//! The command works on a copy of the store, never on the original:
//!
//! 1. The copy (`store.new/`) is made while the original's locks are held for the whole copy, its
//!    files and directories synced. A leftover copy is removed first.
//! 2. The copy is started once with no network and stopped, so that Raft repairs what it repairs
//!    at a start; then its summary and its applied rows are read.
//! 3. Checks, the probe of the other voters (any sign of life, or a fault of this node's,
//!    refuses), the prompt, the typed confirmation (the first 8 hex digits of the cluster uid),
//!    the probe again. A refusal changes nothing on the node but the copy, which is removed.
//! 4. The copy is forced ([`torngat_store::force_single_voter`], with the vote and the last entry
//!    of the summary shown), forced again with the same arguments, which must write nothing, and
//!    only then is phase `forced` recorded in `recover.json`.
//! 5. The copy is started alone with no network, leads, and is fixed up through Raft: the recovery
//!    record first (once it is written, the whole log is applied: the keys and the roles are
//!    checked again), the members, the roles, the tokens, the nodes' membership reports and
//!    renewal tokens and the sessions of people who signed in dropped (as a restore drops them,
//!    #240, #558), the administrator key, a new history
//!    last. It is stopped and synced.
//! 6. A name for the original's directory under `replaced/` is recorded in phase `forced`, the
//!    directory is made, and phase `swap` is recorded; the original `store/` and `member/` are
//!    moved there untouched, the copy is renamed `store/`, the member key copied back from the
//!    original `member/` (the controller goes on as the same member, its key pinned: #144 S1-3),
//!    and `recover.json` is removed.
//!
//! A forced copy either becomes the store (phase `swap`, which only finishing completes) or is
//! destroyed: a run that finds phase `forced` removes the copy, the directory it names (with
//! nothing moved in yet) and the state file, and stops (the operator runs it again); one that
//! finds a copy and no state file removes it and starts again. The set-aside original is never
//! forced. `torngatd run` and the commands that change the store refuse while `recover.json`
//! exists ([`refuse_if_cut`]).

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::backup::OfSessions;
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

use crate::offline::Talk;
use crate::{NodeConfig, Res, member, replaced};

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
    /// The copy is forced (and may have been started): it is thrown away by the next run, with
    /// `aside`, the directory of `replaced/` made for the original (holding its `section.json`
    /// only), when there is one.
    Forced {
        version: u32,
        cluster: String,
        id: NodeId,
        forced: Position,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aside: Option<String>,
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
    /// The recovery was refused by the leader of the controllers it replaced (the meeting rule,
    /// #234 10c): this controller stood down for good. `torngatd run` starts only its agent and a
    /// control endpoint that sends nodes to `leader`; `torngatd member reset` ends it.
    Void {
        version: u32,
        cluster: String,
        id: NodeId,
        forced: Position,
        leader: crate::meeting::Pointed,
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
            }
            | State::Void {
                version,
                cluster,
                id,
                ..
            } => (*version, cluster, *id),
        }
    }
}

/// Why a recovery cut short refuses on `data` (`recover.json` read, of any phase but `void`, or
/// not a state this release reads): `None` without one. A file that cannot be read is an error of
/// its own (it refuses too, but is not known to be a recovery cut short).
pub(crate) fn cut_short(data: &Path) -> Res<Option<String>> {
    let path = data.join(STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    };
    match serde_json::from_slice::<State>(&raw) {
        Ok(State::Void { .. }) => Ok(None),
        _ => Ok(Some(cut_text(&path))),
    }
}

/// The refusal of a recovery cut short, its state file at `path`.
fn cut_text(path: &Path) -> String {
    format!(
        "{}: a recovery of the store (`torngatd recover-store`) was cut short on this node: run \
         `torngatd recover-store` again, which finishes it, or throws its copy away if it was cut \
         before its swap",
        path.display()
    )
}

/// Refuses while a recovery is under way on the controller's directory `data` (`recover.json`):
/// what opens or changes the store (the controller program, `torngatd controller`, before it asks
/// the agent anything; the offline commands, `member reset`, a restore in place) must not start on
/// a store a recovery has not finished swapping. (#144 step 1, S1-6: the agent, `torngatd run`,
/// never opens that directory; the program it starts refuses.)
pub(crate) fn refuse_if_cut(data: &Path) -> Res<()> {
    let path = data.join(STATE_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Err(cut_text(&path).into()),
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
    let aside = match &state {
        State::Swap { aside, .. } => Some(aside),
        State::Forced { aside, .. } => aside.as_ref(),
        State::Void { .. } => None,
    };
    if let Some(aside) = aside
        && (aside.is_empty() || aside.contains('/') || aside.starts_with('.'))
    {
        return Err(format!("{}: not a directory name: {aside:?}", path.display()).into());
    }
    Ok(Some(state))
}

/// Records that this controller, member `m`, stood down ([`State::Void`]): its store's recovery
/// (`forced`) was refused by `leader`. Written whole and durably, before its run ends.
pub(crate) fn write_void(
    data: &Path,
    m: &member::MemberConfig,
    forced: LogPosition,
    leader: &crate::meeting::Pointed,
) -> Res<()> {
    write_state(
        data,
        &State::Void {
            version: VERSION,
            cluster: m.cluster.clone(),
            id: m.id,
            forced: forced.into(),
            leader: leader.clone(),
        },
    )
}

/// [`at_start`] for the node `cfg` (`node.json`): its member section when its role is the
/// controller's.
#[cfg(test)]
pub(crate) fn at_run(data: &Path, cfg: &NodeConfig) -> Res<Option<crate::meeting::Pointed>> {
    at_start(
        data,
        member::of(cfg)?.filter(|_| cfg.role == crate::Role::Controller),
    )
}

/// What the controller program finds on its directory `data` when it starts (#144 step 1, S1-6:
/// `recover.json` is the controller program's, and the agent no longer reads it): no recovery
/// state (`None`), or the leader a controller that stood down sends nodes to (phase `void`). Any
/// other phase refuses, as [`refuse_if_cut`]. `controller` is the member section of a node whose
/// role is the controller's (`None` for any other); a state of another membership is refused too;
/// on a node that is no longer a controller member (it left since it stood down) a void state is
/// removed: its membership ended.
pub(crate) fn at_start(
    data: &Path,
    controller: Option<&member::MemberConfig>,
) -> Res<Option<crate::meeting::Pointed>> {
    let path = data.join(STATE_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let Some(m) = controller else {
        let raw = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if matches!(
            serde_json::from_slice::<State>(&raw),
            Ok(State::Void { .. })
        ) {
            remove_state(data)?;
            tracing::warn!(path = %path.display(),
                "removed: this controller stood down after a refused recovery, and its membership \
                 has ended since");
            return Ok(None);
        }
        return refuse_if_cut(data).map(|()| None);
    };
    match read_state(data, m)? {
        Some(State::Void { leader, .. }) => Ok(Some(leader)),
        _ => refuse_if_cut(data).map(|()| None),
    }
}

/// The leader a controller that stood down names (phase `void` of `recover.json`), for
/// `torngatd member reset`, which may run on it (and removes the file once done); `None` without a
/// recovery state. Any other phase refuses, as [`refuse_if_cut`].
pub(crate) fn void_or_refuse(data: &Path) -> Res<Option<crate::meeting::Pointed>> {
    let path = data.join(STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    };
    match serde_json::from_slice::<State>(&raw) {
        Ok(State::Void {
            version, leader, ..
        }) if version == VERSION => Ok(Some(leader)),
        _ => refuse_if_cut(data).map(|()| None),
    }
}

/// Removes `recover.json` of a controller that stood down, once `torngatd member reset` has
/// cleared it.
pub(crate) fn remove_void(data: &Path) -> Res<()> {
    remove_state(data)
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
    // Let go once every file of the copy is closed, however the copying ends.
    let held = torngat_store::lock(&store).map_err(|e| {
        format!(
            "{e}: is torngatd running? Stop both units first: `systemctl stop torngatd \
                 torngat-controller`"
        )
    })?;
    if let Err(e) = copy_tree(&store, &copy) {
        let e = format!("copying {} to {}: {e}", store.display(), copy.display());
        return Err(match remove_copy(data) {
            Ok(_) => e.into(),
            Err(r) => format!("{e} (removing the partial copy then failed too: {r})").into(),
        });
    }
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
    fn value(&self, key: &Key) -> Option<Vec<u8>> {
        self.rows
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    /// What [`check_keys`] reads, as the copy applied it.
    fn stored(&self) -> Res<Stored> {
        Ok(Stored {
            roots: self.value(&torngat_controller::tpm_roots::key()?),
            level: self.value(&torngat_members::level::key()?),
            platform_key: self.platform_key.clone(),
            identities: {
                let prefix = keys::node_identities()?;
                self.rows
                    .iter()
                    .filter(|(k, _)| k.has_prefix(&prefix))
                    .map(|(_, v)| v.clone())
                    .collect()
            },
        })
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

impl Asked {
    /// From the command's arguments: `--admin-key` (required), `--without`, `--keep-standby`.
    pub(crate) fn parse(admin_key: Option<&str>, without: &[String], keep: &[String]) -> Res<Self> {
        let admin_key = admin_key.ok_or("--admin-key is required")?;
        let names = |v: &[String]| v.iter().map(|n| crate::node_name(n)).collect::<Res<_>>();
        Ok(Self {
            admin_keys: crate::admin_keys_from(admin_key, crate::ADMIN_KEY_NAME)?,
            without: names(without)?,
            keep: names(keep)?,
        })
    }
}

/// Another voter of the memberships the copy holds, as its record names it, with the peer key
/// pinned for it (what its listener presents).
#[derive(Debug, Clone)]
struct Other {
    id: NodeId,
    node: Name,
    address: Option<SocketAddr>,
    spki_sha256: String,
}

/// What the probe found of one other voter.
#[derive(Debug)]
enum Probed {
    /// A sign of life there, and which (owner's decisions, 2026-12-08): a TCP connection
    /// accepted, then anything but a certificate the cluster CA did not sign: a handshake with a
    /// peer certificate of the cluster CA (the recorded member and key, or another), one that
    /// fails on time only, another certificate the cluster CA signed, a close, silence until the
    /// timeout, a TLS alert or failure before the certificate. Refuses the recovery.
    Answered(String),
    /// No sign of life, and why: refused, no connection within the timeout, an unreachable host or
    /// network, or a certificate the cluster CA did not sign.
    Silent(String),
    /// Not dialed: its record has no peer address. The recovery goes on (owner's decision).
    Skipped(String),
    /// A fault of this node's own (no certificate to dial with, a socket that cannot be made or
    /// bound): it says nothing of the voter, so it refuses the recovery (owner's decision).
    Fault(String),
}

impl Probed {
    /// Whether the recovery is refused for it.
    fn refuses(&self) -> bool {
        matches!(self, Probed::Answered(_) | Probed::Fault(_))
    }

    /// As the prompt and the refusal show it.
    fn shown(&self) -> String {
        match self {
            Probed::Answered(why) => format!("answers ({why})"),
            Probed::Silent(why) => format!("no answer ({why})"),
            Probed::Skipped(why) => format!("not probed: {why}"),
            Probed::Fault(why) => format!("cannot be probed from this node: {why}"),
        }
    }
}

/// This controller's peer certificate for the probe, as `run` makes it (from the CA it holds, for
/// its member key, `member/peer-<id>.key`), and the CA's certificate. `Err` says why the probe
/// cannot be made.
async fn probe_cert(data: &Path, cfg: &NodeConfig, ca: Ca) -> Res<(Arc<PeerCert>, Vec<u8>)> {
    let ca_der = ca.cert_der().to_vec();
    let id = member::of(cfg)?
        .ok_or("this controller has no member section")?
        .id;
    let key = crate::member_key::MemberKey::load(data, id)?;
    let issuer = member::Issuer::Ca(Arc::new(ca), cfg.name.clone());
    let (cert, _) = member::peer_cert(&issuer, &key).await?;
    Ok((cert, ca_der))
}

/// The probe of every voter of `others`, each dialed again once when it gave no answer.
async fn probe_all(
    cert: &Res<(Arc<PeerCert>, Vec<u8>)>,
    source: Option<IpAddr>,
    others: &[Other],
) -> Vec<Probed> {
    let mut found = Vec::new();
    for o in others {
        let mut p = probe(cert, source, o).await;
        if matches!(p, Probed::Silent(_)) {
            p = probe(cert, source, o).await;
        }
        found.push(p);
    }
    found
}

/// Refuses when the probe of any voter of `others` refuses ([`Probed::refuses`]).
fn refuse_probed(others: &[Other], probed: &[Probed]) -> Res<()> {
    let refused: Vec<String> = others
        .iter()
        .zip(probed)
        .filter(|(_, p)| p.refuses())
        .map(|(o, p)| format!("{} (member {}) {}", o.node, o.id, p.shown()))
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(format!(
        "refused: other voters answer, or cannot be probed: {}. If a majority of the voters is \
         up, start torngatd on this controller instead; if not, stop the ones that answer first \
         (a recovery next to a running voter would make two clusters), or fix what stops this \
         node from probing",
        refused.join("; ")
    )
    .into())
}

/// Dials `other` at its recorded peer address from `source` (this controller's own recorded
/// address, which the other members' listeners admit), with this controller's peer certificate.
/// A source that cannot be bound is dialed again from any address, and is a fault whatever else
/// that finds; a connection from the source that fails otherwise than refused or timed out is
/// dialed again from any address, which decides.
async fn probe(
    cert: &Res<(Arc<PeerCert>, Vec<u8>)>,
    source: Option<IpAddr>,
    other: &Other,
) -> Probed {
    let Some(address) = other.address else {
        return Probed::Skipped("its record has no peer address".into());
    };
    let (cert, ca_der) = match cert {
        Ok(c) => c,
        Err(e) => return Probed::Fault(format!("no peer certificate to dial with ({e})")),
    };
    let tls = torngat_pki::member::peer_probe_config(
        ca_der,
        cert.clone(),
        &other.node,
        &other.spki_sha256,
    );
    let (mut config, seen) = match tls {
        Ok(c) => c,
        Err(e) => return Probed::Fault(format!("no TLS to dial with ({e})")),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);
    let name =
        rustls::pki_types::ServerName::try_from(torngat_pki::member::peer_dns_name(&other.node));
    let Ok(name) = name else {
        return Probed::Fault("its node name is not a server name".into());
    };
    let again = || dial(address, None, &config, &seen, name.clone());
    match dial(address, source, &config, &seen, name.clone()).await {
        Ok(p) => p,
        Err(Redial::Local(why)) => match again().await {
            Ok(Probed::Answered(how)) => Probed::Answered(how),
            Ok(p) => Probed::Fault(format!("{why}; dialed from any address: {}", p.shown())),
            Err(Redial::Local(e) | Redial::Connect(e)) => Probed::Fault(format!("{why}; {e}")),
        },
        Err(Redial::Connect(why)) => match again().await {
            Ok(Probed::Fault(e)) => Probed::Fault(format!("{why}; dialed from any address: {e}")),
            Ok(p) => p,
            Err(Redial::Local(e) | Redial::Connect(e)) => {
                Probed::Fault(format!("{why}; dialed from any address: {e}"))
            }
        },
    }
}

/// Why [`dial`] made no probe.
enum Redial {
    /// A socket that cannot be made, or a source address that cannot be bound.
    Local(String),
    /// A connection from the source address that failed otherwise than refused or timed out.
    Connect(String),
}

/// One dial of [`probe`], from `source` if given. Only a refused connection, a connection not
/// made within 3 s, an unreachable host or network (from any address), and a server certificate
/// the cluster CA did not sign are no answer; anything else from a connection that was accepted is
/// one (owner's decisions, 2026-12-08: any sign of life refuses).
async fn dial(
    address: SocketAddr,
    source: Option<IpAddr>,
    config: &Arc<rustls::ClientConfig>,
    seen: &torngat_pki::member::ProbeSeenCell,
    name: rustls::pki_types::ServerName<'static>,
) -> Result<Probed, Redial> {
    use torngat_pki::member::ProbeSeen;
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    };
    let socket = socket.map_err(|e| Redial::Local(format!("no socket ({e})")))?;
    if let Some(ip) = source {
        socket.bind(SocketAddr::new(ip, 0)).map_err(|e| {
            Redial::Local(format!(
                "cannot dial from this controller's peer address {ip} ({e})"
            ))
        })?;
    }
    let tcp = match tokio::time::timeout(PROBE_CONNECT, socket.connect(address)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return connect_failed(address, &e, source.is_some()),
        Err(_) => {
            return Ok(Probed::Silent(format!(
                "{address}: no connection within 3 s"
            )));
        }
    };
    let read = Arc::new(AtomicU64::new(0));
    let counted = Counted {
        tcp,
        read: read.clone(),
    };
    let tls = tokio_rustls::TlsConnector::from(config.clone());
    let done = tokio::time::timeout(PROBE_HANDSHAKE, tls.connect(name, counted)).await;
    let seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let read = read.load(Ordering::Relaxed);
    let failed = match &done {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("no TLS handshake within 5 s".to_owned()),
    };
    Ok(match (seen, failed) {
        (Some(ProbeSeen::Stranger), Some(e)) => Probed::Silent(format!(
            "{address}: a certificate this cluster's CA did not sign ({e})"
        )),
        (Some(ProbeSeen::Cluster), _) => Probed::Answered(format!(
            "{address}: showed a certificate of this cluster that is not a peer certificate"
        )),
        (Some(ProbeSeen::Member { recorded: true, .. }), None) => Probed::Answered(format!(
            "{address}: answered as recorded (its peer certificate and key)"
        )),
        (Some(ProbeSeen::Member { node, .. }), None) => Probed::Answered(format!(
            "{address}: answered with a peer certificate of this cluster that is not the one \
             recorded (node {node}, or another key)"
        )),
        (Some(ProbeSeen::Member { node, .. }), Some(e)) => Probed::Answered(format!(
            "{address}: showed a peer certificate of this cluster (node {node}), then the \
             handshake failed ({e})"
        )),
        (Some(ProbeSeen::OutOfTime { node }), _) => Probed::Answered(format!(
            "{address}: showed a peer certificate of this cluster (node {node}) that fails on \
             time only: expired, or this node's clock is wrong"
        )),
        (None, Some(e)) if read == 0 => Probed::Answered(format!(
            "{address}: accepted the connection, then sent no TLS byte ({e}), as a peer listener \
             that refuses a source, sheds load or hangs does"
        )),
        (None, Some(e)) => Probed::Answered(format!(
            "{address}: answered TLS, then failed before its certificate ({e})"
        )),
        (_, None) => Probed::Answered(format!("{address}: answered")),
    })
}

/// A connection to `address` that failed with `e`, from the source address (`bound`) or from any
/// address: refused is no answer, and so is an unreachable host or network from any address;
/// anything else from the source address is dialed again from any address
/// ([`Redial::Connect`]), and from any address is a fault, which refuses.
fn connect_failed(address: SocketAddr, e: &std::io::Error, bound: bool) -> Result<Probed, Redial> {
    use std::io::ErrorKind::{ConnectionRefused, HostUnreachable, NetworkUnreachable};
    let why = format!("{address}: {e}");
    match e.kind() {
        ConnectionRefused => Ok(Probed::Silent(why)),
        _ if bound => Err(Redial::Connect(why)),
        HostUnreachable | NetworkUnreachable => Ok(Probed::Silent(why)),
        _ => Ok(Probed::Fault(why)),
    }
}

/// A TCP stream that counts the bytes it reads.
struct Counted {
    tcp: tokio::net::TcpStream,
    read: Arc<AtomicU64>,
}

impl tokio::io::AsyncRead for Counted {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.tcp).poll_read(cx, buf);
        let n = buf.filled().len().saturating_sub(before);
        this.read.fetch_add(n as u64, Ordering::Relaxed);
        r
    }
}

impl tokio::io::AsyncWrite for Counted {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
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
async fn show(data: &Path, m: &member::MemberConfig, talk: &mut dyn Talk) -> Res<()> {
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
    talk.out(&format!(
        "Cluster {}, this controller member {}:",
        m.cluster, m.id
    ))?;
    for line in shown(&held.summary) {
        talk.out(&line)?;
    }
    talk.out(&format!(
        "  voters: {}",
        names(held.summary.voters()).join(", ")
    ))?;
    talk.out("Nothing was changed.")
}

/// `torngatd recover-store`'s controller half: the recovery of the stopped controller whose
/// directory is `data` (held by the caller) and whose `node.json` is `cfg` (see the module), its
/// prompt and confirmation through `talk`; `asked` `None` is `--show`. `own_ca`: the node's
/// `identity/ca.pem`, which a recovery checks the CA of `pki/` against (required there only).
pub(crate) async fn recover_with(
    data: &Path,
    cfg: &NodeConfig,
    own_ca: Option<&str>,
    asked: Option<Asked>,
    talk: &mut dyn Talk,
) -> Res<()> {
    let m = member::of(cfg)?
        .ok_or("this controller has no member section")?
        .clone();
    let Some(asked) = asked else {
        return show(data, &m, talk).await;
    };
    match read_state(data, &m)? {
        Some(State::Swap { aside, forced, .. }) => {
            let to = finish_swap(data, &aside, m.id)?;
            return talk.out(&format!(
                "The recovery cut short was finished: this controller's store is the recovered \
                 one (forced entry {}-{}-{}); the store before it is set aside in {}. Start \
                 torngatd, then make a backup.",
                forced.term,
                forced.leader,
                forced.index,
                to.display()
            ));
        }
        Some(State::Void { leader, .. }) => {
            return Err(format!(
                "this controller stood down: its store's recovery was refused by {} (member {}), \
                 the leader of the controllers it replaced, which led since before it. It is not \
                 recovered again: reset it (`torngatd member reset`) and give it the role \
                 again on that cluster",
                leader.node, leader.id
            )
            .into());
        }
        Some(State::Forced { aside, .. }) => {
            remove_cut(data, aside.as_deref())?;
            return Err(
                "a recovery cut short before its swap was found: its copy and \
                        recover.json were removed, and this controller's store is as it was. Run \
                        `torngatd recover-store` again to recover"
                    .into(),
            );
        }
        None => {}
    }
    // Only a recovery checks the node's CA (a swap cut short is finished without it).
    let own_ca = own_ca.ok_or(
        "the node's CA (identity/ca.pem) is missing: a recovery checks this controller's CA \
         against it",
    )?;
    member::check_cluster(data, &m)?;
    let copy = copy_store(data)?;
    match recover_copy(own_ca, data, cfg, &m, &asked, talk, &copy).await {
        Ok(done) => {
            let to = finish_swap(data, &done.aside, m.id)?;
            print_done(&cfg.name, &m, &asked, &done, &to, talk)
        }
        Err(e) => Err(abandon(data, e)),
    }
}

/// After a failure before the swap: the copy, the directory recorded for the original and
/// `recover.json` are removed, in that order, so that the node is as it was. A `recover.json` that
/// says `swap` (its write was done when the failure came) is left, for the next run to finish.
fn abandon(
    data: &Path,
    e: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    let state = std::fs::read(data.join(STATE_FILE))
        .ok()
        .and_then(|raw| serde_json::from_slice::<State>(&raw).ok());
    let aside = match &state {
        // Not written by a recovery: never removed here.
        Some(State::Void { .. }) => return e,
        Some(State::Swap { .. }) => {
            return format!(
                "{e} (the recovery is at its swap: run `torngatd recover-store` again)"
            )
            .into();
        }
        Some(State::Forced { aside, .. }) => aside.as_deref(),
        None => None,
    };
    match remove_cut(data, aside) {
        Ok(()) => e,
        Err(r) => format!(
            "{e} (removing what it made then failed too: {r}; run `torngatd recover-store` \
             again, which removes it)"
        )
        .into(),
    }
}

/// Removes what a recovery cut before its swap made: the copy, then `aside` (the directory
/// recorded for the original, if any, with nothing moved in yet), then `recover.json`, last, so
/// that a cut on the way leaves the record of what is left.
fn remove_cut(data: &Path, aside: Option<&str>) -> Res<()> {
    remove_copy(data)?;
    if let Some(aside) = aside {
        remove_unused_aside(data, aside)?;
    }
    remove_state(data)
}

/// Removes `replaced/<aside>` if it is there, when it holds nothing but its `section.json`;
/// anything else in it is left, and refused.
fn remove_unused_aside(data: &Path, aside: &str) -> Res<()> {
    let root = data.join(replaced::DIR);
    let to = root.join(aside);
    let entries = match std::fs::read_dir(&to) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", to.display()).into()),
    };
    for e in entries {
        if e?.file_name() != replaced::SECTION_FILE {
            return Err(format!(
                "{}: holds more than its {}: left as it is",
                to.display(),
                replaced::SECTION_FILE
            )
            .into());
        }
    }
    std::fs::remove_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    Ok(fsync(&root)?)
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
/// `own_ca`: the node's `identity/ca.pem`.
async fn recover_copy(
    own_ca: &str,
    data: &Path,
    cfg: &NodeConfig,
    m: &member::MemberConfig,
    asked: &Asked,
    talk: &mut dyn Talk,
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
        let pin = members.pin(*other).ok_or_else(|| {
            format!(
                "voter {other} has no peer key pinned in this store (a store of an earlier \
                 release, which this one does not recover)"
            )
        })?;
        others.push(Other {
            id: *other,
            node: r.node.clone(),
            address: r.address,
            spki_sha256: pin.to_owned(),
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
    // Early refusals, on what the copy applied: checked again once its tail is applied.
    check_keys(own_ca, data, &held.stored()?)?;
    roles_to_take(&held.rows, &me.node, &asked.keep)?;

    // The probe: any other voter that answers, or a fault of this node's, refuses the recovery.
    let ca = Ca::load(&data.join("pki"))?;
    let cert = probe_cert(data, cfg, ca).await;
    let source = members
        .records()
        .find(|(i, _)| *i == id)
        .and_then(|(_, r)| r.address)
        .map(|a| a.ip());
    let probed = probe_all(&cert, source, &others).await;
    refuse_probed(&others, &probed)?;

    // A guard against a slip (the operator confirms the cluster the prompt shows), not a secret:
    // the uid is in every etag the API gives, tenants' included.
    let uid = m.uid()?.to_string();
    let typed = uid.get(..8).ok_or("a cluster uid shorter than 8 digits")?;
    let given = prompt(&cfg.name, m, s, &others, &probed, asked, talk)?;
    if given.trim().to_ascii_lowercase() != typed {
        return Err(
            "not recovered: the confirmation was not the first 8 digits of the cluster \
                    uid"
            .into(),
        );
    }
    // Again, right before the force: a voter may have come back while the prompt waited.
    refuse_probed(&others, &probe_all(&cert, source, &others).await)?;

    // The forced write, then the same again, which must find it there and write nothing.
    let forced = torngat_store::force_single_voter(copy, id, last, vote).await?;
    let again = torngat_store::force_single_voter(copy, id, last, vote).await?;
    if !forced.written || again.written || (again.vote, again.entry) != (forced.vote, forced.entry)
    {
        return Err("the copy was not forced as expected: it is thrown away".into());
    }
    let forced_state = |aside: Option<String>| State::Forced {
        version: VERSION,
        cluster: m.cluster.clone(),
        id,
        forced: forced.entry.into(),
        aside,
    };
    write_state(data, &forced_state(None))?;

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
            refused_by: None,
        };
        fix_up(&store, own_ca, data, &me.node, asked, recovery).await
    }
    .await;
    let stopped = store.shutdown().await;
    let (members, roles_taken, controller_roles_taken) = fixed?;
    stopped?;
    sync_tree(copy)?;

    // The directory for the original is recorded before it is made, so that a failure or a cut
    // from here to the swap's record removes it with the copy (`abandon`, the next run).
    let aside = replaced::free_name(data, Some(m.uid()?), OffsetDateTime::now_utc())?;
    write_state(data, &forced_state(Some(aside.clone())))?;
    replaced::prepare_named(data, cfg, &aside)?;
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

/// The values [`check_keys`] reads in the store, from the copy's applied rows or, once its tail is
/// applied, through Raft.
struct Stored {
    roots: Option<Vec<u8>>,
    level: Option<Vec<u8>>,
    platform_key: Option<Vec<u8>>,
    /// The node identities' values (#181: each must have a node id).
    identities: Vec<Vec<u8>>,
}

impl Stored {
    async fn read(store: &Store) -> Res<Self> {
        let get =
            async |k: Key| -> Res<Option<Vec<u8>>> { Ok(store.get(&k).await?.map(|v| v.value)) };
        Ok(Self {
            roots: get(torngat_controller::tpm_roots::key()?).await?,
            level: get(torngat_members::level::key()?).await?,
            platform_key: get(keys::platform_key()?).await?,
            identities: store
                .read_prefixes(&[keys::node_identities()?])
                .await?
                .0
                .into_iter()
                .map(|(_, v)| v.value)
                .collect(),
        })
    }
}

/// The node holds both keys of this cluster: the CA key of `pki/` is the CA of its
/// `identity/ca.pem`, and its platform key is the one the store records. Its stored settings are
/// ones this release reads, and its node identities have a node id (#181).
/// `own_ca`: the node's `identity/ca.pem`, which its node half sent; `data`: the controller's
/// directory.
fn check_keys(own_ca: &str, data: &Path, stored: &Stored) -> Res<()> {
    crate::check_stored_settings(
        crate::StoredSettings {
            roots: stored.roots.as_deref(),
            level: stored.level.as_deref(),
        },
        "this controller's store",
    )?;
    crate::check_node_uids(
        stored.identities.iter().map(Vec::as_slice),
        "this controller's store",
    )?;
    let ca = Ca::load(&data.join("pki"))?;
    if torngat_pki::pem_certs(own_ca.as_bytes())?
        .first()
        .map(Vec::as_slice)
        != Some(ca.cert_der())
    {
        return Err(format!(
            "{}: the CA this node holds is not the one of its own identity",
            data.join("pki").display()
        )
        .into());
    }
    // Read-only: a refusal leaves `keys/` as it was, a temp file a crash left included.
    let path = crate::platform_key_path(data);
    let key = torngat_keys::PlatformKey::load_read_only(&path)?
        .ok_or_else(|| format!("{}: no platform key on this controller", path.display()))?;
    let record: torngat_controller::volume_keys::PlatformKeyRecord = serde_json::from_slice(
        stored
            .platform_key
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

/// From the node records among `rows`: the holders of the role `standby-controller` and the nodes
/// other than `me` that hold `controller`, whose roles the recovery takes (but for the standbys
/// kept). Refused when a node record cannot be read, or a standby to keep does not hold the role.
fn roles_to_take(
    rows: &[(Key, Vec<u8>)],
    me: &Name,
    keep: &BTreeSet<Name>,
) -> Res<(Vec<Name>, Vec<Name>)> {
    let what = ("this store", "the recovery");
    let holders = crate::backup::role_holders_in(rows, NodeRole::StandbyController, what)?;
    if let Some(n) = keep.iter().find(|n| !holders.contains(n)) {
        return Err(format!(
            "node {n}, named to be kept, does not hold the role standby-controller: it would not \
             be made a member again (give it the role after the recovery instead)"
        )
        .into());
    }
    let controllers = crate::backup::role_holders_in(rows, NodeRole::Controller, what)?
        .into_iter()
        .filter(|n| n != me)
        .collect();
    Ok((holders, controllers))
}

/// Step 5 of the module, on the forced store, which leads alone: each write a compare-and-swap,
/// in this order: the recovery record, the members, the roles, the tokens and the sessions of people
/// who signed in, the nodes' membership reports and renewal tokens dropped, the administrator key, a new history. Once the recovery
/// record is written, the copy's whole log is applied: the keys and the roles are checked again on
/// what it holds then. What [`torngat_members::recovery::recover`] made and the roles taken.
async fn fix_up(
    store: &Store,
    own_ca: &str,
    data: &Path,
    name: &Name,
    asked: &Asked,
    recovery: Recovery,
) -> Res<(Recovered, Vec<Name>, Vec<Name>)> {
    let id = recovery.id;
    let written = torngat_members::recovery::write_recovery(store, recovery).await?;
    // Once it is written the copy's whole log is applied: each old voter's address as its record
    // holds it now and the key pinned for it (the tail may have changed them), which the meeting
    // rule dials.
    let now = torngat_members::read(store).await?;
    torngat_members::recovery::update_recovery(store, written.generation, |r| {
        let mut changed = false;
        for v in &mut r.old_voters {
            if let Some((_, rec)) = now.records().find(|(i, _)| *i == v.id)
                && let Some(pin) = now.pin(v.id)
                && (rec.address != v.address || pin != v.spki_sha256)
            {
                v.address = rec.address;
                pin.clone_into(&mut v.spki_sha256);
                changed = true;
            }
        }
        changed
    })
    .await?;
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
    check_keys(own_ca, data, &Stored::read(store).await?)?;
    let (nodes, _) = store.read_prefixes(&[keys::nodes()?]).await?;
    let nodes: Vec<(Key, Vec<u8>)> = nodes.into_iter().map(|(k, v)| (k, v.value)).collect();
    let roles = roles_to_take(&nodes, name, &asked.keep)?;
    let members =
        torngat_members::recovery::recover(store, id, &asked.keep, OffsetDateTime::now_utc())
            .await?;
    let (roles_taken, controller_roles_taken) =
        crate::backup::set_roles(store, name, &asked.keep, roles, None).await?;
    let (tokens, _) = store.read_prefixes(&[keys::join_tokens()?]).await?;
    for (k, v) in tokens {
        store.delete(k, Precondition::Revision(v.revision)).await?;
    }
    drop_sessions(store).await?;
    // What a restore drops of the rows it keeps, dropped here too (#240, Q190 a): the nodes'
    // membership reports and their times, read after the roles are written, and the renewal
    // tokens.
    let (rows, _) = store
        .read_prefixes(&[keys::nodes()?, keys::node_identities()?])
        .await?;
    for (k, v) in rows {
        let without =
            crate::backup::kept_value(&k, v.value.clone(), ("this store", "the recovery"))?;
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

/// Deletes the session of everybody who signed in, and the counts of them: one that was ended in what
/// the recovery lost must not work again (#558). The counts first: a cut then leaves none that is too
/// high, and a missing one is made again from the sessions.
async fn drop_sessions(store: &Store) -> Res<()> {
    const PAGE: usize = 100;
    let all = Prefix::new("iam", [])?;
    let (mut counts, mut sessions, mut after) = (Vec::new(), Vec::new(), None);
    loop {
        let page = store.list(&all, after.as_ref(), PAGE).await?;
        after = page.last().map(|(key, _)| key.clone());
        for (key, v) in page {
            match crate::backup::of_sessions(&key) {
                Some(OfSessions::Count) => counts.push((key, v.revision)),
                Some(OfSessions::Session) => sessions.push((key, v.revision)),
                None => {}
            }
        }
        if after.is_none() {
            break;
        }
    }
    // One by one: a transaction takes no more than 16 (`MAX_OPERATIONS`), and nobody is served yet.
    for (key, revision) in counts.into_iter().chain(sessions) {
        store.delete(key, Precondition::Revision(revision)).await?;
    }
    Ok(())
}

/// Step 6 of the module, run again after a cut: the original `store/` and `member/` moved into
/// `replaced/<aside>/` (those still there), the copy renamed `store/`, the member key copied back
/// (written whole and synced, the original left as it was), `recover.json` removed, each step
/// synced. Where the original is.
fn finish_swap(data: &Path, aside: &str, id: torngat_store::NodeId) -> Res<PathBuf> {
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
    // The same member goes on under the same pin: its key, not a new one.
    let key = crate::member_key::path(data, id);
    let kept = to
        .join(member::MEMBER_DIR)
        .join(crate::member_key::file(id));
    if !key.exists() && kept.exists() {
        let pem = zeroize::Zeroizing::new(
            std::fs::read(&kept).map_err(|e| format!("{}: {e}", kept.display()))?,
        );
        crate::private_dir(&data.join(member::MEMBER_DIR))?;
        crate::replace_private(&key, &pem)?;
    }
    remove_state(data)?;
    Ok(to)
}

/// The prompt: what the recovery does and loses, the copy's Raft state, the other voters and what
/// the probe found, and the confirmation asked for (through `talk`; its answer returned). Names
/// and positions only: no key, digest or token.
fn prompt(
    name: &Name,
    m: &member::MemberConfig,
    s: &Summary,
    others: &[Other],
    probed: &[Probed],
    asked: &Asked,
    talk: &mut dyn Talk,
) -> Res<Zeroizing<String>> {
    let mut lines = vec![format!(
        "Recovery of cluster {}: controller {name} (member {}) goes on as the only voter of its \
         store, with what its copy holds. Its copy:",
        m.cluster, m.id
    )];
    lines.extend(shown(s));
    lines.push("It goes on without:".into());
    for (o, p) in others.iter().zip(probed) {
        lines.push(format!("  {} (member {}): {}", o.node, o.id, p.shown()));
    }
    if !asked.keep.is_empty() {
        let kept: Vec<&str> = asked.keep.iter().map(Name::as_str).collect();
        lines.push(format!("Standby controllers kept: {}.", kept.join(", ")));
    }
    lines.push(format!(
        "No answer proves nothing: if the other controllers are only cut off from this machine, \
         check from a machine that reaches them (`torngat` against their API) before you go on. \
         They must be off for good: if one runs with a majority, there will be two clusters. \
         Writes they accepted that this copy does not hold are lost: instances, volumes and \
         deletes made since, nodes removed, roles changed (see the operator documentation). Each \
         of them keeps the cluster's CA key and platform key until it is reset. Join and renewal \
         tokens are dropped, and so is the session of everybody who signed in; the administrator key is the one given, alone; nodes start a new \
         history. The store as it is now is set aside, untouched, under {}/.",
        replaced::DIR
    ));
    for line in lines {
        talk.say(&format!("{line}\n"))?;
    }
    talk.ask("To go on, type the first 8 digits of the cluster uid shown above: ")
}

/// The last words of a recovery made (through `talk`): what was set aside, the old voters and
/// standbys, and what to do now.
fn print_done(
    name: &Name,
    m: &member::MemberConfig,
    asked: &Asked,
    done: &Done,
    to: &Path,
    talk: &mut dyn Talk,
) -> Res<()> {
    let mut lines = vec![
        format!(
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
        ),
        format!(
            "The store before the recovery is set aside, untouched, in {} (deleted only by \
             `torngatd member reset --replaced`).",
            to.display()
        ),
    ];
    let ended = |c: &RestoredController| {
        let role = if done.controller_roles_taken.contains(&c.node) {
            "; its role controller taken away"
        } else {
            ""
        };
        format!("    {} (member {}): membership ended{role}", c.node, c.old)
    };
    if !done.others.is_empty() || !done.members.removing_controllers.is_empty() {
        lines.push(
            "Controllers it went on without: keep each off. Before one starts again, run \
             `torngatd member reset` on it (it removes its copy of the store and the two keys it \
             holds); then give it the role controller again to make it a member under a new id:"
                .into(),
        );
    }
    lines.extend(done.members.controllers.iter().map(ended));
    for c in &done.members.removing_controllers {
        lines.push(format!(
            "    {} (member {}): being removed, ended by this controller once it runs",
            c.node, c.old
        ));
    }
    for s in &done.members.standbys {
        let what = if s.kept {
            "kept: once this controller runs, it makes the node a member again under a new id"
        } else {
            "not kept: its role standby-controller taken away; it leaves when it next reaches \
             this controller"
        };
        lines.push(format!("    standby {} (member {}): {what}", s.node, s.old));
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
        lines.push(format!(
            "Roles controller or standby-controller also taken away from: {}",
            others.join(", ")
        ));
    }
    lines.push(format!(
        "Ids of new members start at {}. Start torngatd, then make a backup now.",
        done.members.next
    ));
    for line in lines {
        talk.out(&line)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

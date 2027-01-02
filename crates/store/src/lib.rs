//! Replicated key-value store for the Torngat control plane.
//!
//! Desired state and durable status live here, replicated by Raft ([openraft]) across 1, 3 or 5
//! voters. The log is a write-ahead log, the state machine a fjall database; both fsync before a
//! write is acknowledged. Every write carries a [`Precondition`] so callers get optimistic
//! concurrency (etags are derived from revisions). Liveness, metrics and other soft state must not
//! be written here.

#![forbid(unsafe_code)]

pub mod cached;
pub mod cluster;
pub mod key;
pub mod nonet;
pub mod read_set;
pub mod recover;
pub mod sm;
pub mod snapshot;
#[cfg(feature = "test-util")]
pub mod testnet;
pub mod types;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use openraft::alias::LogIdOf;
use openraft::async_runtime::WatchReceiver;
use openraft::error::{ClientWriteError, LinearizableReadError, RaftError};
use openraft::raft::linearizable_read::Linearizer;
use openraft::{Config, RaftNetworkFactory, ReadPolicy};
use openraft_log_wal::WalLogStore;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, oneshot};

pub use cached::Cached;
pub use cluster::ClusterUid;
pub use key::{Key, KeyError, Prefix};
pub use read_set::{
    MAX_SET_BYTES, MAX_SET_KEYS, MAX_SET_PREFIXES, MAX_SET_ROWS, ReadSet, SetBound, SetRead,
};
#[cfg(feature = "test-util")]
pub use recover::stored_snapshot;
pub use recover::{
    Forced, HeldMembership, LogPosition, OfflineError, StoredVote, Summary, force_single_voter,
    summary,
};
pub use sm::Event;
pub use types::{
    Command, Condition, FailedCondition, MAX_CONDITIONS, MAX_OPERATIONS, MAX_TRANSACTION_BYTES,
    MAX_VALUE_LEN, Node, NodeId, Operation, Precondition, Raft, Response, TRANSACTION_VERSION,
    Transaction, TransactionError, TypeConfig, Versioned,
};

/// Keys with their values, in key order.
pub type Rows = Vec<(Key, Versioned)>;

/// Maximum number of keys returned by one [`Store::list`] call.
pub const MAX_LIST: usize = 1000;

/// Most bytes of keys and values of one [`Store::list_within`], unless its first row alone is larger.
pub const MAX_LIST_BYTES: usize = 4 << 20;

/// The rows of a [`Store::list_within`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub rows: Rows,
    /// Another row follows the last one here: it stopped at one of its bounds.
    pub more: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("value larger than {MAX_VALUE_LEN} bytes")]
    ValueTooLarge,
    #[error("precondition failed (current revision: {current:?})")]
    PreconditionFailed { current: Option<u64> },
    /// A transaction's conditions did not all hold ([`Store::transact`]): definite, nothing was
    /// written. Each failed condition's position in the request and the key's revision then
    /// (`None`: absent); never a key or a value, so the error can be logged.
    #[error("transaction conditions failed: {failed:?}")]
    ConditionFailed { failed: Vec<FailedCondition> },
    /// A transaction that breaks a rule of its version ([`Transaction::check`]): refused before
    /// it was proposed, or applied as nothing. Definite.
    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),
    /// A transaction over its limits ([`MAX_CONDITIONS`], [`MAX_OPERATIONS`],
    /// [`MAX_TRANSACTION_BYTES`]): refused before it was proposed.
    #[error("{}", TransactionError::TooLarge)]
    TransactionTooLarge,
    #[error("not the leader (leader: {leader:?})")]
    NotLeader { leader: Option<NodeId> },
    #[error("watch fell behind; re-list and watch again")]
    WatchLagged,
    /// Shut down, or shutting down: [`Store::shutdown`] was called. Raft stopping for any other
    /// reason (a panic, a storage error) is [`StoreError::Raft`].
    #[error("store closed")]
    Closed,
    /// No answer within the store's bound ([`READ_TIMEOUT`], [`WRITE_TIMEOUT`]), or no quorum to
    /// answer at all: a leader cut off from its quorum, an election, a stalled disk, a replica
    /// that has not applied what it must wait for. Try again later, or elsewhere.
    ///
    /// **For a write this is not a refusal**: the entry may already be in the log and may still
    /// be committed and applied after this answer (a stalled disk that recovers, a quorum that
    /// comes back). No caller may take it as "not written"; treat it as an unknown outcome, as
    /// [`StoreError::Closed`] or [`StoreError::Raft`], and read again (a compare-and-swap on the
    /// revision read tells which).
    #[error("store unavailable: no answer in time (a write may still be committed)")]
    Unavailable,
    #[error("raft: {0}")]
    Raft(String),
    #[error("storage: {0}")]
    Io(#[from] std::io::Error),
    /// Refused before anything was read or written: the caller may not touch a key it named (the
    /// serving program's handle, `crates/seam`, checks each call against its lists of key
    /// prefixes). Definite, nothing was done. The text names the key or prefix, never a value.
    #[error("refused: {0}")]
    Refused(String),
    /// A read of a set over one of its bounds ([`ReadSet`], [`Store::read_set`]): definite, and
    /// nothing of what was read is given.
    #[error("a read of a set is over its bound: {0}")]
    SetTooLarge(SetBound),
    /// Never the store's own answer: the seam's (`crates/seam`), for a create of the customers' API
    /// whose object says a uid that the controller program did not issue, or that was used. Definite,
    /// nothing was done: with another uid the create may be tried again.
    #[error("the object's uid was not issued, or was used")]
    UidNotIssued,
    /// The seam's too, to a write of the customers' API that would pass a limit of a quota: each limit
    /// that it would pass. Definite, nothing was done.
    #[error("over a quota: {0:?}")]
    QuotaExceeded(Vec<QuotaOver>),
    /// The seam's: the record of a limit that the write must keep cannot be read; whose, as in
    /// [`QuotaOver`]. Definite.
    #[error("the limits of the quota of {of} cannot be read")]
    QuotaUnreadable { layer: String, of: String },
    /// The seam's: other writes on their way may take what is left of a quota. Definite, nothing was done:
    /// try again.
    #[error("other writes on their way may take what is left of a quota")]
    QuotaBusy,
}

/// A limit that a write would pass ([`StoreError::QuotaExceeded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaOver {
    /// Of what: `vcpus`, as the API names it.
    pub name: String,
    /// Whose limit it is: `project` or `organization`.
    pub layer: String,
    /// Which one: `orgs/acme/projects/web`.
    pub of: String,
    pub limit: u64,
    /// What the write adds.
    pub asked: u64,
}

impl From<TransactionError> for StoreError {
    fn from(e: TransactionError) -> Self {
        match e {
            TransactionError::TooLarge => StoreError::TransactionTooLarge,
            e => StoreError::InvalidTransaction(e.to_string()),
        }
    }
}

impl<E: std::fmt::Display> From<RaftError<TypeConfig, E>> for StoreError {
    fn from(e: RaftError<TypeConfig, E>) -> Self {
        StoreError::Raft(e.to_string())
    }
}

/// Most log entries in one append sent to a follower: with values of at most [`MAX_VALUE_LEN`]
/// (1 MiB), an append carries at most about 16 MiB of raw value bytes (openraft 0.10 has no limit
/// in bytes: its upgrade guide says to limit the payload with this setting, and its log reader
/// may return fewer entries than asked, `RaftLogReader::limited_get_log_entries`). openraft's
/// default for this setting is far higher. The encoded message can be about twice the raw bytes,
/// because a byte vector is encoded as an array of integers: the peer transport must size its
/// limit on the encoded form, not on this bound. The peer transport also refuses an append of
/// more entries than this from another member (`crates/peer`).
pub const MAX_PAYLOAD_ENTRIES: u64 = 16;

/// How long a snapshot transfer to a follower may wait, in milliseconds. openraft 0.10.1 uses it
/// only as the `RPCOption` of `full_snapshot` (`replication/snapshot_transmitter.rs`), whose
/// documentation (`network/rpc_option.rs`) says a streaming transport applies its `soft_ttl` (3/4
/// of this) to setup and idle time, not to the whole stream. openraft's default is, at the
/// time of writing, shorter than a TLS handshake signed by a TPM (about 100 ms per signature)
/// plus writing out a snapshot.
const INSTALL_SNAPSHOT_TIMEOUT_MS: u64 = 10_000;

/// Raft settings of every replica. Election timeouts are conservative because the state machine
/// fsyncs.
///
/// Pre-vote is on: a node whose election timer fires first asks whether it would win before it
/// raises its term, so a node that was cut off cannot disrupt a healthy leader when it comes
/// back (openraft `Config::enable_pre_vote`; `None`, which was its default at the time of
/// writing, means off). A single voter skips it (openraft `Engine::elect_if_due`), so a
/// one-controller cluster elects itself as before.
pub fn default_config() -> Config {
    Config {
        cluster_name: "torngat".into(),
        heartbeat_interval: 150,
        election_timeout_min: 600,
        election_timeout_max: 1200,
        install_snapshot_timeout: INSTALL_SNAPSHOT_TIMEOUT_MS,
        max_payload_entries: MAX_PAYLOAD_ENTRIES,
        enable_pre_vote: Some(true),
        ..Default::default()
    }
}

/// Most bytes and records of one file of the log: one that is full is closed, and the purge deletes
/// a closed file once every entry in it is purged. The entries of the file being written cannot
/// leave the cache, even once purged, so these bound the memory of the log too. Smaller files cost
/// one more sync of the directory each, made while the log is locked. A log written with other
/// limits opens; its last file is closed at the next write if it is over these.
const LOG_FILE_BYTES: usize = 64 << 20;
const LOG_FILE_RECORDS: usize = 16 * 1024;
/// Most bytes (as encoded) and entries of the log kept in memory, those of the file being written
/// included: only that file's own may go over them. The cache serves what is read just after it is
/// written: the entries to apply, and those of a follower that keeps up. An entry that left it is
/// read from its file, as for a follower that is far behind. More entries than Raft keeps after a
/// snapshot (about 6000 at the next one), and few enough to go through at each write, which a write
/// of a large entry after many small ones does, with the log locked.
const LOG_CACHE_BYTES: usize = 64 << 20;
const LOG_CACHE_ENTRIES: usize = 8 * 1024;

/// Opens (or creates) the log of the replica stored in `dir`, with the limits above.
fn open_log(dir: &Path) -> std::io::Result<WalLogStore<TypeConfig>> {
    let dir = dir.join("log");
    // Both stores must open the same directory: refuse paths that are not valid UTF-8 rather
    // than letting a lossy conversion point the log somewhere else.
    let dir = dir.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "data directory path is not valid UTF-8",
        )
    })?;
    let mut config = openraft_log_wal::Config::new(dir);
    config.wal.chunk_max_size = Some(LOG_FILE_BYTES);
    config.wal.chunk_max_records = Some(LOG_FILE_RECORDS);
    config.log_cache_capacity = Some(LOG_CACHE_BYTES);
    config.log_cache_max_items = Some(LOG_CACHE_ENTRIES);
    WalLogStore::open_with_config(config)
}

/// [`default_config`] for a store opened by an offline command that refuses before it writes
/// (`torngatd set-admin-key`, `new-recovery-code`): leader restore off, so that opening a store
/// whose vote is this node's, committed (it was the leader of several voters), saves no vote of
/// the next term (openraft `Config::enable_leader_restore`; `None`, its default at the time of
/// writing, means on). A refusal then leaves the store as it was (#235). A single voter whose
/// vote names itself still leads at once (openraft `Engine::elect_if_due`).
pub fn offline_config() -> Config {
    Config {
        enable_leader_restore: Some(false),
        ..default_config()
    }
}

/// The most a linearizable read waits before it answers [`StoreError::Unavailable`]: for the
/// leader's read index (a quorum acknowledges that it still leads) and for this replica to apply
/// what was committed before the read began, both within this one bound.
///
/// Proposed starting value (design, not an owner decision). Why 5 s: a healthy confirmation takes
/// one heartbeat round (milliseconds on a LAN; 126 ms at the 99th percentile under 6,795 writes a
/// second in the 5,000-node measurements), and an apply lag is usually nothing. A leader that has
/// lost its quorum is told so by openraft within its lease, `election_timeout_max` (1.2 s), and
/// that answer is [`StoreError::Unavailable`] at once; an election takes 0.6 to 1.2 s, and with
/// pre-vote two rounds at most fit in 2.4 s. 5 s covers that twice over with an apply lag, and
/// matches the 5 s the control service already gives a heartbeat's store read.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// The most a write waits to be committed and applied before it answers
/// [`StoreError::Unavailable`] (which, for a write, is an unknown outcome: see there).
///
/// Proposed starting value (design, not an owner decision). Why 10 s: a write costs two fsyncs
/// (the log on a quorum, then the state machine), milliseconds each on a healthy disk; 10 s leaves
/// room for a burst queued ahead of it and for an election, while a suspended disk (writes that
/// waited 59 s, issue 160) is answered well within the CLI's own 60 s. Twice [`READ_TIMEOUT`]: a
/// write waits for what a read waits for, then for two fsyncs.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`Store::shutdown`] waits for every holder of the log and the database to let go of
/// them (Raft's tasks, reads in flight). Longer means a holder that did not end, reported as
/// "still in use": a fault (a leak), or a disk that stalls the writes a holder is in the middle of
/// (an apply's sync, a snapshot being built). Their close is not counted here: see
/// [`CLOSE_TIMEOUT`].
pub const RELEASE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long [`Store::shutdown`] then waits for the log and the database to close: the last
/// holder's drop writes what is pending and syncs it (the log, then the database's journal), and
/// joins their workers. Longer means a slow or stalled disk, not a leak, and is reported so. The
/// log's close may instead run at the end of Raft's own stop (when Raft's task holds the last
/// handle), before this wait begins, and Raft's stop is not bounded.
///
/// Why 30 s (issue 397, owner decision Q205 a): closes measured under heavy load took 0.5 to 3 s
/// (one sync up to 1.54 s), so 30 s is ten times the longest seen. On a suspended disk (writes that
/// waited 59 s, issue 160) `shutdown` returns after this wait and tells the caller that the disk
/// is slow, but the close goes on on its own thread: a process that waits for its blocking
/// threads as it ends (`torngatd restore` and `recover-store`, whose runtime is dropped at the
/// end) ends only once the close has finished, and on a disk that never answers it does not end.
/// `torngatd run` ends without dropping its runtime and is not held. Kept equal to
/// [`RELEASE_TIMEOUT`] so that both waits together (60 s) fit in `torngatd`'s `STOP_LIMIT` with
/// room.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Signals about the log and the database of a stopped replica, each kept until it completes.
struct Released {
    /// Complete once nothing holds the log, or the database, any more (their close then runs):
    /// waited for up to [`RELEASE_TIMEOUT`].
    held: Vec<oneshot::Receiver<()>>,
    /// Complete once the log, or the database, is closed and its lock free: waited for up to
    /// [`CLOSE_TIMEOUT`].
    closed: Vec<oneshot::Receiver<()>>,
}

/// Waits until every receiver in `rxs` has completed, removing each one that has, or `limit` of
/// wall time has passed; whether they all completed. Wall time: under a paused or accelerated test
/// clock a tokio timeout would expire early.
async fn completed_within(rxs: &mut Vec<oneshot::Receiver<()>>, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        let wait = async {
            while let Some(rx) = rxs.last_mut() {
                // A receiver completes (with an error) once its sender is dropped: the signal.
                let _ = rx.await;
                rxs.pop();
            }
        };
        if tokio::time::timeout(Duration::from_millis(100), wait)
            .await
            .is_ok()
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
}

/// A store replica.
#[derive(Clone)]
pub struct Store {
    raft: Raft,
    /// For local reads; dropped by [`Store::shutdown`] so the database can be reopened.
    sm: Arc<Mutex<Option<sm::StateMachine>>>,
    /// Held by `shutdown` for its whole duration, so concurrent and repeated calls all wait.
    released: Arc<tokio::sync::Mutex<Option<Released>>>,
    /// Set by `shutdown` before it stops Raft: Raft's "stopped" is then this store's own stop.
    stopping: Arc<AtomicBool>,
    id: NodeId,
    /// [`READ_TIMEOUT`] and [`WRITE_TIMEOUT`]; tests may shorten them ([`Store::with_timeouts`]).
    read_timeout: Duration,
    write_timeout: Duration,
    /// [`RELEASE_TIMEOUT`] and [`CLOSE_TIMEOUT`]; tests may shorten them
    /// ([`Store::with_release_timeout`], [`Store::with_close_timeout`]).
    release_timeout: Duration,
    close_timeout: Duration,
    /// Reads and writes asked of this store (all its clones), for tests.
    #[cfg(feature = "test-util")]
    ops: Arc<OpCounts>,
    /// [`Store::refuse_confirmations`]: every [`Store::confirm_leader`] answers `NotLeader`.
    #[cfg(feature = "test-util")]
    refuse_confirmations: Arc<AtomicBool>,
    /// [`Store::pause_next_get`]: the key whose next `get` waits, and its two channels.
    #[cfg(feature = "test-util")]
    get_pause: PauseSlot,
    /// [`Store::pause_after_next_get`]: the key whose next `get` waits once it has read.
    #[cfg(feature = "test-util")]
    got_pause: PauseSlot,
    /// [`Store::pause_after_next_put`]: the key whose next write waits once written.
    #[cfg(feature = "test-util")]
    put_pause: PauseSlot,
    /// [`Store::pause_after_next_list`]: the prefix whose next `list` waits once it has read.
    #[cfg(feature = "test-util")]
    list_pause: PauseSlot<Prefix>,
}

/// A call to hold ([`Store::pause_next_get`], [`Store::pause_after_next_put`]).
#[cfg(feature = "test-util")]
#[derive(Debug)]
struct Pause<K> {
    key: K,
    reached: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(feature = "test-util")]
type PauseSlot<K = Key> = Arc<std::sync::Mutex<Option<Pause<K>>>>;

#[cfg(feature = "test-util")]
impl<K: PartialEq> Pause<K> {
    /// Puts a pause of `key` in `slot`; returns its two channels.
    fn arm(
        slot: &PauseSlot<K>,
        key: K,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, on_reached) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        let pause = Pause {
            key,
            reached,
            release: release_rx,
        };
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pause);
        (on_reached, release)
    }

    /// Waits as the pause in `slot` asks, if `key` is the one to hold.
    async fn hold(slot: &PauseSlot<K>, key: &K) {
        let pause = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_if(|p| &p.key == key);
        let Some(pause) = pause else { return };
        let _ = pause.reached.send(());
        let _ = pause.release.await;
    }
}

/// How many reads and writes a [`Store`] was asked for ([`Store::op_counts`]).
#[cfg(feature = "test-util")]
#[derive(Debug, Default)]
struct OpCounts {
    reads: std::sync::atomic::AtomicU64,
    writes: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The locks an open store holds on its directory (its log's and its database's), held by
/// someone else than an open store: [`lock`].
///
/// Unlocked when dropped, not only closed: a process that another thread starts holds a copy of
/// each descriptor, and the `flock` with it, until it executes its program, so a directory only
/// closed could still be refused just after (#139). The log and the database unlock theirs too.
/// The directory is free from the drop on, so who writes in it drops this last.
#[derive(Debug, Default)]
pub struct DirLock {
    held: Vec<std::fs::File>,
}

impl Drop for DirLock {
    fn drop(&mut self) {
        for f in &self.held {
            // Nothing to do on an error: the close lets it go.
            let _ = f.unlock();
        }
    }
}

/// Takes the locks that [`Store::open`] takes on the store in `dir` (its log's and its database's
/// lock files), without opening it: refused (`WouldBlock`) while a store, in this process or
/// another, holds that directory open. Lock files that are not there (a directory never opened as
/// a store) are not made: nothing holds them. Released when the result is dropped.
pub fn lock(dir: &Path) -> std::io::Result<DirLock> {
    // The log's (`chunked_wal`'s `LOCK`) and the database's (`fjall`'s `lock`): both `flock`.
    let mut lock = DirLock::default();
    for file in [dir.join("log").join("LOCK"), dir.join("sm").join("lock")] {
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        match f.try_lock() {
            Ok(()) => lock.held.push(f),
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!("{}: the store is open", dir.display()),
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(lock)
}

/// The rows under `prefix` as the state machine of the stopped store in `dir` applied them (not
/// the entries of its log applied after), for an offline command to show, never to decide from.
/// It opens the store's database, which may write its own files: only where nothing must be left
/// as it was. The database is closed when this returns: dropping it joins fjall's worker
/// threads, so the caller may move or remove `dir`'s files right after. `NotFound` when `dir`
/// holds no database.
pub fn applied_rows(dir: &Path, prefix: &Prefix) -> std::io::Result<Vec<(Key, Versioned)>> {
    let sm = dir.join("sm");
    if !sm.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{}: no database", sm.display()),
        ));
    }
    sm::StateMachine::open(sm)?.list(prefix, None, usize::MAX)
}

/// The store's Raft group as this replica sees it now, from its Raft metrics: for operators to
/// read, never to decide from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupView {
    /// The leader this replica knows of.
    pub leader: Option<NodeId>,
    /// The voters and learners of its effective membership.
    pub voters: std::collections::BTreeSet<NodeId>,
    pub learners: std::collections::BTreeSet<NodeId>,
    /// Its last log index.
    pub last_log: u64,
    /// On the leader only: each other member's last matched index (`None`: none yet) and the
    /// time since it last acknowledged a heartbeat or an append (`None`: never).
    pub followers: BTreeMap<NodeId, (Option<u64>, Option<Duration>)>,
}

impl Store {
    /// The store's Raft group as this replica sees it now ([`GroupView`]).
    pub fn group(&self) -> GroupView {
        use openraft::Instant as _;
        let m = self.raft.metrics();
        let m = m.borrow_watched();
        let membership = m.membership_config.membership();
        let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
        let learners = membership
            .nodes()
            .map(|(id, _)| *id)
            .filter(|id| !voters.contains(id))
            .collect();
        let mut followers = BTreeMap::new();
        if m.current_leader == Some(self.id) {
            for (id, matched) in m.replication.iter().flatten() {
                let contact = m
                    .heartbeat
                    .as_ref()
                    .and_then(|h| h.get(id).cloned().flatten())
                    .map(|t| t.elapsed());
                if *id != self.id {
                    followers.insert(*id, (matched.as_ref().map(|l| l.index), contact));
                }
            }
        }
        GroupView {
            leader: m.current_leader,
            voters,
            learners,
            last_log: m.last_log_index.unwrap_or(0),
            followers,
        }
    }

    /// Opens (or creates) the replica stored in `dir` and starts its Raft node. The node does
    /// nothing until it is [initialized](Store::initialize) or added to an existing cluster.
    pub async fn open<N>(
        dir: impl AsRef<Path>,
        id: NodeId,
        config: Config,
        network: N,
    ) -> Result<Self, StoreError>
    where
        N: RaftNetworkFactory<TypeConfig>,
        N::Network: openraft::network::NetSnapshot<TypeConfig, SnapshotData = types::SnapshotData>,
    {
        let dir = dir.as_ref();
        let config = Arc::new(
            config
                .validate()
                .map_err(|e| StoreError::Raft(e.to_string()))?,
        );
        let log = open_log(dir)?;
        let sm = sm::StateMachine::open(dir.join("sm"))?;
        let released = Released {
            held: vec![sm.closing(), log.closing()],
            closed: vec![sm.released(), log.released()],
        };
        let local = sm.clone();
        let raft = openraft::Raft::new(id, config, network, log, sm)
            .await
            .map_err(|e| StoreError::Raft(e.to_string()))?;
        Ok(Self {
            raft,
            sm: Arc::new(Mutex::new(Some(local))),
            released: Arc::new(tokio::sync::Mutex::new(Some(released))),
            stopping: Arc::default(),
            id,
            read_timeout: READ_TIMEOUT,
            write_timeout: WRITE_TIMEOUT,
            release_timeout: RELEASE_TIMEOUT,
            close_timeout: CLOSE_TIMEOUT,
            #[cfg(feature = "test-util")]
            ops: Arc::default(),
            #[cfg(feature = "test-util")]
            refuse_confirmations: Arc::default(),
            #[cfg(feature = "test-util")]
            get_pause: Arc::default(),
            #[cfg(feature = "test-util")]
            got_pause: Arc::default(),
            #[cfg(feature = "test-util")]
            put_pause: Arc::default(),
            #[cfg(feature = "test-util")]
            list_pause: Arc::default(),
        })
    }

    /// Makes the next [`Store::get`] of `key` on this store or its clones wait before it reads:
    /// the first channel answers when that `get` is reached, and it reads once the second is
    /// sent on or dropped. Replaces a pause not reached yet. For tests of what another writer
    /// does between two reads of one request.
    #[cfg(feature = "test-util")]
    pub fn pause_next_get(
        &self,
        key: Key,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        Pause::arm(&self.get_pause, key)
    }

    /// As [`Store::pause_next_get`], but the `get` waits once it has read, before it answers: for
    /// what another writer does between a read and the write that rests on it.
    #[cfg(feature = "test-util")]
    pub fn pause_after_next_get(
        &self,
        key: Key,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        Pause::arm(&self.got_pause, key)
    }

    /// Makes the next [`Store::put`] of `key`, or transaction that puts or deletes it, on
    /// this store or its clones wait once it has written, before it answers: the channels are those
    /// of [`Store::pause_next_get`]. Dropping the write's future meanwhile leaves the write made and its answer lost: for tests of a
    /// caller that goes away while its write waits for its answer.
    #[cfg(feature = "test-util")]
    pub fn pause_after_next_put(
        &self,
        key: Key,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        Pause::arm(&self.put_pause, key)
    }

    /// As [`Store::pause_after_next_get`], for the next [`Store::list`] or [`Store::list_within`] of
    /// `prefix`.
    #[cfg(feature = "test-util")]
    pub fn pause_after_next_list(
        &self,
        prefix: Prefix,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        Pause::arm(&self.list_pause, prefix)
    }

    /// Makes [`Store::confirm_leader`] answer `NotLeader` on this store and its clones (or not),
    /// while its reads and writes still succeed: a leader just deposed, which a read made before
    /// still served. For the tests of the leadership guard.
    #[cfg(feature = "test-util")]
    pub fn refuse_confirmations(&self, refuse: bool) {
        self.refuse_confirmations.store(refuse, Ordering::SeqCst);
    }

    /// This store with other bounds than [`READ_TIMEOUT`] and [`WRITE_TIMEOUT`] (clones made
    /// before keep theirs). For tests and the simulation, which run on shorter clocks.
    #[cfg(feature = "test-util")]
    pub fn with_timeouts(mut self, read: Duration, write: Duration) -> Self {
        self.read_timeout = read;
        self.write_timeout = write;
        self
    }

    /// This store with another bound than [`RELEASE_TIMEOUT`] for [`Store::shutdown`] (clones
    /// made before keep theirs). For tests.
    #[cfg(feature = "test-util")]
    pub fn with_release_timeout(mut self, release: Duration) -> Self {
        self.release_timeout = release;
        self
    }

    /// This store with another bound than [`CLOSE_TIMEOUT`] for [`Store::shutdown`] (clones made
    /// before keep theirs). For tests.
    #[cfg(feature = "test-util")]
    pub fn with_close_timeout(mut self, close: Duration) -> Self {
        self.close_timeout = close;
        self
    }

    /// How many handles on this replica's database there are, the store's own included (Raft's,
    /// reads in flight, [`Store::hold_database`]'s). For tests.
    #[cfg(feature = "test-util")]
    pub fn database_handles(&self) -> Result<usize, StoreError> {
        // Less the one `sm` makes to count them.
        Ok(self.sm()?.clones() - 1)
    }

    /// A handle on this replica's database, as a read in flight holds one: [`Store::shutdown`]
    /// waits until it is dropped. For tests.
    #[cfg(feature = "test-util")]
    pub fn hold_database(&self) -> Result<impl Send + 'static, StoreError> {
        self.sm()
    }

    /// Makes closing this replica's database take `by` longer once nothing holds it any more
    /// (as a slow disk would make the close's sync). For tests.
    #[cfg(feature = "test-util")]
    pub fn stall_close(&self, by: Duration) -> Result<(), StoreError> {
        self.sm()?.stall_close(by);
        Ok(())
    }

    /// Makes this replica's state machine wait until `until` before it writes what it applies
    /// next (as a stalled disk would): entries still commit, but nothing more is applied, so
    /// writes are not answered and reads cannot wait for what was committed. For tests.
    #[cfg(feature = "test-util")]
    pub fn stall_apply_until(&self, until: tokio::time::Instant) -> Result<(), StoreError> {
        self.sm()?.stall_until(until);
        Ok(())
    }

    /// `e` as this store reports it: Raft's "stopped" is [`StoreError::Closed`] once
    /// [`Store::shutdown`] was called, and [`StoreError::Raft`] otherwise (Raft stopped by itself:
    /// a fault, not a stop).
    fn raft_err<E: std::fmt::Display>(&self, e: RaftError<TypeConfig, E>) -> StoreError {
        match e {
            RaftError::Fatal(openraft::error::Fatal::Stopped)
                if self.stopping.load(Ordering::SeqCst) =>
            {
                StoreError::Closed
            }
            e => StoreError::from(e),
        }
    }

    /// Stops Raft as [`Store::shutdown`] does first, and no more: the state calls meet while the
    /// store stops. For tests.
    #[cfg(feature = "test-util")]
    pub async fn stop_raft_as_shutdown_does(&self) -> Result<(), StoreError> {
        self.stop_raft().await
    }

    /// The first step of [`Store::shutdown`]: marks the store as stopping (its calls answer
    /// [`StoreError::Closed`] from now on), then stops Raft.
    async fn stop_raft(&self) -> Result<(), StoreError> {
        self.stopping.store(true, Ordering::SeqCst);
        self.raft
            .shutdown()
            .await
            .map_err(|e| StoreError::Raft(e.to_string()))
    }

    /// [`StoreError::Closed`] once [`Store::shutdown`] was called, so a call that has not reached
    /// Raft yet never makes it log an error for our own stop.
    fn check_open(&self) -> Result<(), StoreError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(StoreError::Closed);
        }
        Ok(())
    }

    /// The state machine for local reads, or [`StoreError::Closed`] after [`Store::shutdown`].
    fn sm(&self) -> Result<sm::StateMachine, StoreError> {
        self.sm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(StoreError::Closed)
    }

    /// [`Store::sm`] while Raft runs on this replica: once its core has stopped by a fault, what
    /// the state machine holds no longer moves, and this replica stops answering from it
    /// ([`StoreError::Raft`]; [`StoreError::Closed`] for our own stop).
    fn serving_sm(&self) -> Result<sm::StateMachine, StoreError> {
        self.check_open()?;
        if let Err(e) = &self.raft.metrics().borrow_watched().running_state {
            return Err(StoreError::Raft(e.to_string()));
        }
        self.sm()
    }

    /// Ends once Raft on this replica has stopped by itself (a storage error, a snapshot it
    /// refused, a panic), with that error; never because of [`Store::shutdown`], which is our own
    /// stop. Every call into Raft then fails, and the local reads refuse: the daemon is to stop
    /// the process rather than keep running half alive (`torngatd run` does).
    pub async fn fatal(&self) -> StoreError {
        let mut metrics = self.raft.metrics();
        let e = loop {
            if let Err(e) = &metrics.borrow_watched().running_state {
                break e.to_string();
            }
            // The core sets its error before it ends; a sender dropped without one is a core task
            // that ended otherwise (a panic).
            if metrics.changed().await.is_err() {
                break "raft core ended".to_owned();
            }
        };
        if self.stopping.load(Ordering::SeqCst) {
            return std::future::pending().await;
        }
        StoreError::Raft(e)
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Whether this replica takes itself for the leader now, from its Raft metrics, without
    /// asking anyone: `false` is certain (it knows another leader, or none), `true` is not proof
    /// (a partitioned leader keeps believing it until it hears otherwise). For a cheap check
    /// between [`Store::confirm_leader`] calls.
    pub fn believes_leader(&self) -> bool {
        self.known_leader() == Some(self.id)
    }

    /// The leader this replica knows now, from its Raft metrics, without asking anyone (itself
    /// included): for routing only, never proof that it still leads (see
    /// [`Store::believes_leader`]).
    pub fn known_leader(&self) -> Option<NodeId> {
        self.raft.metrics().borrow_watched().current_leader
    }

    /// This replica's last log index, last applied index and last snapshot's index (0 for
    /// none), from its Raft metrics: for diagnostics only (measurements in debug logs); nothing may decide behaviour from it.
    pub fn progress(&self) -> (u64, u64, u64) {
        let m = self.raft.metrics();
        let m = m.borrow_watched();
        let index = |l: Option<&LogIdOf<TypeConfig>>| l.map_or(0, |l| l.index);
        (
            m.last_log_index.unwrap_or(0),
            index(m.last_applied.as_ref()),
            index(m.snapshot.as_ref()),
        )
    }

    /// Access to Raft for membership changes, metrics and RPC handling.
    pub fn raft(&self) -> &Raft {
        &self.raft
    }

    /// Raft's effective membership as this replica sees it now (its metrics; no one is asked),
    /// with the id that conditions a change made from it ([`Store::change_voters_if`]).
    pub fn membership(&self) -> Membership {
        let m = self.raft.metrics();
        let m = m.borrow_watched();
        let config = m.membership_config.membership();
        let voters: std::collections::BTreeSet<NodeId> = config.voter_ids().collect();
        Membership {
            learners: config
                .nodes()
                .map(|(id, _)| *id)
                .filter(|id| !voters.contains(id))
                .collect(),
            voters,
            id: MembershipId(*m.membership_config.log_id()),
        }
    }

    /// Makes `voters` the voters of Raft's membership, only if the effective membership is still
    /// the one `from` names (openraft's `change_membership_if` with the last membership log id, as
    /// the membership reconciler's learner changes are made). Voters taken out stay learners; each
    /// new voter must be a learner already. On the leader, within [`WRITE_TIMEOUT`].
    ///
    /// Errors: [`StoreError::NotLeader`] on a replica that does not lead;
    /// [`StoreError::PreconditionFailed`] when the membership is no longer `from` (read it again:
    /// a change that needs a joint membership is made in two entries, and a refusal of the second
    /// leaves the first committed); [`StoreError::Unavailable`] when it did not answer in time (it
    /// may still be committed); [`StoreError::Raft`] for a change Raft refuses (no voter, a voter
    /// that is not a learner, a change in progress).
    ///
    /// A production caller must never take out a voter whose member record is current: a member's
    /// leave guard takes a voter it saw that is no longer one as the evidence that its membership
    /// ended, kept for good (`torngatd`'s `meeting::Seen`, #144 S1-6b). Today only tests call it.
    pub async fn change_voters_if(
        &self,
        voters: std::collections::BTreeSet<NodeId>,
        from: MembershipId,
    ) -> Result<(), StoreError> {
        self.check_open()?;
        let precondition = openraft::Precondition::LastMembershipLogId {
            last_membership_log_id: from.0,
        };
        tokio::time::timeout(
            self.write_timeout,
            self.raft.change_membership_if(
                openraft::ChangeMembers::ReplaceAllVoters(voters),
                true,
                [precondition],
            ),
        )
        .await
        .map_err(|_| StoreError::Unavailable)?
        .map_err(|e| match e.api_error() {
            Some(ClientWriteError::ForwardToLeader(f)) => StoreError::NotLeader {
                leader: f.leader_id,
            },
            Some(ClientWriteError::PreconditionFailed(_)) => {
                StoreError::PreconditionFailed { current: None }
            }
            _ => self.raft_err(e),
        })?;
        Ok(())
    }

    /// Hands leadership from this replica, which must lead, to the voter `to`, and waits until
    /// this replica knows `to` as the leader, at most `wait`. From the call on, this replica takes
    /// no write (openraft forwards them to `to`); if `to` has not taken over within an election
    /// timeout, this replica steps down and an election follows. `to` being this replica changes
    /// nothing.
    ///
    /// Errors: [`StoreError::NotLeader`] on a replica that does not lead; [`StoreError::Raft`]
    /// when `to` is not a voter; [`StoreError::Unavailable`] when this replica did not see `to`
    /// lead within `wait` (another replica may lead then, or none yet).
    pub async fn transfer_leader(&self, to: NodeId, wait: Duration) -> Result<(), StoreError> {
        self.check_open()?;
        if !self.believes_leader() {
            let leader = self.raft.metrics().borrow_watched().current_leader;
            return Err(StoreError::NotLeader { leader });
        }
        if to == self.id {
            return Ok(());
        }
        if !self.membership().voters.contains(&to) {
            return Err(StoreError::Raft(format!(
                "member {to} is not a voter: leadership goes to voters only"
            )));
        }
        self.raft
            .trigger()
            .transfer_leader(to)
            .await
            .map_err(|e| self.stopped(&e))?;
        self.raft
            .wait(Some(wait))
            .current_leader(to, "leadership transferred")
            .await
            .map_err(|e| match e {
                openraft::metrics::WaitError::Timeout(..) => StoreError::Unavailable,
                e @ openraft::metrics::WaitError::ShuttingDown => self.stopped(&e),
            })?;
        Ok(())
    }

    /// Creates a new cluster whose voters are `members`. Call once, on one node.
    pub async fn initialize(&self, members: BTreeMap<NodeId, Node>) -> Result<(), StoreError> {
        self.check_open()?;
        self.raft
            .initialize(members)
            .await
            .map_err(|e| self.raft_err(e))
    }

    /// Reads (linearizable `get`, `list`, `export`, `read_prefixes`, and reads behind a read
    /// index, [`Store::linearized`]) and writes (`put`, `delete`, `transact`, one each, refused
    /// ones included once proposed) asked of this store and its clones so far. Tests only.
    #[cfg(feature = "test-util")]
    pub fn op_counts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::SeqCst;
        (self.ops.reads.load(SeqCst), self.ops.writes.load(SeqCst))
    }

    /// Counts a write asked of this store ([`Store::op_counts`]).
    fn count_write(&self) {
        #[cfg(feature = "test-util")]
        self.ops
            .writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Sends `cmd` to Raft and waits for its answer, within [`WRITE_TIMEOUT`]; with `lead`,
    /// pinned to that lead ([`Store::transact_in`]).
    async fn write_in(&self, lead: Option<&LeadToken>, cmd: Command) -> Result<u64, StoreError> {
        self.check_open()?;
        self.count_write();
        // Dropping the call at the deadline drops only the wait for its answer: an entry already
        // appended stays in the log and may still commit (see `StoreError::Unavailable`).
        let res = tokio::time::timeout(self.write_timeout, async {
            let Some(lead) = lead else {
                return self.raft.client_write(cmd).await;
            };
            let (responder, answer) = openraft::impls::ProgressResponder::complete_only();
            self.raft
                .write(cmd)
                .with_leader(lead.0)
                .responder(responder)
                .await
                .map_err(RaftError::Fatal)?;
            match answer.await {
                Ok(res) => res.map_err(RaftError::APIError),
                // Raft dropped the answer without giving it (it stopped): unknown, as `stopped`.
                Err(_) => Err(RaftError::Fatal(openraft::error::Fatal::Stopped)),
            }
        })
        .await
        .map_err(|_| StoreError::Unavailable)?
        .map_err(|e| write_err(e, |e| self.raft_err(e)))?;
        match res.data {
            Response::Applied { revision } => Ok(revision),
            Response::PreconditionFailed { current } => {
                Err(StoreError::PreconditionFailed { current })
            }
            Response::ConditionFailed { failed } => Err(StoreError::ConditionFailed { failed }),
            Response::Invalid { reason } => Err(StoreError::InvalidTransaction(reason)),
            Response::None => Err(StoreError::Raft("unexpected empty response".into())),
        }
    }

    async fn write(&self, cmd: Command) -> Result<u64, StoreError> {
        self.write_in(None, cmd).await
    }

    /// How long a write waits for its answer ([`WRITE_TIMEOUT`], or a test's
    /// [`Store::with_timeouts`]): the seam's barrier answers within it in all, its wait for the
    /// pinned writes of an older view and this store's barrier together (`crates/seam`, #144
    /// S2-4).
    pub fn write_timeout(&self) -> Duration {
        self.write_timeout
    }

    /// The lead this replica holds now, from its Raft metrics (no one is asked): openraft's
    /// committed leader id, its term and this replica's id. A lead lost and won again is another
    /// lead, with another token: a term has one leader, and a lead won again is a later term.
    /// [`StoreError::NotLeader`] on a replica that does not run as the leader.
    ///
    /// Not proof that this replica still leads (see [`Store::believes_leader`]): take it right
    /// after [`Store::confirm_leader`], and pin writes to it ([`Store::transact_in`]).
    pub fn lead_token(&self) -> Result<LeadToken, StoreError> {
        self.check_open()?;
        self.raft
            .as_leader()
            .map(|l| LeadToken(l.to_committed_leader_id()))
            .map_err(|f| StoreError::NotLeader {
                leader: f.leader_id,
            })
    }

    /// [`Store::transact`] pinned to `lead`: openraft takes the entry only while its committed
    /// leader is still `lead`, a check made when its core takes the write, before anything is
    /// appended (`RaftCore`, `ClientWrite` with an expected leader). Under any other leader,
    /// this one's lead won again included, the write is refused with [`StoreError::NotLeader`],
    /// a definite "nothing written". So a pinned write lands in its own lead or never, however
    /// long it waited in a queue. Bounded, answered and counted as [`Store::transact`]; every
    /// other answer means what it means there (an entry appended and then discarded on a leader
    /// change is [`StoreError::Raft`], an unknown outcome, as for any write).
    ///
    /// A test pins the files that call it, as [`Store::transact`]'s.
    pub async fn transact_in(&self, lead: &LeadToken, txn: Transaction) -> Result<u64, StoreError> {
        self.transaction(Some(lead), txn).await
    }

    /// Writes a blank entry (openraft's `write_blank`) and waits until it is applied, within
    /// [`WRITE_TIMEOUT`]; its log index. It changes no key and wakes no watch (a blank entry makes
    /// no group of changes). Counted as a write by [`Store::op_counts`].
    ///
    /// Once it answers, every write this replica sent to Raft before the call either is applied
    /// on this replica or will never commit: openraft takes writes in the order they are sent
    /// and appends them in that order, and an entry of this lead left out of the log by a later
    /// leader never commits after it. A linearizable read made after it therefore holds every
    /// such write that landed. For the scheduler's view (#157 PR B, owner's decision Q333 d).
    ///
    /// **Its success does not prove that this replica leads**: a blank entry appended before
    /// this replica stepped down can still be answered once it is applied here. The read after
    /// it (a read index) and the lead token compared after that read do. It is not pinned to a
    /// lead (openraft's `write_blank` takes no option, owner's decision Q341 a): a barrier taken
    /// under another lead belongs to a view of the old lead, whose pinned writes are all refused.
    ///
    /// Errors as a write's: [`StoreError::NotLeader`] before anything is appended (a replica
    /// that does not lead, or whose lease has expired); [`StoreError::Unavailable`] when it was
    /// not applied in time (a leader cut off within its lease waits); `Closed`, `Raft`, `Io`.
    /// A barrier that timed out and is applied later changes nothing.
    pub async fn barrier(&self) -> Result<u64, StoreError> {
        self.check_open()?;
        self.count_write();
        let res = tokio::time::timeout(self.write_timeout, self.raft.write_blank())
            .await
            .map_err(|_| StoreError::Unavailable)?
            .map_err(|e| write_err(e, |e| self.raft_err(e)))?;
        match res.data {
            Response::None => Ok(res.log_id.index()),
            _ => Err(StoreError::Raft(
                "a blank entry answered as a command".into(),
            )),
        }
    }

    /// Writes `value` under `key` if `precondition` holds. Returns the new revision.
    ///
    /// Answers within [`WRITE_TIMEOUT`]; [`StoreError::Unavailable`] then is an unknown outcome,
    /// not a refusal.
    pub async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        if value.len() > MAX_VALUE_LEN {
            return Err(StoreError::ValueTooLarge);
        }
        #[cfg(feature = "test-util")]
        let held = key.clone();
        let put = Command::Put {
            key,
            value,
            precondition,
        };
        let written = self.write(put).await;
        #[cfg(feature = "test-util")]
        if written.is_ok() {
            Pause::hold(&self.put_pause, &held).await;
        }
        written
    }

    /// Deletes `key` if `precondition` holds. Deleting a missing key with
    /// [`Precondition::None`] succeeds. Bounded as [`Store::put`] is.
    pub async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        self.write(Command::Delete { key, precondition }).await
    }

    /// Writes several keys in one log entry, all together or not at all: if every condition of
    /// `txn` holds against the state just before its entry, every operation is applied and every
    /// put gets the entry's revision, which is returned; if any fails, nothing is written and
    /// [`StoreError::ConditionFailed`] lists every failed condition. Readers and watchers see all
    /// of it or none ([`Watch::next_group`] gives its changes together). On the leader, bounded
    /// as [`Store::put`] is; counted as one write by [`Store::op_counts`].
    ///
    /// A condition may name a key the transaction does not write: "write B only if A is still as
    /// I read it" (`Condition::Revision` of A). It fails on any write of A since the read, also
    /// one that does not matter to the caller (a write of the same value, a status change), and
    /// on a delete and re-creation of A; the caller reads A again, checks what it cares about,
    /// and tries again. The key it names is not written and gets no event.
    ///
    /// Refused before anything is proposed ([`Transaction::check`]): a version other than
    /// [`TRANSACTION_VERSION`] or no operation or a key twice among the operations or among the
    /// conditions ([`StoreError::InvalidTransaction`]); more than [`MAX_CONDITIONS`] conditions,
    /// [`MAX_OPERATIONS`] operations or [`MAX_TRANSACTION_BYTES`] of keys and values
    /// ([`StoreError::TransactionTooLarge`]). A delete of an absent key is a no-op; to require
    /// the key, add a condition on it.
    ///
    /// [`StoreError::Unavailable`], `Closed`, `Raft` and `Io` are unknown outcomes, and for a
    /// transaction "unknown" means all of it or none of it. The store keeps no memory of requests:
    /// sending one again is safe when one of its conditions is made false by its own operations,
    /// for example the revision of a key it writes or deletes, `Absent` of a key it puts or
    /// `Exists` of a key it deletes, so that a second attempt after a first that committed fails
    /// and writes nothing. One without
    /// such a condition, applied twice, gives the same state at a new revision and two groups of
    /// changes.
    ///
    /// **No gate of its own:** a release before this one cannot read the entry (a follower that
    /// cannot stops following at it). Its callers use it with no gate either: every member runs
    /// a release that reads the entry (alpha: all are updated together). A test pins the files
    /// that call it.
    pub async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        self.transaction(None, txn).await
    }

    async fn transaction(
        &self,
        lead: Option<&LeadToken>,
        txn: Transaction,
    ) -> Result<u64, StoreError> {
        txn.check()?;
        #[cfg(feature = "test-util")]
        let held: Vec<Key> = txn.operations.iter().map(|o| o.key().clone()).collect();
        let written = self.write_in(lead, Command::Transaction(txn)).await;
        #[cfg(feature = "test-util")]
        if written.is_ok() {
            for key in &held {
                Pause::hold(&self.put_pause, key).await;
            }
        }
        written
    }

    /// The leader's side of a read made anywhere: confirms that this replica leads (ReadIndex: a
    /// quorum acknowledges it, after the call began) and returns what a replica must have applied
    /// before it answers a read that began before this call. Within [`READ_TIMEOUT`].
    ///
    /// For the peer service, which hands it to a member that reads ([`Store::linearized`] there);
    /// this replica's own linearizable reads use it too. Reads no key: not counted as a read by
    /// [`Store::op_counts`]. Errors: [`StoreError::NotLeader`] at once on a replica that does not
    /// lead (definite), [`StoreError::Unavailable`] when no quorum answers in time.
    pub async fn read_index(&self) -> Result<ReadIndex, StoreError> {
        let linearizer = self
            .leader_linearizer(tokio::time::Instant::now() + self.read_timeout)
            .await?;
        Ok(ReadIndex {
            noop: *linearizer.noop_log_id(),
            committed: linearizer.committed().copied(),
        })
    }

    /// openraft's `Linearizer` for a read on this replica, which must be the leader: given once a
    /// quorum has acknowledged, after the call began, that it still leads; by `deadline`.
    async fn leader_linearizer(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Linearizer<TypeConfig>, StoreError> {
        self.check_open()?;
        tokio::time::timeout_at(
            deadline,
            self.raft.get_read_linearizer(ReadPolicy::ReadIndex),
        )
        .await
        .map_err(|_| StoreError::Unavailable)?
        .map_err(|e| match e.api_error() {
            Some(LinearizableReadError::ForwardToLeader(f)) => StoreError::NotLeader {
                leader: f.leader_id,
            },
            // Not enough of the cluster answered within openraft's own wait (the leader
            // lease): no answer, not a negative one.
            Some(LinearizableReadError::QuorumNotEnough(_)) => StoreError::Unavailable,
            _ => self.raft_err(e),
        })
    }

    /// The member's side of a read: waits, until `deadline`, for this replica to apply
    /// everything up to `index` (from the leader's [`Store::read_index`], asked after the read
    /// began), then gives one read of this replica, which then holds every write acknowledged
    /// before the read began (openraft's "follower read": its `Linearizer`, rebuilt here).
    ///
    /// The index is taken by value, and a [`ReadIndex`] is neither `Copy` nor `Clone`: one index
    /// serves one read (a later read needs a new index, or it could miss writes acknowledged
    /// since).
    ///
    /// On any replica that receives Raft's log: a follower, a learner, the leader itself. Never
    /// blocks past `deadline`: [`StoreError::Unavailable`] then (a replica cut off from the
    /// leader, or too far behind). An index that no leader could have given is refused
    /// ([`StoreError::Raft`]).
    pub async fn linearized(
        &self,
        index: ReadIndex,
        deadline: tokio::time::Instant,
    ) -> Result<Linearized, StoreError> {
        self.check_open()?;
        self.count_read();
        index.check()?;
        let linearizer = Linearizer::<TypeConfig>::new(self.id, index.noop, index.committed, None);
        self.await_ready(linearizer, deadline).await?;
        self.reader()
    }

    /// One read of this replica, once it may answer it.
    fn reader(&self) -> Result<Linearized, StoreError> {
        Ok(Linearized {
            sm: self.serving_sm()?,
        })
    }

    /// Counts a read asked of this store ([`Store::op_counts`]).
    fn count_read(&self) {
        #[cfg(feature = "test-util")]
        self.ops
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Waits until this replica has applied what `linearizer` requires, or `deadline`.
    /// Its answer: the read index, every entry up to which this replica has now applied.
    async fn await_ready(
        &self,
        linearizer: Linearizer<TypeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<u64, StoreError> {
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        match linearizer.try_await_ready(&self.raft, Some(wait)).await {
            Ok(Ok(state)) => Ok(state.read_log_id().index()),
            Ok(Err(_)) => Err(StoreError::Unavailable),
            Err(_) if self.stopping.load(Ordering::SeqCst) => Err(StoreError::Closed),
            Err(fatal) => Err(StoreError::Raft(fatal.to_string())),
        }
    }

    /// A linearizable read on this replica, which must be the leader, within [`READ_TIMEOUT`]:
    /// openraft's own `Linearizer`, which knows what this replica has applied already.
    async fn linearize(&self) -> Result<Linearized, StoreError> {
        let deadline = tokio::time::Instant::now() + self.read_timeout;
        self.count_read();
        let linearizer = self.leader_linearizer(deadline).await?;
        self.await_ready(linearizer, deadline).await?;
        self.reader()
    }

    /// Confirms that this replica is the leader (ReadIndex: a quorum acknowledges it, the same
    /// check as a linearizable read) and waits until it has applied every entry committed before
    /// the call, so that a watcher draining its queue afterwards holds them all. Within
    /// [`READ_TIMEOUT`]. Reads no key: not counted as a read by [`Store::op_counts`].
    pub async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.confirm_leader_index().await.map(drop)
    }

    /// [`Store::confirm_leader`], answering the read index of the confirmation: this replica has
    /// applied every entry up to it, and a watch subscribed before holds every change up to it
    /// once drained ([`Watch::try_next_group`]).
    pub async fn confirm_leader_index(&self) -> Result<u64, StoreError> {
        #[cfg(feature = "test-util")]
        if self.refuse_confirmations.load(Ordering::SeqCst) {
            return Err(StoreError::NotLeader { leader: None });
        }
        let deadline = tokio::time::Instant::now() + self.read_timeout;
        let linearizer = self.leader_linearizer(deadline).await?;
        self.await_ready(linearizer, deadline).await
    }

    /// [`Store::confirm_leader`] with a bound on each of its two steps, telling a definite answer
    /// from a late one: a quorum's acknowledgement within `quorum`, then this replica's apply of
    /// what was committed before within `apply`. Reads no key.
    pub async fn confirm_leader_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<(), Unconfirmed> {
        self.confirm_leader_index_within(quorum, apply)
            .await
            .map(drop)
    }

    /// [`Store::confirm_leader_within`], answering the read index of the confirmation: this
    /// replica has applied every entry up to it, and a watch subscribed before holds every change
    /// up to it once drained.
    pub async fn confirm_leader_index_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<u64, Unconfirmed> {
        let unconfirmed = |e: StoreError, late: Unconfirmed| match e {
            StoreError::NotLeader { leader } => Unconfirmed::NotLeader { leader },
            StoreError::Unavailable => late,
            StoreError::Closed => Unconfirmed::Closed,
            e => Unconfirmed::Stopped(e.to_string()),
        };
        let linearizer = self
            .leader_linearizer(tokio::time::Instant::now() + quorum)
            .await
            .map_err(|e| unconfirmed(e, Unconfirmed::QuorumLate))?;
        self.await_ready(linearizer, tokio::time::Instant::now() + apply)
            .await
            .map_err(|e| unconfirmed(e, Unconfirmed::ApplyLate))
    }

    /// Linearizable read of one key.
    pub async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        #[cfg(feature = "test-util")]
        Pause::hold(&self.get_pause, key).await;
        let got = self.linearize().await?.get(key);
        #[cfg(feature = "test-util")]
        Pause::hold(&self.got_pause, key).await;
        got
    }

    /// Linearizable list of up to `limit` (capped at [`MAX_LIST`]; 0 returns nothing) keys under
    /// `prefix`, after `start_after`.
    pub async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Vec<(Key, Versioned)>, StoreError> {
        let rows = self.linearize().await?.list(prefix, start_after, limit);
        #[cfg(feature = "test-util")]
        Pause::hold(&self.list_pause, prefix).await;
        rows
    }

    /// [`Store::list`], which also ends before the row whose key and value would bring its rows' over
    /// `max_bytes` (capped at [`MAX_LIST_BYTES`]), but never before its first row, so that a reader
    /// always goes on. It loads one row past its end at most, and says whether there is one: a `limit`
    /// of 0 gives no rows, and `more` when there are any.
    pub async fn list_within(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Listed, StoreError> {
        let read = self.linearize().await?;
        let rows = read.list_within(prefix, start_after, limit, max_bytes);
        #[cfg(feature = "test-util")]
        Pause::hold(&self.list_pause, prefix).await;
        rows
    }

    /// Every key, as of one moment.
    pub async fn export(&self) -> Result<Vec<(Key, Versioned)>, StoreError> {
        self.linearize().await?.export()
    }

    /// Linearizable read of every key under each of `prefixes` (in the order given, each in key
    /// order), all from one view of the state, with the index of the last log entry applied in
    /// that view (`None` before the first). The view reflects every entry up to that index and
    /// none after it, so a watch subscribed before this read misses nothing by ignoring the
    /// events whose revision is at or below it. Unbounded: for prefixes whose whole content is
    /// wanted in memory anyway.
    pub async fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> Result<(Rows, Option<u64>), StoreError> {
        self.linearize().await?.read_prefixes(prefixes)
    }

    /// Linearizable read of `set`'s keys and of every key under each of its prefixes, all from one
    /// view of the state, with the index of the last log entry applied in it. Bounded while it
    /// reads ([`MAX_SET_ROWS`] under each prefix, [`MAX_SET_BYTES`] in all): it stops at the first
    /// row over a bound, and the answer is then [`StoreError::SetTooLarge`], never a part.
    pub async fn read_set(&self, set: &ReadSet) -> Result<SetRead, StoreError> {
        self.linearize().await?.read_set(set)
    }

    /// **Not linearizable.** Every key under each of `prefixes` as *this replica* has applied it,
    /// from one view, with the index of the last entry applied in that view, without asking the
    /// leader. What [`Store::read_prefixes`] reads, minus the guarantee.
    ///
    /// For the per-node index on a member that is not the leader (it carries the applied index as
    /// the revision of what it serves, and its own staleness bound), for API reads that the
    /// client asked to be local (they return the revision), and for the peer transport's member
    /// list, which authorizes calls between members as [`Store::local_get`] does (a member removed
    /// since still looks like one until this replica applies the removal): the uses the design
    /// allows. Never to
    /// answer a call that needs the current state: use [`Store::read_prefixes`], or a read index
    /// ([`Store::linearized`]). A test fails if it is called from a file not named in its list;
    /// the change that adds a caller adds its file there by name.
    ///
    /// What it can return: the state after every entry this replica applied up to
    /// [`LocalView::applied_index`], and after none later; behind the cluster by any amount,
    /// never ahead of what it committed, and never a revision above that index. The applied index
    /// only goes forward, a snapshot install included. Refused once Raft has stopped on this
    /// replica by a fault ([`Store::fatal`]): its state would no longer move.
    ///
    /// It does a blocking read of the local database: call it from a blocking context, not on a
    /// task that must not stall.
    pub fn local_view(&self, prefixes: &[Prefix]) -> Result<LocalView, StoreError> {
        let (rows, applied_index) = self.serving_sm()?.list_applied(prefixes)?;
        Ok(LocalView {
            rows,
            applied_index,
        })
    }

    /// **Not linearizable.** One page of [`Store::local_view`]: up to `limit` (capped at
    /// [`MAX_LIST`]; 0 returns nothing) keys under `prefix` after `start_after`, as *this replica*
    /// has applied them, from one view, with the index of the last entry applied in that view.
    /// What [`Store::list`] reads, minus the guarantee.
    ///
    /// For API reads served from a member's copy (#144 8d: semi-stale while the member follows
    /// the leader closely, or after a read index of the leader, or once it has applied a position
    /// the client names, [`Store::wait_applied`]), which bring their own bound on the staleness.
    /// The same rules as [`Store::local_view`]: never to answer a call that needs the current
    /// state, and a test fails if it is called from a file not named in its list.
    ///
    /// It does a blocking read of the local database: call it from a blocking context.
    pub fn local_list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<LocalView, StoreError> {
        let (rows, applied_index) =
            self.serving_sm()?
                .list_applied_page(prefix, start_after, limit.min(MAX_LIST))?;
        Ok(LocalView {
            rows,
            applied_index,
        })
    }

    /// Waits until this replica has applied every entry up to `index`, at most until `deadline`:
    /// a member's copy then holds every write up to that position (a client's `min_revision`,
    /// #144 8d), and a local read made after it ([`Store::local_list`], [`Store::local_get`]) is
    /// at least that new. Reads nothing. [`StoreError::Unavailable`] at the deadline (a replica
    /// cut off, too far behind, or a position not committed yet); [`StoreError::Closed`] once
    /// the store stops, a Raft error if Raft stopped by a fault.
    pub async fn wait_applied(
        &self,
        index: u64,
        deadline: tokio::time::Instant,
    ) -> Result<(), StoreError> {
        self.check_open()?;
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        self.raft
            .wait(Some(wait))
            .applied_index_at_least(Some(index), "applied up to the position asked")
            .await
            .map(drop)
            .map_err(|e| match e {
                openraft::metrics::WaitError::Timeout(..) => StoreError::Unavailable,
                e @ openraft::metrics::WaitError::ShuttingDown => self.stopped(&e),
            })
    }

    /// Raft stopped under a call: [`StoreError::Closed`] after our own stop, a Raft error for a
    /// fault.
    pub fn stopped(&self, e: &dyn std::fmt::Display) -> StoreError {
        self.check_open()
            .err()
            .unwrap_or_else(|| StoreError::Raft(e.to_string()))
    }

    /// Subscribes to changes under `prefix`, as they are applied on *this* replica. To watch
    /// without missing events: subscribe, then list, then ignore events at or below the listed
    /// revisions (or, with [`Store::read_prefixes`], at or below the index it gives).
    ///
    /// A change is in the watch's queue before its writer's `put`, `delete` or `transact`
    /// returns. The changes of one entry (a transaction's) come together, one group per entry
    /// ([`Watch`]).
    pub fn watch(&self, prefix: Prefix) -> Watch {
        self.watch_any(vec![prefix])
    }

    /// [`Store::watch`] for the changes under any of `prefixes`, in the order they are applied.
    pub fn watch_any(&self, prefixes: Vec<Prefix>) -> Watch {
        // After shutdown there is nothing to watch: hand out a watch that reports `Closed`.
        let (tx, rx) = broadcast::channel(1);
        let rx = match self.sm() {
            Ok(sm) => sm.subscribe(),
            Err(_) => {
                let _ = tx.send(sm::Signal::Closed);
                rx
            }
        };
        Watch {
            rx,
            prefixes,
            pending: Default::default(),
        }
    }

    /// **Not linearizable.** `key` as *this replica* has applied it, without asking the leader.
    ///
    /// For the peer transport only, which must not wait for Raft and runs on followers, where
    /// [`Store::get`] fails: authorizing Raft RPCs from peers, and the peer protocol number it
    /// takes from the stored cluster level, and the standby's start-up check of its own numbers
    /// against it (both through `torngat_peer::stored_level`: the level never lowers inside one
    /// cluster, so a stale value maps to the same number or a lower one, never a higher one); and
    /// the API's check of the administrator's key on a controller that does not lead, made only
    /// for a request it then sends to the leader (who checks the key again, current), answers that
    /// no leader is known, or answers with this server's version (`KeyCache::held_here` in
    /// `crates/apiserver/src/admin_keys.rs`, chosen by `key_check` in its `auth.rs`). Never to
    /// answer anything else of the API, an agent, or anything that decides from the value as if
    /// it were current: use [`Store::get`]. A test fails if it is called from any file not named in its
    /// list; a change that adds a caller adds its file there by name.
    ///
    /// What it can return: the value after every entry this replica applied up to
    /// [`LocalRead::applied_index`], and after none later. That can be behind the cluster by any
    /// amount (a lagging or cut-off replica, or one that is no longer a member); it is never ahead
    /// of what the cluster committed. The applied index only goes forward, including when a
    /// snapshot is installed (which moves it by many entries at once).
    ///
    /// So the staleness has a direction. A member that was removed still looks like a member on a
    /// replica that has not yet applied its removal, and a record that was created, or a
    /// membership change made, since is not seen. A caller that authorizes must therefore treat an
    /// absent record, and `applied_index() == None` (nothing applied yet), as a refusal, and must
    /// not read a present record as proof that its holder is still allowed.
    ///
    /// Refused once Raft has stopped on this replica by a fault ([`Store::fatal`]).
    ///
    /// It does a blocking point read of the local database: call it from a blocking context, not
    /// on a task that must not stall.
    pub fn local_get(&self, key: &Key) -> Result<LocalRead, StoreError> {
        let (value, applied_index) = self.serving_sm()?.get_applied(key)?;
        Ok(LocalRead {
            value,
            applied_index,
        })
    }

    /// Every key in this replica's state machine, without a linearizable read: whatever this
    /// replica has applied so far. For simulation checkers; not part of the production API.
    #[cfg(feature = "test-util")]
    pub fn local_dump(&self) -> std::io::Result<Vec<(Key, Versioned)>> {
        self.sm().map_err(std::io::Error::other)?.dump()
    }

    /// Stops the replica. Returns once Raft has stopped and the log and database locks are
    /// released, so the directory can be reopened immediately, provided every other clone of
    /// this `Store` has finished its calls (a read in flight keeps the database open until it
    /// returns). The store answers [`StoreError::Closed`] afterwards.
    ///
    /// It waits in two steps, each with its own error (`TimedOut`): [`RELEASE_TIMEOUT`] for
    /// every holder of the log and the database to let go ("still in use": a holder that did not
    /// end, a fault or a disk that stalls its writes), then [`CLOSE_TIMEOUT`] for their close
    /// ("did not finish closing": a slow or stalled disk). A later call waits again for what had
    /// not completed. Raft's own stop, before these waits, is not bounded: a disk suspended in the
    /// middle of one of Raft's storage calls holds it (issue 160); `torngatd`'s stop limit bounds
    /// the daemon's stop as a whole.
    pub async fn shutdown(&self) -> Result<(), StoreError> {
        let mut released = self.released.lock().await;
        // A call that waited for the lock finds the store marked as stopping already.
        let stopped = self.stop_raft().await;
        // Only now: entries applied while Raft was stopping must reach watchers first.
        if let Ok(sm) = self.sm() {
            sm.close();
        }
        let local = self
            .sm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // When it is the last handle, its drop closes the database (a sync a slow disk makes
        // long): away from this task, so that the waits below time the close too.
        if let Some(local) = local {
            let close = tokio::task::spawn_blocking(move || drop(local));
            // Not waited for here (the waits below are); a panic in the close is only logged.
            tokio::spawn(async move {
                if let Err(e) = close.await {
                    tracing::error!(error = %e, "closing the store's database failed");
                }
            });
        }
        if let Some(r) = released.as_mut() {
            let late = if !completed_within(&mut r.held, self.release_timeout).await {
                "log or database still in use after shutdown: a holder did not end (a fault, or \
                 a disk that stalls its writes)"
            } else if !completed_within(&mut r.closed, self.close_timeout).await {
                "log or database did not finish closing after shutdown: the disk is slow or \
                 stalled (nothing holds them any more)"
            } else {
                *released = None;
                return stopped;
            };
            stopped?;
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                late,
            )));
        }
        stopped
    }
}

/// Who leads, as a replica sees it now, without asking anyone: what [`Store::id`],
/// [`Store::known_leader`] and [`Store::believes_leader`] give. Implemented by the store and by
/// the serving program's handle (`crates/seam`), so that code shared by both
/// (`torngat_members::leader`) takes either.
pub trait Leadership: Send + Sync + 'static {
    /// This replica's id.
    fn id(&self) -> NodeId;
    /// The leader this replica knows now ([`Store::known_leader`]).
    fn known_leader(&self) -> Option<NodeId>;
    /// Whether this replica takes itself for the leader now ([`Store::believes_leader`]).
    fn believes_leader(&self) -> bool {
        self.known_leader() == Some(self.id())
    }
}

impl Leadership for Store {
    fn id(&self) -> NodeId {
        Store::id(self)
    }
    fn known_leader(&self) -> Option<NodeId> {
        Store::known_leader(self)
    }
}

/// The store's linearizable reads and conditional writes, as [`Store`] gives them: implemented by
/// the store (the controller program's own calls) and by the serving program's handle
/// (`crates/seam`, each call checked against its lists). Code shared by the controller program
/// and the serving program takes `&impl Kv`, so that each side calls it with its own.
pub trait Kv: Leadership + Clone {
    /// [`Store::get`].
    fn get(&self, key: &Key) -> impl Future<Output = Result<Option<Versioned>, StoreError>> + Send;
    /// [`Store::list`].
    fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> impl Future<Output = Result<Rows, StoreError>> + Send;
    /// [`Store::read_prefixes`].
    fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> impl Future<Output = Result<(Rows, Option<u64>), StoreError>> + Send;
    /// [`Store::put`].
    fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
    /// [`Store::delete`].
    fn delete(
        &self,
        key: Key,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
    /// [`Store::transact`].
    fn transact(&self, txn: Transaction) -> impl Future<Output = Result<u64, StoreError>> + Send;
    /// [`Store::confirm_leader`].
    fn confirm_leader(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}

impl Kv for Store {
    fn get(&self, key: &Key) -> impl Future<Output = Result<Option<Versioned>, StoreError>> + Send {
        Store::get(self, key)
    }
    fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> impl Future<Output = Result<Rows, StoreError>> + Send {
        Store::list(self, prefix, start_after, limit)
    }
    fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> impl Future<Output = Result<(Rows, Option<u64>), StoreError>> + Send {
        Store::read_prefixes(self, prefixes)
    }
    fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Store::put(self, key, value, precondition)
    }
    fn delete(
        &self,
        key: Key,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Store::delete(self, key, precondition)
    }
    fn transact(&self, txn: Transaction) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Store::transact(self, txn)
    }
    fn confirm_leader(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        Store::confirm_leader(self)
    }
}

/// Raft's effective membership on one replica ([`Store::membership`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub voters: std::collections::BTreeSet<NodeId>,
    pub learners: std::collections::BTreeSet<NodeId>,
    /// What conditions a change made from it.
    pub id: MembershipId,
}

/// Names one effective membership of Raft (the log id of its entry), for a change conditioned on
/// it ([`Store::change_voters_if`]). Opaque: Raft's log ids stay inside the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembershipId(Option<LogIdOf<TypeConfig>>);

/// Why [`Store::confirm_leader_within`] did not confirm this replica as the leader.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unconfirmed {
    /// Definite: another replica leads, or none is known.
    #[error("not the leader (leader: {leader:?})")]
    NotLeader { leader: Option<NodeId> },
    /// Definite: Raft has stopped on this replica by a fatal error, not by [`Store::shutdown`].
    #[error("raft stopped: {0}")]
    Stopped(String),
    /// Definite: [`Store::shutdown`] was called (our own stop).
    #[error("store closed")]
    Closed,
    /// No answer in time: a quorum did not acknowledge, or Raft found too few replicas answering
    /// (a cut-off or overloaded leader).
    #[error("no quorum acknowledgement in time")]
    QuorumLate,
    /// Confirmed, but what was committed before was not applied here in time (a slow store).
    #[error("committed entries not applied in time")]
    ApplyLate,
}

impl Unconfirmed {
    /// Whether this replica is known not to lead (rather than only late to confirm it).
    pub fn is_definite(&self) -> bool {
        matches!(
            self,
            Self::NotLeader { .. } | Self::Stopped(_) | Self::Closed
        )
    }
}

/// What [`Store::local_get`] read: possibly stale, see there.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalRead {
    value: Option<Versioned>,
    applied_index: Option<u64>,
}

impl LocalRead {
    /// The value, as of [`LocalRead::applied_index`]: possibly stale.
    pub fn into_stale_value(self) -> Option<Versioned> {
        self.value
    }

    /// Index of the last log entry this replica had applied when it read (`None` before the
    /// first). The value reflects every write up to it and none after.
    pub fn applied_index(&self) -> Option<u64> {
        self.applied_index
    }
}

/// Shows whether a value is present and how long it is, never the value: stored values can be
/// secret, and this may end up in a log.
impl std::fmt::Debug for LocalRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRead")
            .field("value_present", &self.value.is_some())
            .field("value_len", &self.value.as_ref().map(|v| v.value.len()))
            .field("applied_index", &self.applied_index)
            .finish()
    }
}

/// One lead of one replica ([`Store::lead_token`]): openraft's committed leader id, a term and
/// the replica's id. Opaque: only compared, and handed back to pin a write to the lead
/// ([`Store::transact_in`]). Two tokens are equal only for the same lead; a lead lost and won
/// again by the same replica has another one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeadToken(openraft::alias::CommittedLeaderIdOf<TypeConfig>);

impl LeadToken {
    /// Its two parts, the term and the replica's Raft id: the whole of it (openraft's
    /// `leader_id_adv`, whose committed leader id is the leader id), for the seam's socket
    /// (#144 S2-5d-3).
    pub fn parts(&self) -> (u64, NodeId) {
        (self.0.term, self.0.node_id)
    }

    /// The token of `term` and `node` ([`LeadToken::parts`]). A token made from parts is no
    /// capability: it only pins a write ([`Store::transact_in`]), which is refused (`NotLeader`)
    /// unless it is the replica's committed leader id, that is, the real lead: a lead from parts is
    /// never more than [`Store::lead_token`] gives.
    pub fn from_parts(term: u64, node: NodeId) -> Self {
        Self(openraft::impls::leader_id_adv::LeaderId {
            term,
            node_id: node,
        })
    }
}

/// Shows the term and the replica: neither is secret.
impl std::fmt::Debug for LeadToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LeadToken({})", self.0)
    }
}

/// What a replica must have applied before it answers a read as of the moment the leader gave
/// it ([`Store::read_index`]), which [`Store::linearized`] waits for on the replica that reads.
///
/// It is what openraft's `Linearizer` keeps of the leader's confirmation: the log id of the
/// leader's first entry in its term (its no-op) and its commit log id when the read was
/// confirmed. The replica that reads rebuilds the `Linearizer` from both and waits for the larger
/// (openraft 0.10.1, `Linearizer::new` and `try_await_ready`). It names log positions only.
///
/// One index serves one read: it is neither `Copy` nor `Clone`, and [`Store::linearized`] takes
/// it by value. A read made later with an old index could miss writes acknowledged since. That
/// stops reuse inside one process only: the type stays serializable, so an encoded index can be
/// decoded again as many times as anyone likes.
///
/// Encoded with serde for the peer service (a later change), which carries it from the leader to
/// the member. Rules for that crossing, which this type cannot enforce:
/// - the call is bound to the cluster uid, and an index is accepted only from the leader in this
///   replica's own membership, authenticated and authorized as such;
/// - one index per read, asked after the read began, in the answer to that one request: never
///   cached or reused, and never shared by reads of which one began after it was asked (the node
///   index's catch-up on a member that does not lead is one read, which answers the calls queued
///   before its index was asked: a softening, for the owner's approval, see the entry on reads
///   under **store** in `docs/SECURITY-NOTES.md`);
/// - the member, not the leader, sets the deadline of its wait.
///
/// An index from anyone else is a stale read waiting to happen: a forged or replayed low index is
/// "ready" at once and the read misses every write after it. A forged high one only makes the
/// read wait and answer [`StoreError::Unavailable`].
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadIndex {
    noop: LogIdOf<TypeConfig>,
    committed: Option<LogIdOf<TypeConfig>>,
}

impl ReadIndex {
    /// The log index the reading replica waits for: the larger of the two.
    pub fn index(&self) -> u64 {
        self.committed.map_or(self.noop, |c| c.max(self.noop)).index
    }

    /// Whether a leader could have given it: its commit log id can be of an earlier leader than
    /// its no-op (nothing of its own term committed yet), never of a later one. openraft asserts
    /// on the other form in debug builds; one that comes from elsewhere is refused instead.
    fn check(&self) -> Result<(), StoreError> {
        match self.committed {
            Some(c) if c.committed_leader_id() > self.noop.committed_leader_id() => Err(
                StoreError::Raft("read index refused: committed after another leader".into()),
            ),
            _ => Ok(()),
        }
    }
}

/// One read of a replica that has applied a read index ([`Store::linearized`]): it holds every
/// write acknowledged before the read began. Each read takes it by value: a later read needs a
/// read index of its own (the replica may since have fallen behind writes acknowledged after
/// this one).
#[must_use]
pub struct Linearized {
    sm: sm::StateMachine,
}

impl std::fmt::Debug for Linearized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Linearized").finish_non_exhaustive()
    }
}

impl Linearized {
    /// One key.
    pub fn get(self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        Ok(self.sm.get(key)?)
    }

    /// Up to `limit` (capped at [`MAX_LIST`]; 0 returns nothing) keys under `prefix`, after
    /// `start_after`.
    pub fn list(
        self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        Ok(self.sm.list(prefix, start_after, limit.min(MAX_LIST))?)
    }

    /// As [`Store::list_within`].
    pub fn list_within(
        self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Listed, StoreError> {
        let bounds = (limit.min(MAX_LIST), max_bytes.min(MAX_LIST_BYTES));
        Ok(self.sm.list_within(prefix, start_after, bounds)?)
    }

    /// Every key, from one view.
    pub fn export(self) -> Result<Rows, StoreError> {
        Ok(self.sm.dump()?)
    }

    /// Every key under each of `prefixes`, from one view, with the index applied in it (see
    /// [`Store::read_prefixes`]).
    pub fn read_prefixes(self, prefixes: &[Prefix]) -> Result<(Rows, Option<u64>), StoreError> {
        Ok(self.sm.list_applied(prefixes)?)
    }

    /// `set`, from one view, within its bounds (see [`Store::read_set`]).
    pub fn read_set(self, set: &ReadSet) -> Result<SetRead, StoreError> {
        self.sm.read_set(set, || {})
    }
}

/// What [`Store::local_view`] read: possibly stale, see there.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalView {
    rows: Rows,
    applied_index: Option<u64>,
}

impl LocalView {
    /// The rows, as of [`LocalView::applied_index`]: possibly stale.
    pub fn into_stale_rows(self) -> Rows {
        self.rows
    }

    /// Index of the last log entry this replica had applied in the view it read (`None` before
    /// the first): the rows reflect every write up to it and none after, and no row's revision is
    /// above it.
    pub fn applied_index(&self) -> Option<u64> {
        self.applied_index
    }
}

/// Shows how many rows and the applied index, never a key or a value: stored values can be
/// secret, and this may end up in a log.
impl std::fmt::Debug for LocalView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalView")
            .field("rows", &self.rows.len())
            .field("applied_index", &self.applied_index)
            .finish()
    }
}

/// A stream of changes under a prefix.
///
/// The changes of one log entry come as one group (a `put` or a `delete` is a group of one, a
/// transaction a group of every key it changed), at one revision, in key order: whole with
/// [`Watch::next_group`], one by one with [`Watch::next`] and [`Watch::try_next`]. A lag, a reset
/// or the close is reported between groups, never inside one: the rest of a group already begun
/// is delivered first.
pub struct Watch {
    rx: broadcast::Receiver<sm::Signal>,
    prefixes: Vec<Prefix>,
    /// The rest of the group that [`Watch::next`] took a change of: under the prefixes, in key
    /// order.
    pending: std::collections::VecDeque<Event>,
}

/// Shows the prefixes and how many changes are held back, never a change: a value may be secret.
impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch")
            .field("prefixes", &self.prefixes)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl Watch {
    /// Next change under the prefix. Returns [`StoreError::WatchLagged`] if events were dropped
    /// (this watcher was too slow, or the replica installed a snapshot); the caller must re-list.
    /// Returns [`StoreError::Closed`] once the store shuts down.
    pub async fn next(&mut self) -> Result<Event, StoreError> {
        if self.pending.is_empty() {
            self.pending = self.next_group().await?.into();
        }
        self.take_pending()
    }

    /// Every change of the next log entry that changed something under the prefixes (never an
    /// empty group): one revision, in key order. After [`Watch::next`] took part of a group, the
    /// rest of it. Errors as [`Watch::next`].
    pub async fn next_group(&mut self) -> Result<Vec<Event>, StoreError> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending).into());
        }
        loop {
            let signal = self.rx.recv().await;
            if let Some(r) = self.filter(signal) {
                return r;
            }
        }
    }

    /// [`Watch::next`] if one is already queued, without waiting: `None` once the queue is
    /// empty.
    pub fn try_next(&mut self) -> Option<Result<Event, StoreError>> {
        while self.pending.is_empty() {
            let r = match self.rx.try_recv() {
                Err(broadcast::error::TryRecvError::Empty) => return None,
                Ok(s) => Ok(s),
                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                    Err(broadcast::error::RecvError::Lagged(n))
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    Err(broadcast::error::RecvError::Closed)
                }
            };
            match self.filter(r) {
                Some(Ok(group)) => self.pending = group.into(),
                Some(Err(e)) => return Some(Err(e)),
                None => {}
            }
        }
        Some(self.take_pending())
    }

    /// [`Watch::next_group`] if one is already queued, without waiting: `None` once the queue is
    /// empty. A group is given whole, also the rest of one that [`Watch::next`] began.
    pub fn try_next_group(&mut self) -> Option<Result<Vec<Event>, StoreError>> {
        if self.pending.is_empty() {
            let first = match self.try_next()? {
                Ok(e) => e,
                Err(e) => return Some(Err(e)),
            };
            self.pending.push_front(first);
        }
        Some(Ok(std::mem::take(&mut self.pending).into()))
    }

    /// The first change of the group in hand.
    fn take_pending(&mut self) -> Result<Event, StoreError> {
        self.pending
            .pop_front()
            .ok_or_else(|| StoreError::Raft("an empty group of changes".into()))
    }

    /// What a signal is to this watch: `None` for changes under none of its prefixes.
    fn filter(
        &self,
        signal: Result<sm::Signal, broadcast::error::RecvError>,
    ) -> Option<Result<Vec<Event>, StoreError>> {
        match signal {
            Ok(sm::Signal::Changes(group)) => {
                let mine: Vec<Event> = group
                    .iter()
                    .filter(|e| self.prefixes.iter().any(|p| e.key.has_prefix(p)))
                    .cloned()
                    .collect();
                (!mine.is_empty()).then_some(Ok(mine))
            }
            Ok(sm::Signal::Reset) | Err(broadcast::error::RecvError::Lagged(_)) => {
                Some(Err(StoreError::WatchLagged))
            }
            Ok(sm::Signal::Closed) | Err(broadcast::error::RecvError::Closed) => {
                Some(Err(StoreError::Closed))
            }
        }
    }
}

/// A write's error from openraft as the store reports it; anything but a refusal to route goes to
/// `raft_err` ([`Store::raft_err`]).
///
/// Only `ClientWriteError::ForwardToLeader` is [`StoreError::NotLeader`], a definite "nothing
/// written": openraft 0.10.2 answers it only before the write's entry is appended
/// (`RaftCore::write_entries` and `ensure_writable_leader_handler`, `src/core/raft_core.rs`:
/// "This proposal was rejected before its entry was appended", `src/errors/mod.rs`).
/// `ClientWriteError::LogEntryDiscarded` carries a `ForwardToLeader` too, but its entry was
/// appended and then discarded on a leader change, and "may have committed or may still commit
/// through another leader" (`discard_client_responders_upto`, `run_truncate_log`): it must keep
/// going to `raft_err` ([`StoreError::Raft`], an unknown outcome). So never match with
/// `try_as_ref::<ForwardToLeader>`, which openraft implements for both variants.
fn write_err(
    e: RaftError<TypeConfig, ClientWriteError<TypeConfig>>,
    raft_err: impl FnOnce(RaftError<TypeConfig, ClientWriteError<TypeConfig>>) -> StoreError,
) -> StoreError {
    match e.api_error() {
        Some(ClientWriteError::ForwardToLeader(f)) => StoreError::NotLeader {
            leader: f.leader_id,
        },
        _ => raft_err(e),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A write refused before its entry was appended is `NotLeader` (nothing written); one whose
    /// appended entry was discarded on a leader change is not: it may still commit (`Raft`, an
    /// unknown outcome), although openraft gives it a `ForwardToLeader` too.
    #[test]
    fn only_a_write_refused_before_its_append_is_not_leader() {
        use openraft::error::ForwardToLeader;
        let forward = ForwardToLeader::<TypeConfig>::new(2, Node::default());
        let e = write_err(
            RaftError::APIError(ClientWriteError::ForwardToLeader(forward.clone())),
            StoreError::from,
        );
        assert!(
            matches!(e, StoreError::NotLeader { leader: Some(2) }),
            "{e}"
        );
        let e = write_err(
            RaftError::APIError(ClientWriteError::LogEntryDiscarded(forward)),
            StoreError::from,
        );
        assert!(matches!(e, StoreError::Raft(_)), "{e}");
    }

    /// #139: a store's directory let go is free at once, also while other copies of the
    /// descriptors are open, as a process just started by another thread has until it executes
    /// its program.
    #[test]
    fn a_directory_let_go_is_free_while_copies_of_its_descriptors_are_open() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["log/LOCK", "sm/lock"] {
            let file = dir.path().join(file);
            std::fs::create_dir(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
        }
        let held = lock(dir.path()).unwrap();
        let copies: Vec<_> = held.held.iter().map(|f| f.try_clone().unwrap()).collect();
        assert_eq!(copies.len(), 2);
        assert!(lock(dir.path()).is_err(), "held");
        drop(held);
        drop(lock(dir.path()).unwrap());
        drop(copies);
    }

    /// Pins each setting and its reason (see their documentation).
    #[test]
    fn raft_settings() {
        let c = default_config().validate().unwrap();
        assert_eq!(c.heartbeat_interval, 150);
        assert_eq!(
            (c.election_timeout_min, c.election_timeout_max),
            (600, 1200)
        );
        assert_eq!(c.install_snapshot_timeout, 10_000);
        assert_eq!(c.max_payload_entries, 16);
        assert_eq!(c.enable_pre_vote, Some(true));
        assert_eq!(c.enable_leader_restore, None, "on: openraft's default");
        // The bound an append can reach, which the peer transport's message limit must take.
        let max_entry = MAX_VALUE_LEN + key::MAX_KEY_LEN;
        assert!(c.max_payload_entries as usize * max_entry <= 17 * 1024 * 1024);
    }

    type Entry = openraft::alias::EntryOf<TypeConfig>;

    fn blank(term: u64, index: u64) -> Entry {
        Entry {
            log_id: openraft::testing::log_id::<TypeConfig>(term, 1, index),
            payload: openraft::EntryPayload::Blank,
        }
    }

    fn blanks(indexes: std::ops::Range<u64>) -> Vec<Entry> {
        indexes.map(|i| blank(1, i)).collect()
    }

    /// Appends `entries` and waits until they are on disk.
    async fn append(log: &mut WalLogStore<TypeConfig>, entries: Vec<Entry>) {
        use openraft::storage::{IOFlushed, RaftLogStorage};
        use openraft::type_config::TypeConfigExt;
        let (tx, rx) = TypeConfig::oneshot();
        log.append(entries, IOFlushed::signal(tx)).await.unwrap();
        rx.await.unwrap().unwrap();
    }

    async fn close(log: WalLogStore<TypeConfig>) {
        let released = log.released();
        drop(log);
        let _ = released.await;
    }

    /// `log`, in `dir`, holds `expected` and nothing else, now and once it is opened again.
    async fn holds(dir: &Path, mut log: WalLogStore<TypeConfig>, expected: Vec<Entry>) {
        use openraft::RaftLogReader;
        assert!(log.try_get_log_entries(..).await.unwrap() == expected);
        close(log).await;
        let mut log = open_log(dir).unwrap();
        assert!(log.try_get_log_entries(..).await.unwrap() == expected);
        close(log).await;
    }

    fn log_files(dir: &Path) -> usize {
        std::fs::read_dir(dir.join("log"))
            .unwrap()
            .filter(|f| f.as_ref().unwrap().path().extension() == Some("wal".as_ref()))
            .count()
    }

    /// More blank entries than one file of the log takes.
    const MORE_THAN_A_FILE: u64 = LOG_FILE_RECORDS as u64 + 100;

    /// A log written with one large file opens with this store's limits: the file is closed at the
    /// next write, the log goes on in files of at most [`LOG_FILE_RECORDS`], and every entry reads
    /// back, those that left the cache from their file.
    #[tokio::test]
    async fn a_log_of_one_large_file_opens_and_goes_on_in_smaller_ones() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let large = MORE_THAN_A_FILE;
        let mut log = WalLogStore::open(dir.join("log").to_str().unwrap()).unwrap();
        append(&mut log, blanks(0..large)).await;
        close(log).await;
        assert_eq!(log_files(dir), 1);

        let mut log = open_log(dir).unwrap();
        append(&mut log, blanks(large..large + 1)).await;
        assert_eq!(log_files(dir), 2);
        append(&mut log, blanks(large + 1..2 * large)).await;
        assert_eq!(log_files(dir), 3);
        holds(dir, log, blanks(0..2 * large)).await;
    }

    /// The log keeps no more in memory than [`LOG_CACHE_ENTRIES`] and [`LOG_CACHE_BYTES`], once
    /// the files of the older entries are closed.
    #[tokio::test]
    async fn the_log_keeps_to_its_limits_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open_log(dir.path()).unwrap();
        append(&mut log, blanks(0..MORE_THAN_A_FILE)).await;
        append(&mut log, vec![blank(1, MORE_THAN_A_FILE)]).await;
        let kept = log.cached_entries().await;
        assert!(kept <= LOG_CACHE_ENTRIES as u64, "{kept} small entries");

        // Entries of 1 MiB: of an address, as a text is encoded much faster than a value.
        const MIB: usize = 1 << 20;
        let large = |index| {
            let node = Node::new("x".repeat(MIB));
            let voters = vec![std::collections::BTreeSet::from([1])];
            let membership =
                openraft::Membership::new(voters, BTreeMap::from([(1, node)])).unwrap();
            Entry {
                payload: openraft::EntryPayload::Membership(membership),
                ..blank(1, index)
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let mut log = open_log(dir.path()).unwrap();
        let limit = (LOG_CACHE_BYTES / MIB) as u64;
        for i in 0..2 * limit + 2 {
            append(&mut log, vec![large(i)]).await;
        }
        let kept = log.cached_entries().await;
        assert!(kept <= limit, "{kept} entries of 1 MiB");
    }

    /// A purge past the first file deletes it, and the log opens without it.
    #[tokio::test]
    async fn a_log_opens_after_a_purge_deleted_a_file() {
        use openraft::storage::RaftLogStorage;
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (purged, end) = (LOG_FILE_RECORDS as u64 + 10, MORE_THAN_A_FILE);
        let mut log = open_log(dir).unwrap();
        append(&mut log, blanks(0..end)).await;
        assert_eq!(log_files(dir), 2);
        log.purge(blank(1, purged).log_id).await.unwrap();
        holds(dir, log, blanks(purged + 1..end)).await;
        assert_eq!(log_files(dir), 1);
        let state = open_log(dir).unwrap().get_log_state().await.unwrap();
        assert_eq!(state.last_purged_log_id, Some(blank(1, purged).log_id));
        assert_eq!(state.last_log_id, Some(blank(1, end - 1).log_id));
    }

    /// A truncation back into a closed file, then entries of a later term in the place of those
    /// dropped: the log holds the later ones, also once it is opened again.
    #[tokio::test]
    async fn a_log_opens_after_a_truncation_into_a_closed_file() {
        use openraft::storage::RaftLogStorage;
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut log = open_log(dir).unwrap();
        append(&mut log, blanks(0..MORE_THAN_A_FILE)).await;
        assert_eq!(log_files(dir), 2);
        log.truncate_after(Some(blank(1, 99).log_id)).await.unwrap();
        let later: Vec<_> = (100..300).map(|i| blank(2, i)).collect();
        append(&mut log, later.clone()).await;
        holds(dir, log, [blanks(0..100), later].concat()).await;
    }

    /// The offline settings are the replicas' with leader restore off, and no other change.
    #[test]
    fn offline_settings() {
        let c = offline_config().validate().unwrap();
        assert_eq!(c.enable_leader_restore, Some(false));
        let c = Config {
            enable_leader_restore: None,
            ..c
        };
        // `Config` has no `PartialEq`; its `Debug` names every field.
        assert_eq!(
            format!("{c:?}"),
            format!("{:?}", default_config().validate().unwrap())
        );
    }

    /// The store's bounds and why they hold together (see their documentation): a read outlasts
    /// the leader lease (after which openraft answers a leader without a quorum at once) and an
    /// election with pre-vote, and a write waits at least as long as a read.
    #[test]
    fn store_bounds() {
        assert_eq!(READ_TIMEOUT, Duration::from_secs(5));
        assert_eq!(WRITE_TIMEOUT, Duration::from_secs(10));
        let c = default_config();
        let election_max = Duration::from_millis(c.election_timeout_max);
        assert!(READ_TIMEOUT >= 2 * (election_max + election_max));
        assert!(WRITE_TIMEOUT >= READ_TIMEOUT);
    }

    fn log_id(term: u64, index: u64) -> LogIdOf<TypeConfig> {
        LogIdOf::<TypeConfig>::new(
            openraft::impls::leader_id_adv::LeaderId { term, node_id: 1 },
            index,
        )
    }

    /// A read index waits for the larger of the leader's no-op and its commit: a commit of an
    /// earlier term counts only up to the no-op (n), one of the no-op's term past it (n + 1).
    #[test]
    fn a_read_index_waits_for_the_noop_or_the_commit_after_it() {
        let ri = |committed| ReadIndex {
            noop: log_id(3, 10),
            committed,
        };
        assert_eq!(ri(None).index(), 10);
        assert_eq!(ri(Some(log_id(2, 9))).index(), 10);
        assert_eq!(ri(Some(log_id(3, 10))).index(), 10);
        assert_eq!(ri(Some(log_id(3, 11))).index(), 11);
        for r in [ri(None), ri(Some(log_id(2, 9))), ri(Some(log_id(3, 11)))] {
            r.check().unwrap();
        }
        // A commit of a later leader than the no-op: no leader gives that.
        let e = ri(Some(log_id(4, 11))).check().unwrap_err();
        assert!(matches!(e, StoreError::Raft(_)), "{e:?}");
    }

    /// The peer service carries a read index in MessagePack, as the rest of Raft's messages: it
    /// comes back whole.
    #[test]
    fn a_read_index_survives_its_encoding() {
        for committed in [None, Some(log_id(3, 12))] {
            let ri = ReadIndex {
                noop: log_id(3, 10),
                committed,
            };
            let bytes = rmp_serde::to_vec_named(&ri).unwrap();
            assert_eq!(rmp_serde::from_slice::<ReadIndex>(&bytes).unwrap(), ri);
        }
    }

    /// A read index as the peer service sends it (`crates/peer`, protocol 1: MessagePack with
    /// names, the form of `Form::MsgpackOpenraft0_10`): `{noop: {leader_id: {term: 8, node_id: 1},
    /// index: 43}, committed: {leader_id: {term: 7, node_id: 1}, index: 42}}`, then the same with
    /// `committed: nil`. Pinned here, beside its type, whose fields the peer crate cannot set; the
    /// rest of protocol 1 is pinned in `crates/peer/src/tests/known_answers.rs` (which also reads
    /// it through the peer's codec). Added, never edited.
    #[test]
    fn a_read_index_known_answer() {
        use crate::types::tests::{hex, unhex};
        for (committed, known) in [
            (
                Some(log_id(7, 42)),
                "82a46e6f6f7082a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba9636f6d6d697474656482a96c65616465725f696482a47465726d07a76e6f64655f696401a5696e6465782a",
            ),
            (
                None,
                "82a46e6f6f7082a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba9636f6d6d6974746564c0",
            ),
        ] {
            let ri = ReadIndex {
                noop: log_id(8, 43),
                committed,
            };
            assert_eq!(hex(&rmp_serde::to_vec_named(&ri).unwrap()), known);
            assert_eq!(
                rmp_serde::from_slice::<ReadIndex>(&unhex(known)).unwrap(),
                ri
            );
        }
    }

    /// One read per index: a `ReadIndex` is neither `Clone` nor `Copy` (which needs `Clone`), so
    /// once given by value to `Store::linearized` it cannot serve another read. The probe takes
    /// its inherent constant only where its bound holds (the `does_impl` pattern), and is checked
    /// on a type that is `Clone`. Both are checked when this test compiles.
    #[test]
    fn a_read_index_cannot_be_copied_or_cloned() {
        struct Probe<T>(std::marker::PhantomData<T>);
        trait NotClone {
            const CLONE: bool = false;
        }
        impl<T> NotClone for Probe<T> {}
        impl<T: Clone> Probe<T> {
            const CLONE: bool = true;
        }
        const { assert!(Probe::<LogIdOf<TypeConfig>>::CLONE, "the probe sees Clone") };
        const { assert!(!Probe::<ReadIndex>::CLONE, "ReadIndex must not be Clone") };
    }

    #[test]
    fn a_local_view_does_not_show_its_rows() {
        let view = LocalView {
            rows: vec![(
                Key::new("compute", ["orgs", "acme"]).unwrap(),
                Versioned {
                    value: b"hunter2-secret".to_vec(),
                    revision: 3,
                },
            )],
            applied_index: Some(9),
        };
        let shown = format!("{view:#?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("acme"),
            "{shown}"
        );
        assert_eq!(
            format!("{view:?}"),
            "LocalView { rows: 1, applied_index: Some(9) }"
        );
    }

    #[test]
    fn a_local_read_does_not_show_its_value() {
        let read = LocalRead {
            value: Some(Versioned {
                value: b"hunter2-secret".to_vec(),
                revision: 3,
            }),
            applied_index: Some(9),
        };
        assert_eq!(
            format!("{read:?}"),
            "LocalRead { value_present: true, value_len: Some(14), applied_index: Some(9) }"
        );
        let pretty = format!("{read:#?}");
        assert!(!pretty.contains("hunter2"), "{pretty}");
        let none = LocalRead {
            value: None,
            applied_index: None,
        };
        assert_eq!(
            format!("{none:?}"),
            "LocalRead { value_present: false, value_len: None, applied_index: None }"
        );
    }
}

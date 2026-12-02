//! Replicated key-value store for the Torngat control plane.
//!
//! Desired state and durable status live here, replicated by Raft ([openraft]) across 1, 3 or 5
//! voters. The log is a write-ahead log, the state machine a fjall database; both fsync before a
//! write is acknowledged. Every write carries a [`Precondition`] so callers get optimistic
//! concurrency (etags are derived from revisions). Liveness, metrics and other soft state must not
//! be written here.

#![forbid(unsafe_code)]

pub mod cluster;
pub mod key;
pub mod nonet;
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

use openraft::error::{ClientWriteError, RaftError};
use openraft::{Config, RaftNetworkFactory, ReadPolicy};
use openraft_log_wal::WalLogStore;
use tokio::sync::{broadcast, oneshot};

pub use cluster::ClusterUid;
pub use key::{Key, KeyError, Prefix};
pub use sm::Event;
pub use types::{
    Command, MAX_VALUE_LEN, Node, NodeId, Precondition, Raft, Response, TypeConfig, Versioned,
};

/// Keys with their values, in key order.
pub type Rows = Vec<(Key, Versioned)>;

/// Maximum number of keys returned by one [`Store::list`] call.
pub const MAX_LIST: usize = 1000;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("value larger than {MAX_VALUE_LEN} bytes")]
    ValueTooLarge,
    #[error("precondition failed (current revision: {current:?})")]
    PreconditionFailed { current: Option<u64> },
    #[error("not the leader (leader: {leader:?})")]
    NotLeader { leader: Option<NodeId> },
    #[error("watch fell behind; re-list and watch again")]
    WatchLagged,
    /// Shut down, or shutting down: [`Store::shutdown`] was called. Raft stopping for any other
    /// reason (a panic, a storage error) is [`StoreError::Raft`].
    #[error("store closed")]
    Closed,
    #[error("raft: {0}")]
    Raft(String),
    #[error("storage: {0}")]
    Io(#[from] std::io::Error),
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
/// limit on the encoded form, not on this bound.
const MAX_PAYLOAD_ENTRIES: u64 = 16;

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

/// How long [`Store::shutdown`] waits for the log and the database to be released.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(30);

/// Signals that the log and the database of a stopped replica are released.
struct Released {
    sm: Option<oneshot::Receiver<()>>,
    log: Option<oneshot::Receiver<()>>,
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
    /// Reads and writes asked of this store (all its clones), for tests.
    #[cfg(feature = "test-util")]
    ops: Arc<OpCounts>,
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

impl Store {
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
        // Both stores must open the same directory: refuse paths that are not valid UTF-8 rather
        // than letting a lossy conversion point the log somewhere else.
        let log_dir = dir.join("log");
        let log_dir = log_dir.to_str().ok_or_else(|| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "data directory path is not valid UTF-8",
            ))
        })?;
        let log = WalLogStore::<TypeConfig>::open(log_dir)?;
        let sm = sm::StateMachine::open(dir.join("sm"))?;
        let released = Released {
            sm: Some(sm.released()),
            log: Some(log.released()),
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
            #[cfg(feature = "test-util")]
            ops: Arc::default(),
        })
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

    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Whether this replica takes itself for the leader now, from its Raft metrics, without
    /// asking anyone: `false` is certain (it knows another leader, or none), `true` is not proof
    /// (a partitioned leader keeps believing it until it hears otherwise). For a cheap check
    /// between [`Store::confirm_leader`] calls.
    pub fn believes_leader(&self) -> bool {
        use openraft::async_runtime::WatchReceiver;
        self.raft.metrics().borrow_watched().current_leader == Some(self.id)
    }

    /// This replica's last log index, last applied index and last snapshot's index (0 for
    /// none), from its Raft metrics: for diagnostics only (measurements in debug logs); nothing may decide behaviour from it.
    pub fn progress(&self) -> (u64, u64, u64) {
        use openraft::async_runtime::WatchReceiver;
        let m = self.raft.metrics();
        let m = m.borrow_watched();
        let index = |l: Option<&openraft::alias::LogIdOf<TypeConfig>>| l.map_or(0, |l| l.index);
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

    /// Creates a new cluster whose voters are `members`. Call once, on one node.
    pub async fn initialize(&self, members: BTreeMap<NodeId, Node>) -> Result<(), StoreError> {
        self.check_open()?;
        self.raft
            .initialize(members)
            .await
            .map_err(|e| self.raft_err(e))
    }

    /// Reads (linearizable `get`, `list`, `export`, `read_prefixes`) and writes (`put`,
    /// `delete`, refused ones included) asked of this store and its clones so far. Tests only.
    #[cfg(feature = "test-util")]
    pub fn op_counts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::SeqCst;
        (self.ops.reads.load(SeqCst), self.ops.writes.load(SeqCst))
    }

    async fn write(&self, cmd: Command) -> Result<u64, StoreError> {
        self.check_open()?;
        #[cfg(feature = "test-util")]
        self.ops
            .writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let res = self
            .raft
            .client_write(cmd)
            .await
            .map_err(|e| match e.api_error() {
                Some(ClientWriteError::ForwardToLeader(f)) => StoreError::NotLeader {
                    leader: f.leader_id,
                },
                _ => self.raft_err(e),
            })?;
        match res.data {
            Response::Applied { revision } => Ok(revision),
            Response::PreconditionFailed { current } => {
                Err(StoreError::PreconditionFailed { current })
            }
            Response::None => Err(StoreError::Raft("unexpected empty response".into())),
        }
    }

    /// Writes `value` under `key` if `precondition` holds. Returns the new revision.
    pub async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        if value.len() > MAX_VALUE_LEN {
            return Err(StoreError::ValueTooLarge);
        }
        self.write(Command::Put {
            key,
            value,
            precondition,
        })
        .await
    }

    /// Deletes `key` if `precondition` holds. Deleting a missing key with
    /// [`Precondition::None`] succeeds.
    pub async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        self.write(Command::Delete { key, precondition }).await
    }

    /// Waits until this node may serve a linearizable read (it is the leader and has applied
    /// everything committed before the read began).
    async fn linearize(&self) -> Result<(), StoreError> {
        self.check_open()?;
        #[cfg(feature = "test-util")]
        self.ops
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.confirm_leader().await
    }

    /// Confirms that this replica is the leader (ReadIndex: a quorum acknowledges it, the same
    /// check as a linearizable read) and waits until it has applied every entry committed before
    /// the call, so that a watcher draining its queue afterwards holds them all. Reads no key:
    /// not counted as a read by [`Store::op_counts`].
    pub async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let read = self
            .raft
            .ensure_linearizable(ReadPolicy::ReadIndex)
            .await
            .map_err(|e| match e.api_error() {
                Some(openraft::error::LinearizableReadError::ForwardToLeader(f)) => {
                    StoreError::NotLeader {
                        leader: f.leader_id,
                    }
                }
                _ => self.raft_err(e),
            })?;
        let _ = read;
        Ok(())
    }

    /// [`Store::confirm_leader`] with a bound on each of its two steps, telling a definite answer
    /// from a late one: a quorum's acknowledgement within `quorum`, then this replica's apply of
    /// what was committed before within `apply`. Reads no key.
    pub async fn confirm_leader_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<(), Unconfirmed> {
        if self.check_open().is_err() {
            return Err(Unconfirmed::Closed);
        }
        let linearizer =
            tokio::time::timeout(quorum, self.raft.get_read_linearizer(ReadPolicy::ReadIndex))
                .await
                .map_err(|_| Unconfirmed::QuorumLate)?
                .map_err(|e| match e.api_error() {
                    Some(openraft::error::LinearizableReadError::ForwardToLeader(f)) => {
                        Unconfirmed::NotLeader {
                            leader: f.leader_id,
                        }
                    }
                    // Not enough of the cluster answered: no answer, not a negative one.
                    Some(openraft::error::LinearizableReadError::QuorumNotEnough(_)) => {
                        Unconfirmed::QuorumLate
                    }
                    _ => self.unconfirmed_stop(e),
                })?;
        match linearizer.try_await_ready(&self.raft, Some(apply)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(Unconfirmed::ApplyLate),
            Err(e) => Err(self.unconfirmed_stop(e)),
        }
    }

    /// Raft stopped under [`Store::confirm_leader_within`]: [`Unconfirmed::Closed`] for our own
    /// [`Store::shutdown`], [`Unconfirmed::Stopped`] otherwise (a fault).
    fn unconfirmed_stop(&self, e: impl std::fmt::Display) -> Unconfirmed {
        if self.stopping.load(Ordering::SeqCst) {
            Unconfirmed::Closed
        } else {
            Unconfirmed::Stopped(e.to_string())
        }
    }

    /// Linearizable read of one key.
    pub async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        self.linearize().await?;
        Ok(self.sm()?.get(key)?)
    }

    /// Linearizable list of up to `limit` (capped at [`MAX_LIST`]; 0 returns nothing) keys under
    /// `prefix`, after `start_after`.
    pub async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Vec<(Key, Versioned)>, StoreError> {
        self.linearize().await?;
        Ok(self.sm()?.list(prefix, start_after, limit.min(MAX_LIST))?)
    }

    /// Every key, as of one moment.
    pub async fn export(&self) -> Result<Vec<(Key, Versioned)>, StoreError> {
        self.linearize().await?;
        Ok(self.sm()?.dump()?)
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
        self.linearize().await?;
        Ok(self.sm()?.list_applied(prefixes)?)
    }

    /// Subscribes to changes under `prefix`, as they are applied on *this* replica. To watch
    /// without missing events: subscribe, then list, then ignore events at or below the listed
    /// revisions (or, with [`Store::read_prefixes`], at or below the index it gives).
    ///
    /// A change is in the watch's queue before its writer's `put` or `delete` returns.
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
        Watch { rx, prefixes }
    }

    /// **Not linearizable.** `key` as *this replica* has applied it, without asking the leader.
    ///
    /// For one use only: authorizing Raft RPCs from peers (the peer transport), which must not
    /// wait for Raft and runs on followers, where [`Store::get`] fails. Never to answer the API, an
    /// agent, or anything that decides from the value as if it were current: use [`Store::get`].
    /// No caller exists yet; a test fails if it is called from any file not named in its list, and
    /// the change that adds the peer transport adds that file there by name.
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
    /// It does a blocking point read of the local database: call it from a blocking context, not
    /// on a task that must not stall.
    pub fn local_get(&self, key: &Key) -> Result<LocalRead, StoreError> {
        let (value, applied_index) = self.sm()?.get_applied(key)?;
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
    pub async fn shutdown(&self) -> Result<(), StoreError> {
        self.stopping.store(true, Ordering::SeqCst);
        let mut released = self.released.lock().await;
        let stopped = self
            .raft
            .shutdown()
            .await
            .map_err(|e| StoreError::Raft(e.to_string()));
        // Only now: entries applied while Raft was stopping must reach watchers first.
        if let Ok(sm) = self.sm() {
            sm.close();
        }
        drop(
            self.sm
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        if let Some(r) = released.as_mut() {
            // A receiver completes (with an error) once its sender is dropped with the last
            // handle, which is the signal. The deadline is wall time: under a paused or
            // accelerated test clock a tokio timeout would expire early.
            let deadline = Instant::now() + RELEASE_TIMEOUT;
            loop {
                let wait = async {
                    if let Some(rx) = r.sm.as_mut() {
                        let _ = rx.await;
                        r.sm = None;
                    }
                    if let Some(rx) = r.log.as_mut() {
                        let _ = rx.await;
                        r.log = None;
                    }
                };
                if tokio::time::timeout(Duration::from_millis(100), wait)
                    .await
                    .is_ok()
                {
                    *released = None;
                    break;
                }
                if Instant::now() >= deadline {
                    stopped?;
                    return Err(StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "log or database still in use after shutdown",
                    )));
                }
            }
        }
        stopped
    }
}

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

/// A stream of changes under a prefix.
#[derive(Debug)]
pub struct Watch {
    rx: broadcast::Receiver<sm::Signal>,
    prefixes: Vec<Prefix>,
}

impl Watch {
    /// Next change under the prefix. Returns [`StoreError::WatchLagged`] if events were dropped
    /// (this watcher was too slow, or the replica installed a snapshot); the caller must re-list.
    /// Returns [`StoreError::Closed`] once the store shuts down.
    pub async fn next(&mut self) -> Result<Event, StoreError> {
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
        loop {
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
            if let Some(r) = self.filter(r) {
                return Some(r);
            }
        }
    }

    /// What a signal is to this watch: `None` for a change under none of its prefixes.
    fn filter(
        &self,
        signal: Result<sm::Signal, broadcast::error::RecvError>,
    ) -> Option<Result<Event, StoreError>> {
        match signal {
            Ok(sm::Signal::Change(e)) if self.prefixes.iter().any(|p| e.key.has_prefix(p)) => {
                Some(Ok(e))
            }
            Ok(sm::Signal::Change(_)) => None,
            Ok(sm::Signal::Reset) | Err(broadcast::error::RecvError::Lagged(_)) => {
                Some(Err(StoreError::WatchLagged))
            }
            Ok(sm::Signal::Closed) | Err(broadcast::error::RecvError::Closed) => {
                Some(Err(StoreError::Closed))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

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
        // The bound an append can reach, which the peer transport's message limit must take.
        let max_entry = MAX_VALUE_LEN + key::MAX_KEY_LEN;
        assert!(c.max_payload_entries as usize * max_entry <= 17 * 1024 * 1024);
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

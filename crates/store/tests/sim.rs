//! Seeded simulation of the replicated store under faults.
//!
//! Each seed builds a 3- or 5-voter cluster on a paused-time runtime, drives it with concurrent
//! clients (compare-and-swap counters and blind writes; reads on the leader, and on any replica,
//! learners included, behind the leader's read index; views of a replica's local state; and, from
//! a client of their own beside each, transactions: tickets redeemed once, accounts whose total
//! is kept, writes guarded by a key they do not write, transactions bound to fail) while a
//! nemesis partitions, isolates, crashes and restarts nodes, stalls a replica's disk and injects
//! message loss and delay, and a membership nemesis adds learners, promotes, demotes, removes and
//! replaces members and moves leadership; then it stops every node, forces a copy of one voter
//! to run alone as the recovery after the loss of a majority will ([`recover_one`], invariants on
//! [`check_recovered`]), starts the originals again, heals and checks the invariants listed on
//! [`check`] and [`check_membership`]. Upstream Raft is fuzzed elsewhere; this exercises our
//! integration: preconditions, revisions, state machine, snapshots, watches, restarts, read
//! indexes, the store's bounded waits, and membership changes as the controllers will make them.
//!
//! Environment: `TORNGAT_SIM_SEEDS=N` runs seeds `0..N` (default 8), `TORNGAT_SIM_SEED=x` runs
//! one seed, `TORNGAT_SIM_THREADS=n` caps how many seeds run in parallel (default: one per CPU),
//! and `TORNGAT_SIM_DETERMINISM=1` additionally runs the first selected seed twice and prints how
//! much of the schedule and history repeated. See docs/TESTING.md.
//!
//! Reproducibility: a seed fixes the cluster size, every client's plan, the nemesis schedule and
//! the fault decisions. It does not fix interleavings: the clock is tied to wall time (see
//! [`clock_driver`]) and fsyncs take real time, so a run replays its schedule, not its history.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::{copy_dir, current_leader, files, members, open_unregistered, stopped_before_purge};
use openraft::alias::LogIdOf;
use openraft::async_runtime::WatchReceiver;
use openraft::error::ClientWriteError;
use openraft::{ChangeMembers, Config, SnapshotPolicy};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use torngat_store::nonet::NoNetwork;
use torngat_store::testnet::{SplitMix64, TestNet};
use torngat_store::{
    Condition, Key, Node, NodeId, OfflineError, Operation, Precondition, Prefix, Store, StoreError,
    Summary, Transaction, TypeConfig, Versioned, force_single_voter, summary,
};

/// Virtual time a client waits for a write or read before calling the outcome unknown.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
/// The store's own bounds on its reads and writes in the simulation (`READ_TIMEOUT` and
/// `WRITE_TIMEOUT` in production), within [`CLIENT_TIMEOUT`] so that the store's `Unavailable`
/// is what clients meet, and scaled to the simulation's election timeouts as production's are to
/// its own.
const STORE_READ_TIMEOUT: Duration = Duration::from_millis(1000);
const STORE_WRITE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Virtual time to wait for all replicas to apply the final write once the cluster is healed.
const CONVERGE_TIMEOUT: Duration = Duration::from_secs(60);
/// Virtual time added to the clock per tick, and the real time one tick takes.
const TICK: Duration = Duration::from_millis(5);
const TICK_REAL: Duration = Duration::from_micros(500);
const COUNTERS: usize = 3;
const BLIND_KEYS: usize = 6;
const CLIENT_OPS: usize = 80;
const NEMESIS_STEPS: usize = 24;
/// Node ids above the voters, never used before, that the membership nemesis may add.
const SPARES: u64 = 3;
const MEMBERSHIP_STEPS: usize = 10;
/// Virtual time the membership nemesis waits for a change before calling its outcome unknown.
const MEMBERSHIP_TIMEOUT: Duration = Duration::from_secs(3);
/// Steps of each transaction client.
const TXN_OPS: usize = 40;
/// Accounts made together by one transaction, and the balance each starts with: their sum is
/// kept by every transfer.
const ACCOUNTS: usize = 3;
const START_BALANCE: u64 = 100;
/// Keys that guarded writes are conditioned on, and that clients rewrite, delete and create
/// again.
const GUARDS: usize = 2;
/// A seed for each transaction client's streams, from its plain client's seed: no draw of the
/// seed's master stream is taken, so every other schedule stays what it was.
const TXN_STREAM: u64 = 0x7A11;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

macro_rules! ensure {
    ($seed:expr, $cond:expr, $($arg:tt)+) => {
        if !$cond {
            panic!("sim seed {}: invariant violated: {}", $seed, format!($($arg)+));
        }
    };
}

fn key(name: &str) -> Key {
    Key::new("sim", [name]).unwrap()
}

fn counter_name(i: usize) -> String {
    format!("ctr-{i}")
}

fn blind_name(i: usize) -> String {
    format!("blind-{i}")
}

fn is_counter(name: &str) -> bool {
    name.starts_with("ctr-")
}

/// Counter values are decimal text.
fn parse_ctr(value: &[u8]) -> u64 {
    std::str::from_utf8(value)
        .expect("counter value is text")
        .parse()
        .expect("counter value is a number")
}

fn sim_config() -> Config {
    Config {
        cluster_name: "sim".into(),
        heartbeat_interval: 50,
        election_timeout_min: 200,
        election_timeout_max: 400,
        snapshot_policy: SnapshotPolicy::LogsSinceLast(20),
        max_in_snapshot_log_to_keep: 0,
        replication_lag_threshold: 30,
        ..Default::default()
    }
}

/// [`sim_config`] with the production values that matter for how replicas behave toward each
/// other, taken from the store's `default_config`: pre-vote and the entries per append. The
/// timing stays the simulation's own.
fn production_config() -> Config {
    let production = torngat_store::default_config();
    Config {
        enable_pre_vote: production.enable_pre_vote,
        max_payload_entries: production.max_payload_entries,
        ..sim_config()
    }
}

// ---------------------------------------------------------------- history

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Outcome {
    /// Acknowledged at this revision.
    Acked(u64),
    /// Definitely not applied (precondition failed, or refused by a non-leader).
    Failed,
    /// May or may not have been applied (timeout, Raft error, shutdown).
    Unknown,
}

#[derive(Debug, Clone)]
struct Write {
    key: String,
    /// The node the write was asked of.
    node: NodeId,
    /// The value written; `None` is a delete. Counter increments write the new count.
    value: Option<Vec<u8>>,
    /// Logical clock readings just before the call and just after it returned.
    invoke: u64,
    done: u64,
    outcome: Outcome,
    /// For an operation of a transaction, its index in [`History::txns`]: all the operations of
    /// one transaction share its outcome and its revision.
    txn: Option<usize>,
}

/// A condition of a transaction, on a key named apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cond {
    Exists,
    Absent,
    Revision(u64),
}

/// A transaction asked of a node ([`Client::transact`]); each operation is also a [`Write`].
#[derive(Debug, Clone)]
struct Txn {
    what: &'static str,
    conds: Vec<(String, Cond)>,
    /// Key and value written; `None` is a delete.
    ops: Vec<(String, Option<Vec<u8>>)>,
    outcome: Outcome,
}

impl Txn {
    /// Whether it wrote `value` (`None`: deleted) under `key`.
    fn has(&self, key: &str, value: Option<&[u8]>) -> bool {
        self.ops
            .iter()
            .any(|(k, v)| k == key && v.as_deref() == value)
    }
}

#[derive(Debug, Clone)]
struct Read {
    key: String,
    /// The node that read: the leader, or the member behind a read index.
    node: NodeId,
    /// For a read behind a read index, the node that gave the index.
    leader: Option<NodeId>,
    /// What the node that read was when the read began.
    role: Role,
    invoke: u64,
    done: u64,
    /// Revision and value the linearizable read returned (`None`: key absent).
    seen: Option<(u64, Vec<u8>)>,
}

/// What a replica's local view showed ([`Store::local_view`]).
#[derive(Debug, Clone)]
struct Local {
    replica: NodeId,
    /// What the replica was when the view was taken, and the logical clock then.
    role: Role,
    at: u64,
    applied: Option<u64>,
    /// Key, revision and value of every row.
    rows: Vec<(String, u64, Vec<u8>)>,
}

#[derive(Debug, Default)]
struct History {
    writes: Vec<Write>,
    /// Linearizable reads: on the leader, and on any replica behind a read index.
    reads: Vec<Read>,
    /// In the order taken, which on each replica is the order of its applied state.
    locals: Vec<Local>,
    /// Membership changes, in the order made (one at a time).
    changes: Vec<Change>,
    /// Transactions, in the order they returned.
    txns: Vec<Txn>,
}

/// What a node is in the latest committed membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Voter,
    Learner,
    /// Removed, or a spare not added (yet).
    Outside,
}

/// A Raft membership: its voter sets (two during a joint change) and every node (voters and
/// learners).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Members {
    voters: Vec<BTreeSet<NodeId>>,
    nodes: BTreeSet<NodeId>,
}

impl Members {
    fn of(m: &openraft::Membership<NodeId, Node>) -> Self {
        Self {
            voters: m.get_joint_config().clone(),
            nodes: m.nodes().map(|(id, _)| *id).collect(),
        }
    }

    fn uniform(voters: &[NodeId]) -> Self {
        let set: BTreeSet<NodeId> = voters.iter().copied().collect();
        Self {
            voters: vec![set.clone()],
            nodes: set,
        }
    }

    fn all_voters(&self) -> BTreeSet<NodeId> {
        self.voters.iter().flatten().copied().collect()
    }

    fn learners(&self) -> BTreeSet<NodeId> {
        &self.nodes - &self.all_voters()
    }

    /// This membership with `voters` as its only voter set; voters that leave stay as learners
    /// if `retain`, and leave the membership otherwise (openraft's `retain`).
    fn with_voters(&self, voters: &BTreeSet<NodeId>, retain: bool) -> Self {
        let nodes = if retain {
            self.nodes.clone()
        } else {
            &self.nodes - &(&self.all_voters() - voters)
        };
        Self {
            voters: vec![voters.clone()],
            nodes: &nodes | voters,
        }
    }
}

/// A membership change the nemesis asked of the leader (`change_membership_if`, conditioned on
/// the membership it was planned from).
#[derive(Debug, Clone)]
struct Change {
    what: String,
    /// The membership it was planned from (its precondition), and the one it asks for.
    base: Members,
    target: Members,
    /// Logical clock reading once it returned.
    done: u64,
    /// Acknowledged (at the log index of its last entry), definitely not made (refused before
    /// anything was appended), or unknown.
    outcome: Outcome,
    /// The membership the leader answered with, for an acknowledged change.
    result: Option<Members>,
}

/// A change a replica's watcher saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ev {
    revision: u64,
    key: String,
    value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    /// The changes of one log entry ([`torngat_store::Watch::next_group`]): one revision, in key
    /// order; a `put` or a `delete` makes a group of one.
    Group(Vec<Ev>),
    /// The stream restarted: lagged, snapshot installed, or the replica restarted.
    Reset,
}

// ---------------------------------------------------------------- cluster

struct Sim {
    /// The voters the cluster starts with.
    voters: Vec<NodeId>,
    net: TestNet,
    /// Every node started so far (`None` while it restarts): members, nodes removed from the
    /// membership (they keep running, refused by the others), and spares not added (yet).
    nodes: Mutex<BTreeMap<NodeId, Option<Store>>>,
    /// A directory per voter and per spare.
    dirs: BTreeMap<NodeId, TempDir>,
    logs: BTreeMap<NodeId, Arc<Mutex<Vec<Item>>>>,
    watchers: Mutex<Vec<JoinHandle<()>>>,
    hist: Mutex<History>,
    /// Logical clock ordering invocations and completions across clients.
    clock: AtomicU64,
    schedule: Mutex<Vec<String>>,
    /// How many faults of each kind the nemesis made, by the role of their target.
    faults: Mutex<BTreeMap<String, usize>>,
    /// The Raft settings of every replica.
    config: fn() -> Config,
}

impl Sim {
    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::SeqCst)
    }

    fn store(&self, id: NodeId) -> Option<Store> {
        lock(&self.nodes).get(&id).cloned().flatten()
    }

    fn live(&self) -> Vec<Store> {
        lock(&self.nodes).values().flatten().cloned().collect()
    }

    /// Every node started so far, up or not.
    fn started(&self) -> Vec<NodeId> {
        lock(&self.nodes).keys().copied().collect()
    }

    /// The latest committed membership any live node knows (by its log id): what the nemeses
    /// aim at, and the members at the end. Not the latest effective one: a node can keep an
    /// uncommitted membership entry that the cluster dropped, if that entry added it and no
    /// member talks to it any more.
    fn membership(&self) -> Members {
        self.live()
            .iter()
            .map(|s| {
                let metrics = s.raft().metrics();
                metrics.borrow_watched().committed_membership_config.clone()
            })
            .max_by(|a, b| a.log_id().cmp(b.log_id()))
            .map(|m| Members::of(m.membership()))
            .unwrap_or_default()
    }

    /// The voters of [`Self::membership`] (both sets of a joint membership).
    fn voters_now(&self) -> Vec<NodeId> {
        self.membership().all_voters().into_iter().collect()
    }

    /// Started nodes that are not voters now: learners, removed nodes, spares not added.
    fn non_voters_now(&self) -> Vec<NodeId> {
        let voters = self.membership().all_voters();
        self.started()
            .into_iter()
            .filter(|id| !voters.contains(id))
            .collect()
    }

    fn role(&self, id: NodeId) -> Role {
        let m = self.membership();
        if m.all_voters().contains(&id) {
            Role::Voter
        } else if m.nodes.contains(&id) {
            Role::Learner
        } else {
            Role::Outside
        }
    }

    fn count_fault(&self, what: &str) {
        *lock(&self.faults).entry(what.to_owned()).or_default() += 1;
    }

    /// The live members of [`Self::membership`]: a removed node may still name a leader it
    /// knew, so only members are asked who leads.
    fn member_stores(&self) -> Vec<Store> {
        let members = self.membership().nodes;
        self.live()
            .into_iter()
            .filter(|s| members.contains(&s.id()))
            .collect()
    }

    async fn leader(&self) -> Option<NodeId> {
        let live = self.member_stores();
        current_leader(&live.iter().collect::<Vec<_>>(), None).await
    }

    /// Waits (up to 15 s of real time) for a leader among the members, asking again who the
    /// members are each time (right after `initialize`, a node may not show its membership yet).
    async fn wait_leader(&self) -> NodeId {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(l) = self.leader().await {
                return l;
            }
            assert!(Instant::now() < deadline, "no leader elected");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A view of node `id`'s local state ([`Store::local_view`]), as the node index will take
    /// one on a member. `None` if the node is down or refuses.
    fn view(&self, id: NodeId) -> Option<Local> {
        let view = self
            .store(id)?
            .local_view(&[Prefix::new("sim", []).unwrap()])
            .ok()?;
        let applied = view.applied_index();
        let rows = view
            .into_stale_rows()
            .into_iter()
            .map(|(k, v)| {
                let name = k.as_str().strip_prefix("sim/").unwrap().to_owned();
                (name, v.revision, v.value)
            })
            .collect();
        Some(Local {
            replica: id,
            role: self.role(id),
            at: self.tick(),
            applied,
            rows,
        })
    }

    /// Opens replica `id` in its directory, starts its watcher and makes it reachable.
    async fn start_node(&self, id: NodeId) {
        let store = open_unregistered(&self.net, self.dirs[&id].path(), id, (self.config)())
            .await
            .with_timeouts(STORE_READ_TIMEOUT, STORE_WRITE_TIMEOUT);
        // Subscribe before the node is reachable so no applied entry can be missed.
        let mut watch = store.watch(Prefix::new("sim", []).unwrap());
        let log = self.logs[&id].clone();
        lock(&log).push(Item::Reset);
        let handle = tokio::spawn(async move {
            loop {
                let item = match watch.next_group().await {
                    Ok(g) => Item::Group(
                        g.into_iter()
                            .map(|e| Ev {
                                revision: e.revision,
                                key: e.key.as_str().strip_prefix("sim/").unwrap().to_owned(),
                                value: e.value.map(|v| v.as_ref().clone()),
                            })
                            .collect(),
                    ),
                    Err(StoreError::WatchLagged) => Item::Reset,
                    Err(StoreError::Closed) => break,
                    Err(e) => panic!("watch: {e}"),
                };
                lock(&log).push(item);
            }
        });
        lock(&self.watchers).push(handle);
        self.net.register(id, store.raft().clone());
        lock(&self.nodes).insert(id, Some(store));
    }

    /// Graceful stop, pause, restart from the same directory.
    async fn crash_restart(&self, id: NodeId, down: Duration) {
        let Some(old) = lock(&self.nodes).insert(id, None).flatten() else {
            return;
        };
        self.net.unregister(id);
        old.shutdown().await.unwrap();
        tokio::time::sleep(down).await;
        self.start_node(id).await;
    }

    fn note(&self, line: String) {
        lock(&self.schedule).push(line);
    }

    /// A read on `member`, as a member that is not the leader serves one: the read index is
    /// asked of `leader` over the simulated network (cuts, losses and delays apply), then the
    /// member waits until it has applied it and reads. Recorded and checked as a leader's read
    /// is, if it succeeds.
    async fn read_behind_index(
        &self,
        member: &Store,
        leader: &Store,
        name: &str,
    ) -> Result<Option<(u64, Vec<u8>)>, StoreError> {
        let role = self.role(member.id());
        let invoke = self.tick();
        let deadline = tokio::time::Instant::now() + CLIENT_TIMEOUT;
        let read = async {
            let index = self
                .net
                .call(member.id(), leader.id(), leader.read_index())
                .await
                .map_err(|_| StoreError::Unavailable)??;
            member.linearized(index, deadline).await?.get(&key(name))
        };
        let v = tokio::time::timeout_at(deadline, read)
            .await
            .map_err(|_| StoreError::Unavailable)??;
        let seen = v.map(|v| (v.revision, v.value));
        let done = self.tick();
        lock(&self.hist).reads.push(Read {
            key: name.to_owned(),
            node: member.id(),
            leader: Some(leader.id()),
            role,
            invoke,
            done,
            seen: seen.clone(),
        });
        Ok(seen)
    }
}

/// The effective membership of `s` (possibly not committed yet) and its log id.
fn membership_of(s: &Store) -> (Option<LogIdOf<TypeConfig>>, Members) {
    let metrics = s.raft().metrics();
    let stored = metrics.borrow_watched().membership_config.clone();
    (*stored.log_id(), Members::of(stored.membership()))
}

/// Drives the paused clock at a fixed rate against real time.
///
/// Plain auto-advance is useless here: whenever the runtime idles waiting for a log fsync (done
/// by a thread tokio does not know about), the clock jumps to the next timer, so election
/// timeouts fire before any fsync returns and the cluster livelocks in elections. A blocking
/// task in flight inhibits auto-advance, so each tick waits in one and then advances the clock
/// by [`TICK`] by hand: virtual time runs a few times faster than real time, and an fsync costs
/// a realistic number of virtual milliseconds. The price is that virtual time now depends on
/// wall time, so task interleavings (and with them histories) are not reproducible.
async fn clock_driver(stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        tokio::task::spawn_blocking(|| std::thread::sleep(TICK_REAL))
            .await
            .unwrap();
        tokio::time::advance(TICK).await;
    }
}

// ---------------------------------------------------------------- clients

struct Client {
    id: u64,
    /// Routing and backoff choices; they depend on outcomes, so they get their own stream.
    rng: SplitMix64,
    /// What to do next. Never consumed by outcome-dependent code, so a seed fixes it.
    plan: SplitMix64,
    /// Reads and views on nodes that are not voters: extra operations, from a stream of their
    /// own, so that `plan` and `rng` aim at voters as they did before membership changes.
    extra: SplitMix64,
    sim: Arc<Sim>,
    hint: NodeId,
    /// Operation intents, hashed to measure reproducibility.
    intents: Vec<String>,
}

impl Client {
    fn new(id: u64, seed: u64, sim: Arc<Sim>) -> Self {
        let mut rng = SplitMix64::new(seed);
        let hint = sim.voters[rng.below(sim.voters.len() as u64) as usize];
        Self {
            id,
            rng,
            plan: SplitMix64::new(seed ^ 0x5EED),
            extra: SplitMix64::new(seed ^ 0xE87A),
            sim,
            hint,
            intents: Vec::new(),
        }
    }

    /// Any voter of the moment.
    fn random_node(&mut self) -> NodeId {
        let ids = self.sim.voters_now();
        ids[self.rng.below(ids.len() as u64) as usize]
    }

    /// Follows a leader hint, or tries anywhere when there is none.
    fn reroute(&mut self, leader: Option<NodeId>) {
        self.hint = leader.unwrap_or_else(|| self.random_node());
    }

    /// The node to try: usually the believed leader, sometimes any node. `None` if it is down.
    fn target(&mut self) -> Option<Store> {
        let node = if self.rng.below(10) == 0 {
            self.random_node()
        } else {
            self.hint
        };
        let store = self.sim.store(node);
        if store.is_none() {
            self.reroute(None);
        }
        store
    }

    async fn backoff(&mut self) {
        let ms = 10 + self.rng.below(50);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    /// One write attempt (a delete if `value` is `None`). `None` if the chosen node is down and
    /// nothing was sent. Failed attempts are recorded too.
    async fn write(
        &mut self,
        name: &str,
        value: Option<Vec<u8>>,
        precondition: Precondition,
    ) -> Option<Outcome> {
        let store = self.target()?;
        let invoke = self.sim.tick();
        let call = async {
            match &value {
                Some(v) => store.put(key(name), v.clone(), precondition).await,
                None => store.delete(key(name), precondition).await,
            }
        };
        let result = tokio::time::timeout(CLIENT_TIMEOUT, call).await;
        let done = self.sim.tick();
        let outcome = match result {
            Ok(Ok(rev)) => Outcome::Acked(rev),
            Ok(Err(StoreError::PreconditionFailed { .. })) => Outcome::Failed,
            // A ForwardToLeader error is returned before anything is appended.
            Ok(Err(StoreError::NotLeader { leader })) => {
                self.reroute(leader);
                Outcome::Failed
            }
            Ok(Err(StoreError::ValueTooLarge)) => unreachable!("sim values are small"),
            Ok(Err(_)) | Err(_) => {
                self.reroute(None);
                Outcome::Unknown
            }
        };
        lock(&self.sim.hist).writes.push(Write {
            key: name.to_owned(),
            node: store.id(),
            value,
            invoke,
            done,
            outcome,
            txn: None,
        });
        Some(outcome)
    }

    /// One transaction attempt. `None` if the chosen node is down and nothing was sent. Recorded
    /// whatever its outcome, with each operation as a write.
    async fn transact(
        &mut self,
        what: &'static str,
        conds: Vec<(String, Cond)>,
        ops: Vec<(String, Option<Vec<u8>>)>,
    ) -> Option<Outcome> {
        let store = self.target()?;
        let t = Transaction::new(
            conds
                .iter()
                .map(|(name, c)| {
                    let key = key(name);
                    match c {
                        Cond::Exists => Condition::Exists { key },
                        Cond::Absent => Condition::Absent { key },
                        Cond::Revision(revision) => Condition::Revision {
                            key,
                            revision: *revision,
                        },
                    }
                })
                .collect(),
            ops.iter()
                .map(|(name, value)| match value {
                    Some(v) => Operation::Put {
                        key: key(name),
                        value: v.clone(),
                    },
                    None => Operation::Delete { key: key(name) },
                })
                .collect(),
        );
        let invoke = self.sim.tick();
        let result = tokio::time::timeout(CLIENT_TIMEOUT, store.transact(t)).await;
        let done = self.sim.tick();
        let outcome = match result {
            Ok(Ok(rev)) => Outcome::Acked(rev),
            Ok(Err(StoreError::ConditionFailed { .. })) => Outcome::Failed,
            Ok(Err(StoreError::NotLeader { leader })) => {
                self.reroute(leader);
                Outcome::Failed
            }
            Ok(Err(e @ (StoreError::InvalidTransaction(_) | StoreError::TransactionTooLarge))) => {
                unreachable!("sim transactions keep the rules: {e}")
            }
            Ok(Err(_)) | Err(_) => {
                self.reroute(None);
                Outcome::Unknown
            }
        };
        let mut hist = lock(&self.sim.hist);
        let txn = Some(hist.txns.len());
        for (name, value) in &ops {
            hist.writes.push(Write {
                key: name.clone(),
                node: store.id(),
                value: value.clone(),
                invoke,
                done,
                outcome,
                txn,
            });
        }
        hist.txns.push(Txn {
            what,
            conds,
            ops,
            outcome,
        });
        Some(outcome)
    }

    /// Linearizable read, recorded: on the believed leader, or a third of the time on any
    /// replica behind the leader's read index. `None` if it did not succeed.
    async fn read(&mut self, name: &str) -> Option<Option<(u64, Vec<u8>)>> {
        if self.rng.below(3) == 0 {
            return self.member_read(name).await;
        }
        let store = self.target()?;
        let invoke = self.sim.tick();
        match tokio::time::timeout(CLIENT_TIMEOUT, store.get(&key(name))).await {
            Ok(Ok(v)) => {
                let seen = v.map(|v| (v.revision, v.value));
                lock(&self.sim.hist).reads.push(Read {
                    key: name.to_owned(),
                    node: store.id(),
                    leader: None,
                    role: Role::Voter,
                    invoke,
                    done: self.sim.tick(),
                    seen: seen.clone(),
                });
                Some(seen)
            }
            Ok(Err(StoreError::NotLeader { leader })) => {
                self.reroute(leader);
                None
            }
            _ => {
                self.reroute(None);
                None
            }
        }
    }

    /// A read on any replica, as a member that is not the leader serves one: the read index is
    /// asked of the believed leader over the simulated network (cuts, losses and delays apply),
    /// then the replica waits until it has applied it and reads. Recorded and checked as a
    /// leader's read is. `None` if it did not succeed.
    async fn member_read(&mut self, name: &str) -> Option<Option<(u64, Vec<u8>)>> {
        let member_id = self.random_node();
        let member = self.sim.store(member_id)?;
        let leader = self.target()?;
        match self.sim.read_behind_index(&member, &leader, name).await {
            Ok(seen) => Some(seen),
            Err(StoreError::NotLeader { leader }) => {
                self.reroute(leader);
                None
            }
            Err(_) => {
                self.reroute(None);
                None
            }
        }
    }

    /// The extra operations of one step, on a node that is not a voter (if there is one): a
    /// third of the time a read behind the believed leader's read index, a quarter of the time
    /// a view. They change neither `plan` nor `rng`, nor where the client goes next.
    async fn extra(&mut self) {
        let (read, view, k, x, y) = (
            self.extra.below(3) == 0,
            self.extra.below(4) == 0,
            self.extra.below((COUNTERS + BLIND_KEYS) as u64) as usize,
            self.extra.next_u64(),
            self.extra.next_u64(),
        );
        let others = self.sim.non_voters_now();
        if others.is_empty() {
            return;
        }
        let pick = |x: u64| others[(x % others.len() as u64) as usize];
        if read
            && let (Some(member), Some(leader)) =
                (self.sim.store(pick(x)), self.sim.store(self.hint))
        {
            let name = if k < COUNTERS {
                counter_name(k)
            } else {
                blind_name(k - COUNTERS)
            };
            let _ = self.sim.read_behind_index(&member, &leader, &name).await;
        }
        if view && let Some(local) = self.sim.view(pick(y)) {
            lock(&self.sim.hist).locals.push(local);
        }
    }

    /// Takes a view of one replica's local state, as the node index will on a member, and
    /// records it for the checker. Nothing if the replica is down or refuses.
    fn local_view(&mut self) {
        let id = self.random_node();
        // No await between the view and its record: on this runtime, the records of one replica
        // are in the order its views were taken.
        if let Some(local) = self.sim.view(id) {
            lock(&self.sim.hist).locals.push(local);
        }
    }

    /// Reads the counter and writes value+1 conditioned on the revision read. Retries until the
    /// attempt is acknowledged or unknown (a client that does not know stops, as a real one
    /// would not blindly retry an increment).
    async fn increment(&mut self, idx: usize) {
        let name = counter_name(idx);
        for _ in 0..10 {
            if let Some(seen) = self.read(&name).await {
                let (next, precondition) = match seen {
                    Some((rev, value)) => (parse_ctr(&value) + 1, Precondition::Revision(rev)),
                    None => (1, Precondition::Absent),
                };
                let value = Some(next.to_string().into_bytes());
                if let Some(Outcome::Acked(_) | Outcome::Unknown) =
                    self.write(&name, value, precondition).await
                {
                    return;
                }
            }
            self.backoff().await;
        }
    }

    async fn run(mut self) -> Vec<String> {
        for i in 0..CLIENT_OPS {
            let roll = self.plan.below(10);
            let name = blind_name(self.plan.below(BLIND_KEYS as u64) as usize);
            let ctr = self.plan.below(COUNTERS as u64) as usize;
            let think = 5 + self.plan.below(80);
            let unique = Some(format!("c{}-{i}", self.id).into_bytes());
            match roll {
                0..=4 => {
                    self.intents.push(format!("incr {ctr}"));
                    self.increment(ctr).await;
                }
                5 | 6 => {
                    self.intents.push(format!("put {name}"));
                    self.write(&name, unique, Precondition::None).await;
                }
                7 => {
                    self.intents.push(format!("create {name}"));
                    self.write(&name, unique, Precondition::Absent).await;
                }
                8 => {
                    self.intents.push(format!("delete {name}"));
                    self.write(&name, None, Precondition::None).await;
                }
                _ => {
                    self.intents.push(format!("get {name}"));
                    self.read(&name).await;
                }
            }
            if self.rng.below(4) == 0 {
                self.local_view();
            }
            self.extra().await;
            tokio::time::sleep(Duration::from_millis(think)).await;
        }
        self.intents
    }

    /// The transaction workload of a client of its own (its streams seeded apart, see
    /// [`TXN_STREAM`]), on keys no plain client writes:
    /// - tickets (the join's shape): `tkt-<client>-<step>` made with a value of its own if
    ///   absent; a redeem reads one, then in one transaction, on condition that it is still at the
    ///   revision read and that its `rdm` key is absent, deletes it and puts its value under a
    ///   new `rdm-<client>-<step>`;
    /// - accounts: one transaction makes all [`ACCOUNTS`] if all are absent (clients race, one
    ///   wins); a transfer reads two and writes both under their two revisions;
    /// - guarded writes (#181's placement): a guard `grd-<g>` that clients rewrite, delete and
    ///   make again; a guarded write reads it, then puts `plc-<client>-<step>` naming the guard,
    ///   its revision and value, on the one condition that the guard is at that revision;
    /// - doomed transactions: a condition that cannot hold (a key never written exists) among
    ///   true ones, with puts that must never be seen anywhere.
    async fn run_txns(mut self) -> Vec<String> {
        let mut tickets: Vec<String> = Vec::new();
        for i in 0..TXN_OPS {
            // Always the same draws per step, so a seed fixes the plan.
            let (roll, a, b) = (
                self.plan.below(12),
                self.plan.next_u64(),
                self.plan.next_u64(),
            );
            let think = 5 + self.plan.below(80);
            let tag = format!("{}-{i}", self.id);
            match roll {
                0 | 1 => {
                    self.intents.push("ticket".into());
                    let name = format!("tkt-{tag}");
                    let value = Some(format!("t{tag}").into_bytes());
                    if self.write(&name, value, Precondition::Absent).await != Some(Outcome::Failed)
                    {
                        tickets.push(name);
                    }
                }
                2 | 3 if tickets.is_empty() => self.intents.push("no ticket".into()),
                2 | 3 => {
                    self.intents.push("redeem".into());
                    let t = tickets[(a % tickets.len() as u64) as usize].clone();
                    match self.read(&t).await {
                        Some(Some((rev, value))) => {
                            let rdm = format!("rdm-{tag}");
                            let conds = vec![
                                (t.clone(), Cond::Revision(rev)),
                                (rdm.clone(), Cond::Absent),
                            ];
                            let ops = vec![(t.clone(), None), (rdm, Some(value))];
                            if let Some(Outcome::Acked(_)) =
                                self.transact("redeem", conds, ops).await
                            {
                                tickets.retain(|n| *n != t);
                            }
                        }
                        Some(None) => tickets.retain(|n| *n != t),
                        None => {}
                    }
                }
                4 | 5 => {
                    self.intents.push("transfer".into());
                    self.transfer(&tag, a, b).await;
                }
                6 | 7 => {
                    let name = format!("grd-{}", a % GUARDS as u64);
                    let value = Some(format!("g{tag}").into_bytes());
                    let (what, value, precondition) = match b % 3 {
                        0 => ("rewrite", value, Precondition::None),
                        1 => ("delete", None, Precondition::None),
                        _ => ("create", value, Precondition::Absent),
                    };
                    self.intents.push(format!("guard {what}"));
                    self.write(&name, value, precondition).await;
                }
                8 | 9 => {
                    self.intents.push("guarded".into());
                    let g = a % GUARDS as u64;
                    let guard = format!("grd-{g}");
                    if let Some(Some((rev, value))) = self.read(&guard).await {
                        let mut placed = format!("{g}:{rev}:").into_bytes();
                        placed.extend(value);
                        let ops = vec![(format!("plc-{tag}"), Some(placed))];
                        self.transact("guarded", vec![(guard, Cond::Revision(rev))], ops)
                            .await;
                    }
                }
                _ => {
                    self.intents.push("doomed".into());
                    let conds = vec![
                        (format!("doom-{tag}-p"), Cond::Absent),
                        ("never".to_owned(), Cond::Exists),
                        (format!("doom-{tag}-q"), Cond::Absent),
                    ];
                    let ops = ["p", "q"]
                        .map(|s| {
                            (
                                format!("doom-{tag}-{s}"),
                                Some(format!("d{tag}").into_bytes()),
                            )
                        })
                        .into();
                    self.transact("doomed", conds, ops).await;
                }
            }
            if self.rng.below(4) == 0 {
                self.local_view();
            }
            tokio::time::sleep(Duration::from_millis(think)).await;
        }
        self.intents
    }

    /// A transfer between two accounts drawn from `a` and `b`, of an amount drawn from `b`, under
    /// the revisions read; or, while the accounts are not there, the transaction that makes them
    /// all if all are absent.
    async fn transfer(&mut self, tag: &str, a: u64, b: u64) {
        let n = ACCOUNTS as u64;
        let from = account_name((a % n) as usize);
        let to = account_name(((a % n + 1 + b % (n - 1)) % n) as usize);
        let (Some(f), Some(t)) = (self.read(&from).await, self.read(&to).await) else {
            return;
        };
        let (Some((rf, vf)), Some((rt, vt))) = (f, t) else {
            let conds = (0..ACCOUNTS)
                .map(|k| (account_name(k), Cond::Absent))
                .collect();
            let ops = (0..ACCOUNTS)
                .map(|k| {
                    (
                        account_name(k),
                        Some(format!("{START_BALANCE}:{tag}").into_bytes()),
                    )
                })
                .collect();
            self.transact("accounts", conds, ops).await;
            return;
        };
        let (bf, bt) = (balance(&vf), balance(&vt));
        let amount = (1 + (b >> 8) % 10).min(bf);
        let ops = vec![
            (
                from.clone(),
                Some(format!("{}:{tag}", bf - amount).into_bytes()),
            ),
            (
                to.clone(),
                Some(format!("{}:{tag}", bt + amount).into_bytes()),
            ),
        ];
        let conds = vec![(from, Cond::Revision(rf)), (to, Cond::Revision(rt))];
        self.transact("transfer", conds, ops).await;
    }
}

fn account_name(i: usize) -> String {
    format!("acct-{i}")
}

/// An account's value is `<balance>:<tag of the transaction that wrote it>`.
fn balance(value: &[u8]) -> u64 {
    let text = std::str::from_utf8(value).expect("account value is text");
    let (b, _) = text.split_once(':').expect("account value has a tag");
    b.parse().expect("account balance is a number")
}

// ---------------------------------------------------------------- nemesis

async fn nemesis(sim: Arc<Sim>, mut rng: SplitMix64) {
    let mut cut_steps = 0;
    // Faults on nodes that are not voters: extra draws from a stream of their own, so that the
    // draws above aim at the voters exactly as they did before membership changes.
    let mut extra = SplitMix64::new(rng.clone().next_u64() ^ 0x1EA4);
    let mut restarts = Vec::new();
    for step in 0..NEMESIS_STEPS {
        let pause = 200 + rng.below(300);
        tokio::time::sleep(Duration::from_millis(pause)).await;
        // Always draw the same number of values per step so the schedule depends on the seed only.
        let (roll, a, b, c) = (
            rng.below(100),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        );
        // Aimed at the voters of the moment, as they change.
        let voters = sim.voters_now();
        let n = voters.len() as u64;
        let pick = |x: u64| voters[(x % n) as usize];
        // Cuts never last more than a few steps: a majority must be able to talk eventually.
        let roll = if cut_steps >= 4 { 35 } else { roll };
        let line = match roll {
            0..=19 => {
                let target = match sim.leader().await {
                    Some(l) if a % 2 == 0 => l,
                    _ => pick(b),
                };
                sim.net.isolate(target);
                cut_steps += 1;
                sim.count_fault("voter isolate");
                format!("{step} isolate {target}")
            }
            20..=34 => {
                let mut order = voters.clone();
                let mut r = SplitMix64::new(a);
                for i in (1..order.len()).rev() {
                    order.swap(i, r.below(i as u64 + 1) as usize);
                }
                let split = 1 + (b % (n - 1)) as usize;
                let (left, right) = order.split_at(split);
                sim.net.partition(&[left, right]);
                cut_steps += 1;
                sim.count_fault("voter partition");
                format!("{step} partition {left:?} | {right:?}")
            }
            35..=49 => {
                sim.net.heal();
                cut_steps = 0;
                format!("{step} heal")
            }
            50..=64 => {
                let target = pick(a);
                let down = Duration::from_millis(100 + b % 900);
                sim.crash_restart(target, down).await;
                sim.count_fault("voter restart");
                format!("{step} restart {target} down {}ms", down.as_millis())
            }
            65..=84 => {
                let drop = (a % 51) as u32;
                let delay = Duration::from_millis(b % 51);
                sim.net.set_faults(drop, delay, c);
                format!(
                    "{step} faults drop {drop}/1000 delay {}ms",
                    delay.as_millis()
                )
            }
            85..=92 => {
                // A replica's disk stalls: it commits but applies nothing for a while, so writes
                // it leads answer `Unavailable` at the store's bound and commit later.
                let target = pick(a);
                let stall = Duration::from_millis(200 + b % 2300);
                if let Some(s) = sim.store(target) {
                    s.stall_apply_until(tokio::time::Instant::now() + stall)
                        .unwrap();
                }
                sim.count_fault("voter stall");
                format!("{step} stall {target} {}ms", stall.as_millis())
            }
            _ => format!("{step} nothing"),
        };
        sim.note(line);

        let (roll, a, b) = (extra.below(100), extra.next_u64(), extra.next_u64());
        let others = sim.non_voters_now();
        if others.is_empty() {
            continue;
        }
        let target = others[(a % others.len() as u64) as usize];
        let what = match roll {
            0..=14 => {
                sim.net.isolate(target);
                "isolate"
            }
            15..=34 => {
                // In a task of its own, so that the voters' faults keep their pace.
                let down = Duration::from_millis(100 + b % 900);
                let sim = sim.clone();
                restarts.push(tokio::spawn(async move {
                    sim.crash_restart(target, down).await
                }));
                "restart"
            }
            35..=44 => {
                let stall = Duration::from_millis(200 + b % 2300);
                if let Some(s) = sim.store(target) {
                    s.stall_apply_until(tokio::time::Instant::now() + stall)
                        .unwrap();
                }
                "stall"
            }
            _ => continue,
        };
        let role = format!("{:?}", sim.role(target)).to_lowercase();
        sim.count_fault(&format!("{role} {what}"));
        sim.note(format!("{step} {role} {what} {target}"));
    }
    for r in restarts {
        r.await.unwrap();
    }
}

// ---------------------------------------------------------------- membership nemesis

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Add a spare node as a learner (it gets a snapshot); half the time, restart it at once,
    /// while it receives that snapshot.
    Add,
    /// Make a learner a voter.
    Promote,
    /// Replace a voter by a learner in one change (joint consensus); half the time, crash the
    /// leader while the change is in flight.
    Replace,
    /// Make a voter a learner (only above three voters).
    Demote,
    /// Remove a learner, or a voter above three voters, from the membership for good.
    Remove,
    /// Move leadership to another voter.
    Transfer,
}

/// The first steps of every seed, in this order, so that each seed makes every kind of change;
/// the later steps are drawn.
const FIRST_STEPS: [Kind; 7] = [
    Kind::Add,
    Kind::Add,
    Kind::Promote,
    Kind::Replace,
    Kind::Demote,
    Kind::Remove,
    Kind::Transfer,
];

/// A change planned from a membership.
struct Plan {
    what: String,
    edit: ChangeMembers<NodeId, Node>,
    retain: bool,
    target: Members,
}

/// What `kind` changes in `base`, a membership in which `leader` leads; `None` if it does not
/// apply (no learner to promote, three voters left, no spare left...). A joint membership is
/// first settled on its last voter set, whatever `kind` asked for.
fn plan(
    kind: Kind,
    base: &Members,
    leader: NodeId,
    (a, b): (u64, u64),
    spare: Option<NodeId>,
) -> Option<Plan> {
    let pick = |set: &BTreeSet<NodeId>, x: u64| {
        set.iter()
            .nth((x % set.len().max(1) as u64) as usize)
            .copied()
    };
    let one = |id: NodeId| BTreeSet::from([id]);
    if let [.., last] = base.voters.as_slice()
        && base.voters.len() > 1
    {
        return Some(Plan {
            what: format!("settle joint on {last:?}"),
            edit: ChangeMembers::ReplaceAllVoters(last.clone()),
            retain: false,
            target: base.with_voters(last, false),
        });
    }
    let voters = base.voters.first()?;
    let learners = base.learners();
    // Never the leader: it is moved first (see `membership_step`).
    let others = voters - &one(leader);
    let plan = match kind {
        Kind::Add => {
            let id = spare?;
            Plan {
                what: format!("add learner {id}"),
                edit: ChangeMembers::AddNodes(BTreeMap::from([(id, Node::default())])),
                retain: true,
                target: Members {
                    voters: base.voters.clone(),
                    nodes: &base.nodes | &one(id),
                },
            }
        }
        Kind::Promote => {
            let l = pick(&learners, a)?;
            Plan {
                what: format!("promote {l}"),
                edit: ChangeMembers::AddVoterIds(one(l)),
                retain: true,
                target: base.with_voters(&(voters | &one(l)), true),
            }
        }
        Kind::Replace => {
            let (l, v) = (pick(&learners, a)?, pick(&others, b)?);
            let new = &(voters - &one(v)) | &one(l);
            Plan {
                what: format!("replace {v} by {l}"),
                edit: ChangeMembers::ReplaceAllVoters(new.clone()),
                retain: false,
                target: base.with_voters(&new, false),
            }
        }
        Kind::Demote if voters.len() > 3 => {
            let v = pick(&others, a)?;
            Plan {
                what: format!("demote {v}"),
                edit: ChangeMembers::RemoveVoters(one(v)),
                retain: true,
                target: base.with_voters(&(voters - &one(v)), true),
            }
        }
        Kind::Remove => match pick(&learners, a) {
            Some(l) => Plan {
                what: format!("remove learner {l}"),
                edit: ChangeMembers::RemoveNodes(one(l)),
                retain: false,
                target: Members {
                    voters: base.voters.clone(),
                    nodes: &base.nodes - &one(l),
                },
            },
            None if voters.len() > 3 => {
                let v = pick(&others, a)?;
                Plan {
                    what: format!("remove voter {v}"),
                    edit: ChangeMembers::RemoveVoters(one(v)),
                    retain: false,
                    target: base.with_voters(&(voters - &one(v)), false),
                }
            }
            None => return None,
        },
        Kind::Demote | Kind::Transfer => return None,
    };
    Some(plan)
}

/// Changes the membership while the other nemesis and the clients run: adds spares as learners,
/// promotes, replaces, demotes and removes members, moves leadership. Every change goes to the
/// leader through `change_membership_if`, conditioned on the membership it was planned from, as
/// the controllers' reconciler will make it. A node removed by an acknowledged change is refused
/// by the others from then on ([`TestNet::remove`]) and keeps running. Ids are never reused.
async fn membership_nemesis(sim: Arc<Sim>, mut rng: SplitMix64, mut spares: Vec<NodeId>) {
    for step in 0..MEMBERSHIP_STEPS {
        let pause = 300 + rng.below(600);
        tokio::time::sleep(Duration::from_millis(pause)).await;
        // Always the same draws per step, so the kinds and draws depend on the seed only.
        let (roll, a, b) = (rng.below(5), rng.next_u64(), rng.next_u64());
        let kind = FIRST_STEPS.get(step).copied().unwrap_or(match roll {
            0 => Kind::Add,
            1 => Kind::Promote,
            2 => Kind::Replace,
            3 => Kind::Remove,
            _ => Kind::Transfer,
        });
        // A step tries again, a few times, while there is no leader to ask or its change was
        // refused outright, so that each seed makes its changes despite elections.
        for attempt in 0..5 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let (line, again) = membership_step(&sim, kind, (a, b), &mut spares).await;
            sim.note(format!("{step} membership {line}"));
            if !again {
                break;
            }
        }
    }
}

/// One attempt at a step of [`membership_nemesis`]: its line of the schedule, and whether to
/// try again (no leader to ask, leadership moved first, or the change was definitely refused).
async fn membership_step(
    sim: &Sim,
    kind: Kind,
    (a, b): (u64, u64),
    spares: &mut Vec<NodeId>,
) -> (String, bool) {
    let Some(leader_id) = sim.leader().await else {
        return (format!("{kind:?}: no leader"), true);
    };
    let Some(leader) = sim.store(leader_id) else {
        return (format!("{kind:?}: leader down"), true);
    };
    let spare = spares.first().copied();
    if kind == Kind::Add
        && let Some(id) = spare
        && !lock(&sim.nodes).contains_key(&id)
    {
        sim.start_node(id).await;
    }
    let (log_id, base) = membership_of(&leader);
    let plan = plan(kind, &base, leader_id, (a, b), spare);
    // The leader never commits its own removal (it would lead a membership it is not in until
    // it steps down): leadership moves first, and the change waits for a later step.
    let voters_after = plan
        .as_ref()
        .map_or_else(|| base.all_voters(), |p| p.target.all_voters());
    if kind == Kind::Transfer || !voters_after.contains(&leader_id) {
        let others: Vec<NodeId> = voters_after
            .into_iter()
            .filter(|v| *v != leader_id)
            .collect();
        if others.is_empty() {
            return (format!("{kind:?}: no other voter"), false);
        }
        let to = others[(a % others.len() as u64) as usize];
        let _ = leader.raft().trigger().transfer_leader(to).await;
        let line = format!("{kind:?}: transfer leader {leader_id} -> {to}");
        return (line, kind != Kind::Transfer);
    }
    let Some(Plan {
        what,
        edit,
        retain,
        target,
    }) = plan
    else {
        return (format!("{kind:?}: nothing to do in {base:?}"), false);
    };

    let crash = kind == Kind::Replace && b % 2 == 0;
    let raft = leader.raft().clone();
    let precondition = openraft::Precondition::LastMembershipLogId {
        last_membership_log_id: log_id,
    };
    let call = tokio::spawn(async move {
        tokio::time::timeout(
            MEMBERSHIP_TIMEOUT,
            raft.change_membership_if(edit, retain, [precondition]),
        )
        .await
    });
    if crash {
        tokio::time::sleep(Duration::from_millis(b % 30)).await;
        sim.crash_restart(leader_id, Duration::from_millis(100 + a % 400))
            .await;
    }
    let res = call.await.unwrap();
    let done = sim.tick();
    let why = match &res {
        Ok(Ok(_)) => String::new(),
        Ok(Err(e)) => format!(" ({e})"),
        Err(_) => " (no answer in time)".into(),
    };
    let (outcome, result) = match res {
        Ok(Ok(r)) => (
            Outcome::Acked(r.log_id.index),
            r.membership.as_ref().map(Members::of),
        ),
        // Refused before anything was appended: a refusal of the leader's, and its membership
        // has not moved. A refusal after the joint entry (the leader lost, or the second step's
        // precondition) leaves the joint entry, maybe committed: unknown.
        Ok(Err(e))
            if !crash
                && matches!(
                    e.api_error(),
                    Some(
                        ClientWriteError::ForwardToLeader(_)
                            | ClientWriteError::ChangeMembershipError(_)
                            | ClientWriteError::PreconditionFailed(_)
                    )
                )
                && membership_of(&leader).0 == log_id =>
        {
            (Outcome::Failed, None)
        }
        _ => (Outcome::Unknown, None),
    };
    if let Some(r) = &result {
        for id in base.nodes.difference(&r.nodes) {
            sim.net.remove(*id);
        }
    }
    let mut line = format!(
        "{what} on {leader_id}{}: {outcome:?}{why}",
        if crash { " (leader crashed)" } else { "" }
    );
    lock(&sim.hist).changes.push(Change {
        what,
        base,
        target,
        done,
        outcome,
        result,
    });
    if kind == Kind::Add
        && outcome != Outcome::Failed
        && let Some(id) = spare
    {
        // Never offered again: an id is used once.
        spares.remove(0);
        if matches!(outcome, Outcome::Acked(_)) && b % 2 == 0 {
            // A new learner restarts while its snapshot is on its way.
            tokio::time::sleep(Duration::from_millis(a % 100)).await;
            let down = Duration::from_millis(50 + b % 300);
            sim.crash_restart(id, down).await;
            line += &format!(", then restarted down {}ms", down.as_millis());
        }
    }
    (line, outcome == Outcome::Failed)
}

// ---------------------------------------------------------------- run + report

/// What a run leaves behind for the determinism measurement and the recovery count.
#[derive(Debug, Default, Clone)]
struct Report {
    recovered: Recovered,
    acked: usize,
    failed: usize,
    unknown: usize,
    schedule: Vec<String>,
    intents_hash: u64,
    history_hash: u64,
}

fn hash_of<T: Hash>(t: &T) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

async fn run_seed(seed: u64, config: fn() -> Config) -> Report {
    let virtual_start = tokio::time::Instant::now();
    let stop_clock = Arc::new(AtomicBool::new(false));
    let clock = tokio::spawn(clock_driver(stop_clock.clone()));
    let n = if seed.is_multiple_of(2) { 3 } else { 5 };
    let voters: Vec<NodeId> = (1..=n).collect();
    let spares: Vec<NodeId> = (n + 1..=n + SPARES).collect();
    let ids = || voters.iter().chain(&spares).copied();
    let net = TestNet::default();
    let sim = Arc::new(Sim {
        voters: voters.clone(),
        net: net.clone(),
        nodes: Mutex::default(),
        dirs: ids().map(|v| (v, TempDir::new().unwrap())).collect(),
        logs: ids().map(|v| (v, Arc::default())).collect(),
        watchers: Mutex::default(),
        hist: Mutex::default(),
        clock: AtomicU64::new(1),
        schedule: Mutex::default(),
        faults: Mutex::default(),
        config,
    });
    for v in &voters {
        sim.start_node(*v).await;
    }
    sim.store(voters[0])
        .unwrap()
        .initialize(members(&voters))
        .await
        .unwrap();
    sim.wait_leader().await;

    // Faults start only once the cluster has a leader; seeds fix everything after this point.
    let mut master = SplitMix64::new(seed);
    let nemesis_seed = master.next_u64();
    let client_count = 2 + master.below(3);
    let nemesis_task = tokio::spawn(nemesis(sim.clone(), SplitMix64::new(nemesis_seed)));
    let client_seeds: Vec<u64> = (0..client_count).map(|_| master.next_u64()).collect();
    let client_tasks: Vec<_> = (0..client_count)
        .zip(&client_seeds)
        .map(|(i, s)| tokio::spawn(Client::new(i, *s, sim.clone()).run()))
        .collect();
    // Beside each client, one of transactions, on streams of its own.
    let txn_tasks: Vec<_> = (0..client_count)
        .zip(&client_seeds)
        .map(|(i, s)| tokio::spawn(Client::new(i, s ^ TXN_STREAM, sim.clone()).run_txns()))
        .collect();
    // Drawn after everything else, so the other schedules stay what they were for each seed.
    let membership_task = tokio::spawn(membership_nemesis(
        sim.clone(),
        SplitMix64::new(master.next_u64()),
        spares.clone(),
    ));
    let mut intents = Vec::new();
    for t in client_tasks.into_iter().chain(txn_tasks) {
        intents.push(t.await.unwrap());
    }
    nemesis_task.await.unwrap();
    membership_task.await.unwrap();
    // Before anything can fail, so that a failing seed shows what it did.
    if std::env::var_os("TORNGAT_SIM_SCHEDULE").is_some() {
        for line in lock(&sim.schedule).iter() {
            eprintln!("sim seed {seed} schedule: {line}");
        }
    }

    // The recovery after the loss of a majority, on a copy (invariants 8 to 10), from a draw made
    // after every other so that the other schedules stay what they were for each seed.
    let recovered = recover_one(&sim, seed, SplitMix64::new(master.next_u64())).await;

    // Heal everything. A final acknowledged write proves a leader commits in its own term, so
    // every replica can reach the same applied index.
    net.heal();
    net.clear_faults();
    sim.wait_leader().await;
    let mut barrier = Client::new(99, seed ^ 0xB0B, sim.clone());
    let barrier_deadline = Instant::now() + Duration::from_secs(120);
    let barrier_rev = loop {
        assert!(
            Instant::now() < barrier_deadline,
            "sim seed {seed}: final write was never acknowledged"
        );
        match barrier
            .write("barrier", Some(b"end".to_vec()), Precondition::None)
            .await
        {
            Some(Outcome::Acked(r)) => break r,
            _ => barrier.backoff().await,
        }
    };
    // These timeouts run on the virtual clock. The members at the end converge; the other nodes
    // (removed, or never added) are checked as views of their own state.
    let mut dumps = BTreeMap::new();
    let mut term = 0;
    let mut snapshots = Vec::new();
    // Every member applies the final write first; only then are the final membership and each
    // member's own (committed) membership read, together, so that an entry applied late on one
    // member cannot make them differ. If the membership moved meanwhile, again.
    let (fin, members) = loop {
        let fin = sim.membership();
        let mut members = Vec::new();
        for id in &fin.nodes {
            let s = sim
                .store(*id)
                .unwrap_or_else(|| panic!("sim seed {seed}: member {id} is still down"));
            s.raft()
                .wait(Some(CONVERGE_TIMEOUT))
                .applied_index_at_least(Some(barrier_rev), "final write applied")
                .await
                .unwrap_or_else(|e| panic!("sim seed {seed}: node {id} did not converge: {e}"));
            members.push(s);
        }
        if sim.membership() == fin {
            break (fin, members);
        }
    };
    let mut seen = BTreeMap::new();
    for s in &members {
        let m = s.raft().metrics().borrow_watched().clone();
        seen.insert(
            s.id(),
            Members::of(m.committed_membership_config.membership()),
        );
        term = term.max(m.current_term);
        snapshots.push(m.snapshot.map_or(0, |l| l.index));
        dumps.insert(s.id(), s.local_dump().unwrap());
    }
    let outside: Vec<NodeId> = sim
        .started()
        .into_iter()
        .filter(|id| !fin.nodes.contains(id))
        .collect();
    for id in &outside {
        if let Some(local) = sim.view(*id) {
            lock(&sim.hist).locals.push(local);
        }
    }
    let refused = net.refused();
    for s in sim.live() {
        s.shutdown().await.unwrap();
    }
    let watchers: Vec<_> = std::mem::take(&mut *lock(&sim.watchers));
    for w in watchers {
        w.await.unwrap();
    }
    stop_clock.store(true, Ordering::Relaxed);
    clock.await.unwrap();

    let logs: BTreeMap<NodeId, Vec<Item>> = sim
        .logs
        .iter()
        .map(|(id, l)| (*id, lock(l).clone()))
        .collect();
    let hist = lock(&sim.hist);
    check(seed, &hist, &dumps, &logs);
    check_membership(seed, &hist, &Members::uniform(&voters), &fin, &seen);

    let schedule = lock(&sim.schedule).clone();
    // Single writes, as before transactions; transactions apart.
    let count = |f: fn(&Outcome) -> bool| {
        hist.writes
            .iter()
            .filter(|w| w.txn.is_none() && f(&w.outcome))
            .count()
    };
    let mut txns: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for t in &hist.txns {
        let i = match t.outcome {
            Outcome::Acked(_) => 0,
            Outcome::Failed => 1,
            Outcome::Unknown => 2,
        };
        txns.entry(t.what).or_default()[i] += 1;
    }
    let acked = count(|o| matches!(o, Outcome::Acked(_)));
    let failed = count(|o| *o == Outcome::Failed);
    let unknown = count(|o| *o == Outcome::Unknown);
    let resets = logs
        .values()
        .flatten()
        .filter(|i| **i == Item::Reset)
        .count();
    let changes = |f: fn(&Outcome) -> bool| hist.changes.iter().filter(|c| f(&c.outcome)).count();
    let mut index_reads: BTreeMap<Role, usize> = BTreeMap::new();
    for r in hist.reads.iter().filter(|r| r.leader.is_some()) {
        *index_reads.entry(r.role).or_default() += 1;
    }
    let mut views: BTreeMap<Role, usize> = BTreeMap::new();
    for l in &hist.locals {
        *views.entry(l.role).or_default() += 1;
    }
    let faults = lock(&sim.faults).clone();
    eprintln!(
        "sim seed {seed}: {} voters, {:.1}s virtual, writes acked {acked} failed {failed} \
         unknown {unknown}, reads {} (behind a read index {index_reads:?}), local views \
         {views:?}, faults {faults:?}, watch streams/resets {resets}, last term {term}, snapshot \
         index per member {snapshots:?}, last revision {barrier_rev}; membership changes acked \
         {} failed {} unknown {}, final voters {:?} learners {:?}, outside {outside:?}, \
         messages refused {refused}; recovery {recovered:?}; transactions acked/failed/unknown \
         {txns:?}",
        voters.len(),
        virtual_start.elapsed().as_secs_f64(),
        hist.reads.len(),
        changes(|o| matches!(o, Outcome::Acked(_))),
        changes(|o| *o == Outcome::Failed),
        changes(|o| *o == Outcome::Unknown),
        fin.voters,
        fin.learners(),
    );
    Report {
        recovered,
        acked,
        failed,
        unknown,
        schedule,
        intents_hash: hash_of(&intents),
        history_hash: hash_of(
            &hist
                .writes
                .iter()
                .map(|w| (&w.key, &w.value, w.outcome))
                .collect::<Vec<_>>(),
        ),
    }
}

// ---------------------------------------------------------------- recovery after quorum loss

/// What the recovery scenario did, for the seed's summary line and the run's count.
#[derive(Debug, Default, Clone, Copy)]
#[expect(dead_code, reason = "read through Debug, in the seed's summary line")]
struct Recovered {
    survivor: NodeId,
    /// Its applied index, its stored commit index and its last log index before it was forced,
    /// and the rows it ended with.
    applied: u64,
    committed: u64,
    last: u64,
    rows: usize,
    /// How many entries its log held past its applied one, and whether one was a membership.
    tail: u64,
    tail_membership: bool,
    /// Whether its log ended before its applied entry, so that it was repaired by a start first.
    repaired: bool,
}

/// The recovery after the loss of a majority (#234, `torngat_store::force_single_voter`), once
/// the clients and both nemeses are done and before the cluster heals (its cuts still in place):
/// every node is stopped; a voter of the latest membership is drawn (then the next ones in turn,
/// until one is a voter in every membership its copy holds) and its directory copied; the copy is
/// forced and started alone, with no network (when the survivor was stopped between a snapshot's
/// install and the purge of its log, the copy is first started once and stopped, as the recovery
/// command always does). It must lead at once, the only voter of its committed membership, and
/// take a write; its state, once it applied its whole log, is checked against the history
/// ([`check_recovered`], invariants 8 and 9). Then every original directory must be byte for byte
/// as it was before the copy (10: a check of this harness, which copies before anything writes,
/// not of the store's code), and every node is started again from it: the run goes on as before
/// and invariants 1 to 7 are checked on the originals at its end. A seed where no voter's copy can
/// be forced fails.
async fn recover_one(sim: &Sim, seed: u64, mut rng: SplitMix64) -> Recovered {
    let voters = sim.voters_now();
    let stopped = sim.started();
    for id in &stopped {
        let old = lock(&sim.nodes).insert(*id, None).flatten();
        if let Some(s) = old {
            sim.net.unregister(*id);
            s.shutdown().await.unwrap();
        }
    }
    let originals: BTreeMap<NodeId, _> = stopped
        .iter()
        .map(|id| (*id, files(sim.dirs[id].path())))
        .collect();

    let first = rng.below(voters.len() as u64) as usize;
    let mut recovered = None;
    for i in 0..voters.len() {
        let id = voters[(first + i) % voters.len()];
        let copy = TempDir::new().unwrap();
        copy_dir(sim.dirs[&id].path(), copy.path());
        let alone = || Store::open(copy.path(), id, (sim.config)(), NoNetwork);
        let mut seen = summary(copy.path()).await.unwrap();
        if !seen.votes_in_each(id) || seen.voters().len() < 2 {
            continue;
        }
        let force = async |seen: &Summary| {
            force_single_voter(copy.path(), id, seen.last_log.unwrap(), seen.vote.unwrap()).await
        };
        let mut forced = force(&seen).await;
        let repaired = matches!(forced, Err(OfflineError::LogBehindApplied { .. }));
        if repaired {
            // Every stop here is graceful (`Store::shutdown`, also in `crash_restart`), and then
            // the one way there is a stop between the install of a leader's snapshot and the
            // purge of the log; anything else is a log that lost entries, and fails. (A crash
            // that applied an entry before its append was flushed is not made here.) Repaired as
            // the recovery command does, by one start with no network, which must keep what was
            // applied.
            let applied = seen.applied;
            ensure!(
                seed,
                stopped_before_purge(&sim.net, id, copy.path(), &seen).await,
                "the log of {id} lost entries, no snapshot sent to it covers them: {seen:?}"
            );
            alone().await.unwrap().shutdown().await.unwrap();
            seen = summary(copy.path()).await.unwrap();
            ensure!(
                seed,
                seen.applied == applied && seen.last_log == applied,
                "a start of the copy of {id}, which had applied {applied:?}, left {seen:?}"
            );
            forced = force(&seen).await;
        }
        let forced = forced.unwrap_or_else(|e| panic!("sim seed {seed}: forcing {id}: {e}"));
        let last = seen.last_log.unwrap();
        let s = alone()
            .await
            .unwrap()
            .with_timeouts(STORE_READ_TIMEOUT, STORE_WRITE_TIMEOUT);
        let waited = s
            .raft()
            .wait(Some(CONVERGE_TIMEOUT))
            .applied_index_at_least(Some(forced.entry.index + 1), "forced copy")
            .await;
        ensure!(
            seed,
            waited.is_ok() && s.known_leader() == Some(id),
            "the forced copy of {id} does not lead alone: {waited:?}"
        );
        let committed = s
            .raft()
            .metrics()
            .borrow_watched()
            .committed_membership_config
            .clone();
        ensure!(
            seed,
            Members::of(committed.membership()) == Members::uniform(&[id]),
            "the forced copy of {id} has the membership {:?}",
            committed.membership()
        );
        let dump = s.local_dump().unwrap();
        let applied = seen.applied.map_or(0, |a| a.index);
        let committed = seen.committed.map_or(0, |c| c.index);
        check_recovered(
            seed,
            &lock(&sim.hist),
            id,
            applied.max(committed),
            last.index,
            &dump,
        );
        // The invariant is that the copy takes a write, not that it answers within the store's
        // write bound: that bound is the clients' (`STORE_WRITE_TIMEOUT`), and the clock driver
        // turns a slow fsync into virtual time, so a loaded disk makes this write answer
        // `Unavailable`, an unknown outcome, before it is applied (#139). So `Unavailable` is
        // settled by the copy's own state, within the bound it had to lead.
        let took = match s
            .put(key("recovered"), b"1".to_vec(), Precondition::None)
            .await
        {
            Ok(_) => Ok(()),
            Err(StoreError::Unavailable) => {
                match applied_later(&s, &key("recovered"), CONVERGE_TIMEOUT).await {
                    Some(v) if v.value == b"1" => Ok(()),
                    Some(v) => Err(format!("Unavailable, then another value applied: {v:?}")),
                    None => Err(format!(
                        "Unavailable, and not applied within {CONVERGE_TIMEOUT:?}"
                    )),
                }
            }
            Err(e) => Err(format!("{e:?}")),
        };
        ensure!(
            seed,
            took.is_ok(),
            "the forced copy of {id} took no write: {}",
            took.err().unwrap_or_default()
        );
        s.shutdown().await.unwrap();
        recovered = Some(Recovered {
            survivor: id,
            applied,
            committed,
            last: last.index,
            rows: dump.len(),
            tail: seen.tail_len(),
            repaired,
            tail_membership: seen.memberships.iter().any(|m| m.at > seen.applied),
        });
        break;
    }

    // 10. The originals: never written by any of it, and started again as they were.
    for id in &stopped {
        ensure!(
            seed,
            files(sim.dirs[id].path()) == originals[id],
            "the recovery changed node {id}'s original directory"
        );
    }
    for id in &stopped {
        sim.start_node(*id).await;
    }
    recovered.unwrap_or_else(|| {
        panic!(
            "sim seed {seed}: no voter's copy could be forced (voters {voters:?}): none was a \
             voter in every membership it held, beside another voter"
        )
    })
}

/// The value `s` has applied for `key` once it shows up there, polled until `within` of virtual
/// time has passed; `None` if it never does.
async fn applied_later(s: &Store, key: &Key, within: Duration) -> Option<Versioned> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let dump = s.local_dump().unwrap();
        if let Some((_, v)) = dump.into_iter().find(|(k, _)| k == key) {
            return Some(v);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(TICK).await;
    }
}

/// Verifies the state of a survivor's forced copy, once it applied its whole log (`durable` is
/// the higher of its applied index and its stored commit index before it was forced, `last` its
/// last log index then), panicking with the seed on the first violation:
///
/// 8. Durability up to `durable`: for each key, the last acknowledged write at or below it is
///    there at its revision, or a later write explains the state (a row at a higher revision,
///    checked by 9; or no row and a delete, acknowledged above it and at or below `last`, or of
///    unknown outcome). Up to the stored commit too: the survivor's log matched the leader's up
///    to it. Not up to its last log index: an entry of its log past its commit may be another
///    leader's than the one the cluster committed at that index, so an acknowledged write there
///    may be missing.
/// 9. No row that was never written: each row is an acknowledged write at its revision, or one
///    of unknown outcome with its value, and no row is above the survivor's last log index.
fn check_recovered(
    seed: u64,
    hist: &History,
    survivor: NodeId,
    durable: u64,
    last: u64,
    dump: &Dump,
) {
    let state: BTreeMap<&str, (u64, &Vec<u8>)> = dump
        .iter()
        .filter_map(|(k, v)| {
            let name = k.as_str().strip_prefix("sim/")?;
            Some((name, (v.revision, &v.value)))
        })
        .collect();
    let mut by_key: BTreeMap<&str, Vec<&Write>> = BTreeMap::new();
    for w in &hist.writes {
        by_key.entry(w.key.as_str()).or_default().push(w);
    }

    // 9. Written, and held by the survivor.
    for (name, (rev, value)) in &state {
        let written = by_key.get(name).is_some_and(|ws| {
            ws.iter().any(|w| {
                w.value.as_ref() == Some(*value)
                    && match w.outcome {
                        Outcome::Acked(r) => r == *rev,
                        Outcome::Unknown => true,
                        Outcome::Failed => false,
                    }
            })
        });
        ensure!(
            seed,
            written && *rev <= last,
            "the forced copy of {survivor} holds {name} at {rev}, which no write explains \
             (its last log index was {last})"
        );
    }

    // 8. Durable up to the applied or committed index.
    for (name, ws) in &by_key {
        let Some((r, w)) = ws
            .iter()
            .filter_map(|w| match w.outcome {
                Outcome::Acked(r) if r <= durable => Some((r, *w)),
                _ => None,
            })
            .max_by_key(|(r, _)| *r)
        else {
            continue;
        };
        let deleted_after = || {
            ws.iter().any(|d| {
                d.value.is_none()
                    && match d.outcome {
                        Outcome::Acked(dr) => dr > r && dr <= last,
                        Outcome::Unknown => true,
                        Outcome::Failed => false,
                    }
            })
        };
        let explained = match (state.get(name), &w.value) {
            (Some((fr, fv)), Some(v)) if *fr == r => *fv == v,
            (Some((fr, _)), _) => *fr > r,
            (None, None) => true,
            (None, Some(_)) => deleted_after(),
        };
        ensure!(
            seed,
            explained,
            "the forced copy of {survivor} lost {name}: it holds {:?}, the last write acknowledged \
             at or below its applied or committed index {durable} is {w:?}",
            state.get(name)
        );
    }

    // 11 to 14: it applied its whole log, up to `last`; only its entries up to `durable` are
    // surely the cluster's. No change is known from other sources yet.
    let what = format!("the forced copy of {survivor}");
    Txns::new(seed, hist).check_state(seed, &what, &state_of(dump), last, durable, &Known::new());
}

// ---------------------------------------------------------------- invariants

type Dump = Vec<(Key, Versioned)>;

/// Operations ordered by completion, answering "what had completed before time t".
struct Completed {
    done: Vec<u64>,
    /// Running maximum of (revision, is_delete) over the operations up to each position.
    best: Vec<(u64, bool)>,
}

impl Completed {
    /// From the (completion, revision, is_delete) of each operation.
    fn new(ops: impl Iterator<Item = (u64, u64, bool)>) -> Self {
        let mut v: Vec<(u64, u64, bool)> = ops.collect();
        v.sort_unstable();
        let mut best: Vec<(u64, bool)> = Vec::with_capacity(v.len());
        for (_, rev, del) in &v {
            let top = best.last().copied().filter(|(r, _)| r > rev);
            best.push(top.unwrap_or((*rev, *del)));
        }
        Self {
            done: v.iter().map(|e| e.0).collect(),
            best,
        }
    }

    /// The highest-revision operation that completed before `t`.
    fn before(&self, t: u64) -> Option<(u64, bool)> {
        let n = self.done.partition_point(|d| *d < t);
        n.checked_sub(1).map(|i| self.best[i])
    }
}

/// Verifies, panicking with the seed on the first violation:
///
/// 1. Convergence: every replica's final state is identical.
/// 2. Durability: the last acknowledged write of every key is present at its revision, or was
///    superseded by a later write or delete (acknowledged or unknown) that explains the state.
/// 3. Counters: acked increments <= final value <= acked + unknown; on each replica's watch
///    stream values between resets rise by exactly one.
/// 4. Revisions: an acknowledged revision is one single write's or one transaction's (whose
///    operations share it), and revisions follow real-time order; linearizable reads never go
///    behind an acknowledged write that completed before they began, nor behind what a read of
///    the same key that completed before they began returned (a revision of an unknown write
///    included); watchers saw each acknowledged write at its revision, a single write's in a
///    group of its own, and replicas agree on every revision's group (one revision each, never
///    empty).
/// 5. Watch streams (groups, [`torngat_store::Watch::next_group`]): revisions strictly increase
///    from group to group between resets, and no acknowledged put inside a segment's revision
///    range is missing from it.
/// 6. Local views: no row's revision is above the view's applied index, each row was written
///    (an acknowledged write at that revision, or an unknown one with that value), each view is
///    the state as of its applied index (no change any watcher saw is missing from it, and none
///    after it is in it), and a replica's applied index never goes back. Also against every
///    revision known from any source (watchers, acknowledged writes, reads, other views, the
///    final state), on which all sources must agree (several keys at one revision only as the
///    changes of one transaction): no known change at or below the view's
///    applied index is missing from it (a put may be missing only if a delete of unknown
///    outcome, invoked before the view was taken, could have followed it). A view may be
///    behind by any amount: the store bounds its staleness only in its callers (not yet).
///
/// Reads behind a read index on any replica, learners included, are in `hist.reads` and checked
/// by 4, as the leader's are.
fn check(
    seed: u64,
    hist: &History,
    dumps: &BTreeMap<NodeId, Dump>,
    logs: &BTreeMap<NodeId, Vec<Item>>,
) {
    // 1. Convergence.
    let mut finals = dumps.iter();
    let (first_id, first) = finals.next().unwrap();
    for (id, d) in finals {
        ensure!(
            seed,
            d == first,
            "replica {id} differs from replica {first_id}:\n{d:?}\nvs\n{first:?}"
        );
    }
    let fin: BTreeMap<String, (u64, &Vec<u8>)> = first
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().strip_prefix("sim/").unwrap().to_owned(),
                (v.revision, &v.value),
            )
        })
        .collect();

    let mut by_key: BTreeMap<&str, Vec<&Write>> = BTreeMap::new();
    for w in &hist.writes {
        by_key.entry(w.key.as_str()).or_default().push(w);
    }
    let acked: Vec<(&Write, u64)> = hist
        .writes
        .iter()
        .filter_map(|w| match w.outcome {
            Outcome::Acked(r) => Some((w, r)),
            _ => None,
        })
        .collect();

    // 2. Durability. The state of a key must be one of: the last acked write (same revision and
    // value); a newer unknown put; absent after an acked delete, never written, or a possible
    // unknown delete.
    for name in fin.keys() {
        ensure!(
            seed,
            by_key.contains_key(name.as_str()),
            "key {name} was never written"
        );
    }
    for (name, ws) in &by_key {
        let last = ws
            .iter()
            .filter_map(|w| match w.outcome {
                Outcome::Acked(r) => Some((r, *w)),
                _ => None,
            })
            .max_by_key(|(r, _)| *r);
        let unknown: Vec<&Option<Vec<u8>>> = ws
            .iter()
            .filter(|w| w.outcome == Outcome::Unknown)
            .map(|w| &w.value)
            .collect();
        let explained = match (fin.get(*name), last) {
            (Some((fr, fv)), Some((r, w))) if *fr == r => w.value.as_ref() == Some(*fv),
            (Some((fr, fv)), last) => {
                last.is_none_or(|(r, _)| *fr > r) && unknown.iter().any(|v| v.as_ref() == Some(*fv))
            }
            (None, last) => {
                last.is_none_or(|(_, w)| w.value.is_none()) || unknown.iter().any(|v| v.is_none())
            }
        };
        ensure!(
            seed,
            explained,
            "{name}: final state {:?} contradicts last acked write {last:?} (unknown writes: {unknown:?})",
            fin.get(*name)
        );
    }

    // 3. Counters.
    for i in 0..COUNTERS {
        let name = counter_name(i);
        let ws = by_key
            .get(name.as_str())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let acked = ws
            .iter()
            .filter(|w| matches!(w.outcome, Outcome::Acked(_)))
            .count() as u64;
        let unknown = ws.iter().filter(|w| w.outcome == Outcome::Unknown).count() as u64;
        let value = fin.get(&name).map_or(0, |(_, v)| parse_ctr(v));
        ensure!(
            seed,
            acked <= value && value <= acked + unknown,
            "{name}: final {value}, acked {acked}, unknown {unknown}"
        );
    }

    // 4. Revisions. A revision is one log entry's: the operations of one transaction share it,
    // nothing else does.
    let mut seen_revs: BTreeMap<u64, (bool, usize)> = BTreeMap::new();
    for (i, w) in hist.writes.iter().enumerate() {
        let Outcome::Acked(r) = w.outcome else {
            continue;
        };
        let entry = w.txn.map_or((false, i), |t| (true, t));
        ensure!(
            seed,
            *seen_revs.entry(r).or_insert(entry) == entry,
            "revision {r} acknowledged twice (second: {w:?})"
        );
    }
    let all = Completed::new(acked.iter().map(|(w, r)| (w.done, *r, w.value.is_none())));
    for (w, r) in &acked {
        if let Some((prev, _)) = all.before(w.invoke) {
            ensure!(
                seed,
                prev < *r,
                "real-time order broken: revision {prev} completed before {w:?} began but {r} is not above it"
            );
        }
    }
    let per_key: BTreeMap<&str, Completed> = by_key
        .iter()
        .map(|(k, ws)| {
            let own = ws.iter().filter_map(|w| match w.outcome {
                Outcome::Acked(r) => Some((w.done, r, w.value.is_none())),
                _ => None,
            });
            (*k, Completed::new(own))
        })
        .collect();
    // A value read at a revision was written by an acked write at that revision, or by an
    // unknown write (whose revision we never learned) with that value.
    let written = |name: &str, seen: u64, value: &Vec<u8>| {
        by_key.get(name).is_some_and(|ws| {
            ws.iter().any(|w| {
                w.value.as_ref() == Some(value)
                    && match w.outcome {
                        Outcome::Acked(rev) => rev == seen,
                        Outcome::Unknown => true,
                        Outcome::Failed => false,
                    }
            })
        })
    };
    // Whether a delete of `name` could have been applied after revision `rev`: an acknowledged
    // one above it, or one of unknown outcome (and revision).
    let deleted_after = |name: &str, rev: u64| {
        by_key.get(name).is_some_and(|ws| {
            ws.iter().any(|w| {
                w.value.is_none()
                    && match w.outcome {
                        Outcome::Unknown => true,
                        Outcome::Acked(dr) => dr > rev,
                        Outcome::Failed => false,
                    }
            })
        })
    };
    for r in &hist.reads {
        if let Some((seen, value)) = &r.seen {
            ensure!(
                seed,
                written(&r.key, *seen, value),
                "read of {} returned {value:?} at revision {seen}, which no write explains",
                r.key
            );
        }
        let Some((rev, del)) = per_key.get(r.key.as_str()).and_then(|c| c.before(r.invoke)) else {
            continue;
        };
        let ok = match &r.seen {
            Some((seen, _)) => *seen >= rev,
            // Absent: fine after a delete, or if a delete could have followed the last write.
            None => del || deleted_after(&r.key, rev),
        };
        ensure!(
            seed,
            ok,
            "stale read of {}: saw {:?} after an acknowledged write at revision {rev} completed",
            r.key,
            r.seen
        );
    }
    // Reads in real-time order: a read returns no older revision of its key than a read of it
    // that completed before it began returned, wherever both were made and whatever wrote that
    // revision (an unknown write included); absent only if a delete could have followed.
    let mut reads_by_key: BTreeMap<&str, Vec<&Read>> = BTreeMap::new();
    for r in &hist.reads {
        reads_by_key.entry(r.key.as_str()).or_default().push(r);
    }
    for (name, rs) in &reads_by_key {
        let returned = Completed::new(
            rs.iter()
                .filter_map(|r| r.seen.as_ref().map(|(rev, _)| (r.done, *rev, false))),
        );
        for r in rs {
            let Some((rev, _)) = returned.before(r.invoke) else {
                continue;
            };
            let ok = match &r.seen {
                Some((seen, _)) => *seen >= rev,
                None => deleted_after(name, rev),
            };
            ensure!(
                seed,
                ok,
                "read of {name} on {} went back: saw {:?} after a read that completed before it \
                 began saw revision {rev}",
                r.node,
                r.seen
            );
        }
    }
    // The acknowledged writes at each revision: one single write, or the operations of one
    // transaction.
    let mut acked_by_rev: BTreeMap<u64, Vec<&Write>> = BTreeMap::new();
    for (w, r) in &acked {
        acked_by_rev.entry(*r).or_default().push(*w);
    }
    // Each revision's group, on which every replica's watcher agrees.
    let mut by_rev: BTreeMap<u64, &Vec<Ev>> = BTreeMap::new();
    for (id, log) in logs {
        for item in log {
            let Item::Group(group) = item else { continue };
            let Some(first) = group.first() else {
                panic!("sim seed {seed}: invariant violated: replica {id}: an empty group");
            };
            let revision = first.revision;
            ensure!(
                seed,
                group.iter().all(|e| e.revision == revision),
                "replica {id}: a group of several revisions: {group:?}"
            );
            let prev = by_rev.entry(revision).or_insert(group);
            ensure!(
                seed,
                **prev == *group,
                "replicas disagree about revision {revision} (replica {id}): {prev:?} vs {group:?}"
            );
            if let Some(ws) = acked_by_rev.get(&revision) {
                for ev in group {
                    ensure!(
                        seed,
                        ws.iter().any(|w| ev.key == w.key && ev.value == w.value),
                        "acked write {ws:?} at {revision} appeared as {ev:?}"
                    );
                }
                // A single write's group holds its one change.
                ensure!(
                    seed,
                    ws.iter().any(|w| w.txn.is_some()) || group.len() == 1,
                    "the single write {ws:?} at {revision} appeared as the group {group:?}"
                );
            }
        }
    }

    // 6. Local views, against what any replica's watcher saw at each revision (on which they
    // agree, above): a change seen at a revision is in every view whose applied index is at or
    // above it, unless a later one replaced it there.
    let mut changes: BTreeMap<&str, BTreeMap<u64, &Option<Vec<u8>>>> = BTreeMap::new();
    for (rev, group) in &by_rev {
        for ev in group.iter() {
            changes
                .entry(ev.key.as_str())
                .or_default()
                .insert(*rev, &ev.value);
        }
    }
    let mut applied_before: BTreeMap<NodeId, u64> = BTreeMap::new();
    for l in &hist.locals {
        let applied = l.applied.unwrap_or(0);
        let before = applied_before.insert(l.replica, applied).unwrap_or(0);
        ensure!(
            seed,
            before <= applied,
            "replica {}: local view at applied index {applied} after one at {before}",
            l.replica
        );
        let mut rows: BTreeMap<&str, (u64, &Vec<u8>)> = BTreeMap::new();
        for (name, rev, value) in &l.rows {
            ensure!(
                seed,
                *rev <= applied,
                "replica {}: local view at applied index {applied} shows {name} at revision {rev}",
                l.replica
            );
            ensure!(
                seed,
                written(name, *rev, value),
                "replica {}: local view shows {name} = {value:?} at revision {rev}, which no write explains",
                l.replica
            );
            rows.insert(name, (*rev, value));
        }
        for (name, seen) in &changes {
            // The last change any watcher saw to this key at or below the view's applied index.
            let last = seen.range(..=applied).next_back();
            let ok = match (rows.get(name), last) {
                (Some((rev, value)), Some((at, change))) => {
                    *rev >= *at && (*rev > *at || change.as_ref() == Some(*value))
                }
                (Some(_), None) => true,
                (None, Some((_, change))) => change.is_none(),
                (None, None) => true,
            };
            ensure!(
                seed,
                ok,
                "replica {}: local view at applied index {applied} shows {name} as {:?}, but the \
                 change at {last:?} was applied by then",
                l.replica,
                rows.get(name)
            );
        }
    }

    // 6, against every revision known from any source. First, the sources agree.
    let watched = by_rev.iter().flat_map(|(rev, group)| {
        group
            .iter()
            .map(|ev| (*rev, ev.key.as_str(), ev.value.as_ref(), "a watcher"))
    });
    let written = acked
        .iter()
        .map(|(w, rev)| (*rev, w.key.as_str(), w.value.as_ref(), "a write"));
    let read = hist.reads.iter().filter_map(|r| {
        let (rev, value) = r.seen.as_ref()?;
        Some((*rev, r.key.as_str(), Some(value), "a read"))
    });
    let viewed = hist
        .locals
        .iter()
        .flat_map(|l| &l.rows)
        .map(|(name, rev, value)| (*rev, name.as_str(), Some(value), "a local view"));
    let last = fin
        .iter()
        .map(|(name, (rev, value))| (*rev, name.as_str(), Some(*value), "the final state"));
    // Several keys at one revision only as the changes of one transaction (invariant 14: no other
    // write has its revision).
    let tx = Txns::new(seed, hist);
    let mut facts: BTreeMap<u64, BTreeMap<&str, Option<&Vec<u8>>>> = BTreeMap::new();
    for (rev, key, value, source) in watched.chain(written).chain(read).chain(viewed).chain(last) {
        let at = facts.entry(rev).or_default();
        let prev = *at.entry(key).or_insert(value);
        ensure!(
            seed,
            prev == value,
            "{source} shows revision {rev} as {key} = {value:?}, elsewhere {prev:?}"
        );
        ensure!(
            seed,
            at.len() == 1
                || tx.one_transaction(rev, at.iter().map(|(k, v)| (*k, v.map(Vec::as_slice)))),
            "{source} shows revision {rev} as {key} = {value:?}, elsewhere {at:?}, which no one \
             transaction wrote"
        );
    }
    let mut known: BTreeMap<&str, BTreeMap<u64, Option<&Vec<u8>>>> = BTreeMap::new();
    for (rev, at) in &facts {
        for (key, value) in at {
            known.entry(key).or_default().insert(*rev, *value);
        }
    }
    // A delete of `name` of unknown outcome (and revision) invoked before `at`.
    let unknown_delete = |name: &str, at: u64| {
        by_key.get(name).is_some_and(|ws| {
            ws.iter()
                .any(|w| w.value.is_none() && w.outcome == Outcome::Unknown && w.invoke < at)
        })
    };
    for l in &hist.locals {
        let applied = l.applied.unwrap_or(0);
        let rows: BTreeMap<&str, (u64, &Vec<u8>)> = l
            .rows
            .iter()
            .map(|(name, rev, value)| (name.as_str(), (*rev, value)))
            .collect();
        for (name, changes) in &known {
            let last = changes.range(..=applied).next_back();
            let ok = match (rows.get(name), last) {
                (Some((rev, value)), Some((at, change))) => {
                    *rev >= *at && (*rev > *at || *change == Some(*value))
                }
                (None, Some((_, Some(_)))) => unknown_delete(name, l.at),
                _ => true,
            };
            ensure!(
                seed,
                ok,
                "replica {}: local view at applied index {applied} shows {name} as {:?}, but \
                 the known change at {last:?} was applied by then",
                l.replica,
                rows.get(name)
            );
        }
    }

    // 3 and 5. Watch streams, split into segments at every reset.
    let acked_puts: BTreeMap<u64, Vec<&Write>> = acked_by_rev
        .iter()
        .map(|(r, ws)| {
            (
                *r,
                ws.iter().copied().filter(|w| w.value.is_some()).collect(),
            )
        })
        .collect();
    for (id, log) in logs {
        for seg in segments(log).iter().filter(|s| !s.is_empty()) {
            check_segment(seed, *id, seg, &acked_puts);
        }
    }

    // 11 to 14: transactions.
    tx.check(seed, &by_rev, logs, dumps, &known);
}

/// Verifies the membership changes, panicking with the seed on the first violation:
///
/// 7. Membership: every member ends with the same committed membership; an acknowledged change made
///    exactly the membership it asked for; the final membership is the last acknowledged one,
///    or one that a change of unknown outcome made after it could have left (its target, or the
///    joint configuration on the way); a node id that left the membership never comes back
///    (ids are not reused); and a node removed by an acknowledged change serves nothing begun
///    after its removal committed: no write, no read, no read index.
fn check_membership(
    seed: u64,
    hist: &History,
    initial: &Members,
    fin: &Members,
    seen: &BTreeMap<NodeId, Members>,
) {
    for (id, m) in seen {
        ensure!(
            seed,
            m == fin,
            "member {id} ends with membership {m:?}, the others with {fin:?}"
        );
    }
    for c in &hist.changes {
        if let Some(r) = &c.result {
            ensure!(
                seed,
                *r == c.target,
                "{} was acknowledged as {r:?}, but asked for {:?}",
                c.what,
                c.target
            );
        }
    }

    let last = hist
        .changes
        .iter()
        .rposition(|c| matches!(c.outcome, Outcome::Acked(_)));
    let mut allowed = vec![last.map_or(initial, |i| &hist.changes[i].target)];
    for c in &hist.changes[last.map_or(0, |i| i + 1)..] {
        if c.outcome == Outcome::Unknown {
            allowed.extend([&c.base, &c.target]);
        }
    }
    let voter_sets: Vec<&BTreeSet<NodeId>> = allowed.iter().flat_map(|m| &m.voters).collect();
    let some: BTreeSet<NodeId> = allowed.iter().flat_map(|m| &m.nodes).copied().collect();
    let every = allowed
        .iter()
        .fold(allowed[0].nodes.clone(), |acc, m| &acc & &m.nodes);
    ensure!(
        seed,
        fin.voters.iter().all(|v| voter_sets.contains(&v))
            && fin.nodes.is_subset(&some)
            && every.is_subset(&fin.nodes),
        "final membership {fin:?} is none that the changes allow: {allowed:?}"
    );

    let mut ever = BTreeSet::new();
    let mut gone = BTreeSet::new();
    let acked = hist.changes.iter().filter_map(|c| c.result.as_ref());
    for m in std::iter::once(initial).chain(acked).chain([fin]) {
        let back: Vec<_> = m.nodes.intersection(&gone).collect();
        ensure!(
            seed,
            back.is_empty(),
            "node ids {back:?} came back into the membership {m:?} after they left it"
        );
        gone.extend(&ever - &m.nodes);
        ever.extend(&m.nodes);
    }

    let mut removed_at: BTreeMap<NodeId, u64> = BTreeMap::new();
    for c in &hist.changes {
        if c.result.is_some() {
            for id in c.base.nodes.difference(&c.target.nodes) {
                removed_at.entry(*id).or_insert(c.done);
            }
        }
    }
    let after_removal =
        |node: NodeId, invoke: u64| removed_at.get(&node).is_some_and(|t| invoke > *t);
    for w in &hist.writes {
        if let Outcome::Acked(rev) = w.outcome {
            ensure!(
                seed,
                !after_removal(w.node, w.invoke),
                "removed node {} acknowledged a write of {} at revision {rev} begun after its \
                 removal",
                w.node,
                w.key
            );
        }
    }
    for r in &hist.reads {
        for node in std::iter::once(r.node).chain(r.leader) {
            ensure!(
                seed,
                !after_removal(node, r.invoke),
                "removed node {node} served a read of {} (on {}, index from {:?}) begun after \
                 its removal",
                r.key,
                r.node,
                r.leader
            );
        }
    }
}

/// The groups of a replica's watch stream, one slice per stretch between resets.
fn segments(log: &[Item]) -> Vec<Vec<&Vec<Ev>>> {
    let mut out = vec![Vec::new()];
    for item in log {
        match item {
            Item::Reset => out.push(Vec::new()),
            Item::Group(g) => out.last_mut().unwrap().push(g),
        }
    }
    out
}

/// Checks one gap-free stretch of a replica's watch stream (its groups are of one revision each
/// and not empty, checked with the agreement of replicas).
fn check_segment(
    seed: u64,
    replica: NodeId,
    seg: &[&Vec<Ev>],
    acked_puts: &BTreeMap<u64, Vec<&Write>>,
) {
    let mut last_rev = 0;
    let mut counters: BTreeMap<&str, u64> = BTreeMap::new();
    for group in seg {
        let revision = group[0].revision;
        ensure!(
            seed,
            revision > last_rev,
            "replica {replica}: revision {revision} after {last_rev} on the watch stream"
        );
        last_rev = revision;
        for ev in group.iter() {
            if is_counter(&ev.key) {
                let v = parse_ctr(ev.value.as_ref().expect("counters are never deleted"));
                if let Some(prev) = counters.insert(&ev.key, v) {
                    ensure!(
                        seed,
                        v == prev + 1,
                        "replica {replica}: counter {} went {prev} -> {v} (lost or doubled update)",
                        ev.key
                    );
                }
            }
        }
    }
    let (lo, hi) = (seg[0][0].revision, last_rev);
    let present: BTreeSet<(u64, &str)> = seg
        .iter()
        .flat_map(|g| g.iter().map(|e| (e.revision, e.key.as_str())))
        .collect();
    for (rev, ws) in acked_puts.range(lo..=hi) {
        for w in ws {
            ensure!(
                seed,
                present.contains(&(*rev, w.key.as_str())),
                "replica {replica}: acked write {w:?} at {rev} missing from a watch segment {lo}..{hi}"
            );
        }
    }
}

// ---------------------------------------------------------------- transactions

/// A replica's rows by name: revision and value.
type State<'a> = BTreeMap<&'a str, (u64, &'a [u8])>;
/// Every change known at each revision of each key, from any source (see invariant 6).
type Known<'a> = BTreeMap<&'a str, BTreeMap<u64, Option<&'a Vec<u8>>>>;
/// A key and what a write left there (`None`: deleted).
type KeyChange<'a> = (&'a str, Option<&'a [u8]>);

fn state_of(dump: &Dump) -> State<'_> {
    dump.iter()
        .filter_map(|(k, v)| {
            Some((
                k.as_str().strip_prefix("sim/")?,
                (v.revision, v.value.as_slice()),
            ))
        })
        .collect()
}

/// A change that only a transaction makes: a put under a key only transactions write, or a
/// delete (a redeem's, of a ticket).
fn only_a_transactions(key: &str, value: Option<&[u8]>) -> bool {
    ["rdm-", "acct-", "plc-", "doom-"]
        .iter()
        .any(|p| key.starts_with(p))
        || (key.starts_with("tkt-") && value.is_none())
}

/// The transactions of a history, for invariants 11 to 14:
///
/// 11. All or nothing: a revision's changes (a watch group, the rows of a state at one
///     revision) are one single write's or all of one transaction's, nothing more and nothing
///     less; a change only a transaction makes comes with the rest of its transaction; an
///     acknowledged transaction at or below a state's applied index (for a forced copy, at or
///     below its durable index) is there whole, or later writes explain each of its keys; no
///     value of a failed transaction, nor of one bound to fail, is seen anywhere.
/// 12. Tickets: a ticket's value is in at most one place, a ticket or a redemption, and in
///     exactly one once its creation was acknowledged at or below a state's index; at most one
///     redeem of a ticket is acknowledged.
/// 13. Accounts: the accounts are all there or none, and their balances add up to what they
///     started with.
/// 14. Conditions: on every replica's watch stream, a transaction's conditions held against the
///     last change of each key before its group in the same gap-free stretch (a revision
///     condition must find its change there when the revision is within the stretch); a
///     guarded write names a write of its guard at that revision, and no change of the guard is
///     known between that revision and the guarded write's.
struct Txns<'h> {
    hist: &'h History,
    /// Which transaction put each value under each key: a transaction's values carry its client
    /// and step, so one names it.
    owners: BTreeMap<(&'h str, &'h [u8]), usize>,
}

impl<'h> Txns<'h> {
    fn new(seed: u64, hist: &'h History) -> Self {
        let mut owners = BTreeMap::new();
        for (i, t) in hist.txns.iter().enumerate() {
            for (k, v) in &t.ops {
                if let Some(v) = v {
                    let prev = owners.insert((k.as_str(), v.as_slice()), i);
                    assert!(
                        prev.is_none(),
                        "sim seed {seed}: harness: {k} = {v:?} put twice"
                    );
                }
            }
        }
        Self { hist, owners }
    }

    /// The transaction that put `value` under `key`.
    fn owner(&self, key: &str, value: Option<&[u8]>) -> Option<&'h Txn> {
        let i = self.owners.get(&(key, value?))?;
        Some(&self.hist.txns[*i])
    }

    /// The transaction whose changes these are, if one could have made them at `rev`: none of
    /// them is not one of its, it did not fail, and, if acknowledged, at `rev`.
    fn one_transaction<'a>(
        &self,
        rev: u64,
        changes: impl Iterator<Item = KeyChange<'a>> + Clone,
    ) -> bool {
        let Some(t) = changes.clone().find_map(|(k, v)| self.owner(k, v)) else {
            return false;
        };
        let at = match t.outcome {
            Outcome::Acked(r) => r == rev,
            Outcome::Unknown => true,
            Outcome::Failed => false,
        };
        at && changes.into_iter().all(|(k, v)| t.has(k, v))
    }

    /// 11 on one revision's changes, and the transaction they are (`None`: a single write).
    fn revision<'a>(
        &self,
        seed: u64,
        what: &str,
        rev: u64,
        changes: &[KeyChange<'a>],
    ) -> Option<&'h Txn> {
        let Some(t) = changes.iter().find_map(|(k, v)| self.owner(k, *v)) else {
            ensure!(
                seed,
                changes.len() == 1 && !only_a_transactions(changes[0].0, changes[0].1),
                "{what} at {rev}: {changes:?}, which neither a single write nor a transaction made"
            );
            return None;
        };
        ensure!(
            seed,
            t.what != "doomed" && t.outcome != Outcome::Failed,
            "{what} at {rev}: {changes:?}, of a transaction that did not apply: {t:?}"
        );
        if let Outcome::Acked(r) = t.outcome {
            ensure!(
                seed,
                r == rev,
                "{what} at {rev}: {t:?} was acknowledged at {r}"
            );
        }
        Some(t)
    }

    /// The state holds `t` as applied at `rev`, or later writes explain its keys: a put is there
    /// at `rev` or later (the keys transactions put are never deleted), a delete is absent or
    /// written again later.
    fn whole(&self, seed: u64, what: &str, rows: &State, t: &Txn, rev: u64) {
        for (k, v) in &t.ops {
            let explained = match (rows.get(k.as_str()), v) {
                (Some((r, got)), Some(v)) => *r > rev || (*r == rev && *got == v.as_slice()),
                (Some((r, _)), None) => *r > rev,
                (None, v) => v.is_none(),
            };
            ensure!(
                seed,
                explained,
                "{what} holds {k} as {:?}, not all of {t:?} at {rev}",
                rows.get(k.as_str())
            );
        }
    }

    /// 11 to 14 on a replica's state that holds every entry up to `asof` and no other, its
    /// entries up to `durable` the cluster's own (a forced copy's tail may be another leader's).
    fn check_state(
        &self,
        seed: u64,
        what: &str,
        rows: &State,
        asof: u64,
        durable: u64,
        known: &Known,
    ) {
        let upto = asof.min(durable);
        // 11.
        let mut at: BTreeMap<u64, Vec<KeyChange>> = BTreeMap::new();
        for (k, (r, v)) in rows {
            at.entry(*r).or_default().push((k, Some(*v)));
        }
        // Rows at one revision are its puts (its deletes leave none).
        for (rev, changes) in &at {
            if let Some(t) = self.revision(seed, what, *rev, changes) {
                self.whole(seed, what, rows, t, *rev);
            }
        }
        for t in &self.hist.txns {
            if let Outcome::Acked(r) = t.outcome
                && r <= upto
            {
                self.whole(seed, what, rows, t, r);
            }
        }

        // 12.
        let mut places: BTreeMap<&[u8], usize> = BTreeMap::new();
        for (k, (_, v)) in rows {
            if k.starts_with("tkt-") || k.starts_with("rdm-") {
                *places.entry(v).or_default() += 1;
            }
        }
        for (v, n) in &places {
            ensure!(seed, *n == 1, "{what}: the ticket {v:?} is in {n} places");
        }
        for w in &self.hist.writes {
            if let (None, Outcome::Acked(r), Some(v)) = (w.txn, w.outcome, &w.value)
                && w.key.starts_with("tkt-")
                && r <= upto
            {
                ensure!(
                    seed,
                    places.contains_key(v.as_slice()),
                    "{what}: the ticket {} made at {r} is nowhere",
                    w.key
                );
            }
        }

        // 13.
        let accounts: Vec<u64> = (0..ACCOUNTS)
            .filter_map(|i| rows.get(account_name(i).as_str()).map(|(_, v)| balance(v)))
            .collect();
        ensure!(
            seed,
            accounts.is_empty()
                || (accounts.len() == ACCOUNTS
                    && accounts.iter().sum::<u64>() == ACCOUNTS as u64 * START_BALANCE),
            "{what}: the accounts hold {accounts:?}"
        );

        // 14, guarded writes.
        for (k, (p, v)) in rows {
            if !k.starts_with("plc-") || *p > durable {
                continue;
            }
            let text = std::str::from_utf8(v).expect("a placement is text");
            let mut parts = text.splitn(3, ':');
            let (g, r, gv) = (parts.next(), parts.next(), parts.next());
            let (Some(g), Some(Ok(r)), Some(gv)) = (g, r.map(str::parse::<u64>), gv) else {
                panic!("sim seed {seed}: harness: a placement {text:?}");
            };
            let guard = format!("grd-{g}");
            ensure!(
                seed,
                r < *p,
                "{what}: {k} at {p} names {guard} at {r}, not before it"
            );
            let wrote = self.hist.writes.iter().any(|w| {
                w.key == guard
                    && w.value.as_deref() == Some(gv.as_bytes())
                    && match w.outcome {
                        Outcome::Acked(wr) => wr == r,
                        Outcome::Unknown => true,
                        Outcome::Failed => false,
                    }
            });
            ensure!(
                seed,
                wrote,
                "{what}: {k} at {p} names {guard} = {gv:?} at {r}, which no write of it was"
            );
            let changed = self.hist.writes.iter().find(|w| {
                w.key == guard && matches!(w.outcome, Outcome::Acked(wr) if r < wr && wr < *p)
            });
            ensure!(
                seed,
                changed.is_none(),
                "{what}: {k} at {p} was guarded by {guard} at {r}, which {changed:?} changed between"
            );
            if let Some(changes) = known.get(guard.as_str()) {
                let between: Vec<_> = changes.range(r + 1..*p).collect();
                ensure!(
                    seed,
                    between.is_empty(),
                    "{what}: {k} at {p} was guarded by {guard} at {r}, which changed between: \
                     {between:?}"
                );
                if let Some(seen) = changes.get(&r) {
                    ensure!(
                        seed,
                        seen.map(Vec::as_slice) == Some(gv.as_bytes()),
                        "{what}: {k} at {p} names {guard} = {gv:?} at {r}, known there as {seen:?}"
                    );
                }
            }
        }
    }

    /// 11 to 14 on the watch streams and on every state of the run.
    fn check(
        &self,
        seed: u64,
        by_rev: &BTreeMap<u64, &Vec<Ev>>,
        logs: &BTreeMap<NodeId, Vec<Item>>,
        dumps: &BTreeMap<NodeId, Dump>,
        known: &Known,
    ) {
        // 11 and 12 on the outcomes.
        let mut redeemed: BTreeMap<&str, Vec<&Txn>> = BTreeMap::new();
        for t in &self.hist.txns {
            ensure!(
                seed,
                t.what != "doomed" || !matches!(t.outcome, Outcome::Acked(_)),
                "a transaction bound to fail was acknowledged: {t:?}"
            );
            if t.what == "redeem" && matches!(t.outcome, Outcome::Acked(_)) {
                redeemed.entry(t.conds[0].0.as_str()).or_default().push(t);
            }
        }
        for (ticket, ts) in &redeemed {
            ensure!(
                seed,
                ts.len() == 1,
                "{ticket} was redeemed {} times: {ts:?}",
                ts.len()
            );
        }

        // 11 on the groups: all of one transaction, nothing else.
        for (rev, group) in by_rev {
            let changes: Vec<_> = group
                .iter()
                .map(|e| (e.key.as_str(), e.value.as_deref()))
                .collect();
            if let Some(t) = self.revision(seed, "a watch group", *rev, &changes) {
                let mut ops: Vec<_> = t
                    .ops
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_deref()))
                    .collect();
                ops.sort();
                ensure!(
                    seed,
                    ops == changes,
                    "the watch group at {rev} is {changes:?}, its transaction wrote {ops:?}"
                );
            }
        }

        // 14 on each gap-free stretch of each replica's watch stream.
        for (id, log) in logs {
            for seg in segments(log).iter().filter(|s| !s.is_empty()) {
                let lo = seg[0][0].revision;
                let mut last: BTreeMap<&str, (u64, bool)> = BTreeMap::new();
                for group in seg {
                    let rev = group[0].revision;
                    // The group itself was checked once for all replicas, above.
                    let owner = group
                        .iter()
                        .find_map(|e| self.owner(&e.key, e.value.as_deref()));
                    if let Some(t) = owner {
                        for (k, c) in &t.conds {
                            let held = match (last.get(k.as_str()), c) {
                                (Some((_, there)), Cond::Exists) => *there,
                                (Some((_, there)), Cond::Absent) => !*there,
                                (Some((r, there)), Cond::Revision(want)) => *there && r == want,
                                (None, Cond::Revision(want)) => *want < lo,
                                (None, _) => true,
                            };
                            ensure!(
                                seed,
                                held,
                                "replica {id}: {t:?} applied at {rev} though {k} was {:?} there",
                                last.get(k.as_str())
                            );
                        }
                    }
                    for e in group.iter() {
                        last.insert(e.key.as_str(), (rev, e.value.is_some()));
                    }
                }
            }
        }

        // 11 to 14 on every final state and every local view.
        for (id, dump) in dumps {
            let what = format!("the final state of member {id}");
            self.check_state(seed, &what, &state_of(dump), u64::MAX, u64::MAX, known);
        }
        for l in &self.hist.locals {
            let what = format!("a local view of replica {} at {:?}", l.replica, l.applied);
            let rows = l
                .rows
                .iter()
                .map(|(k, r, v)| (k.as_str(), (*r, v.as_slice())))
                .collect();
            self.check_state(seed, &what, &rows, l.applied.unwrap_or(0), u64::MAX, known);
        }
    }
}
// ---------------------------------------------------------------- entry points

fn run_in_runtime(seed: u64, config: fn() -> Config) -> Report {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(run_seed(seed, config))
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn selected_seeds() -> Vec<u64> {
    match (env_u64("TORNGAT_SIM_SEED"), env_u64("TORNGAT_SIM_SEEDS")) {
        (Some(s), _) => vec![s],
        (None, Some(n)) => (0..n).collect(),
        (None, None) => (0..8).collect(),
    }
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "non-string panic".into())
}

/// The default configuration of the simulation.
#[test]
fn simulation() {
    run_seeds(sim_config);
}

/// The same simulation, with the same invariants, under the production values that matter
/// (pre-vote on, 16 entries per append).
#[test]
fn simulation_with_production_settings() {
    run_seeds(production_config);
}

/// Runs the selected seeds under `config`, and prints the `TORNGAT_SIM_DETERMINISM` report if
/// asked.
fn run_seeds(config: fn() -> Config) {
    let started = Instant::now();
    let seeds = selected_seeds();
    let threads = env_u64("TORNGAT_SIM_THREADS")
        .map(|n| n as usize)
        .or_else(|| std::thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
        .clamp(1, seeds.len().max(1));
    let next = AtomicUsize::new(0);
    let failed = Mutex::new(Vec::new());
    let recovered = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(&seed) = seeds.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let t = Instant::now();
                    match catch_unwind(AssertUnwindSafe(|| run_in_runtime(seed, config))) {
                        Ok(report) => {
                            eprintln!("sim seed {seed}: ok in {:.1}s", t.elapsed().as_secs_f64());
                            lock(&recovered).push((seed, report.recovered));
                        }
                        Err(p) => {
                            eprintln!("sim seed {seed}: FAILED: {}", panic_message(&*p));
                            lock(&failed).push(seed);
                        }
                    }
                }
            });
        }
    });
    eprintln!(
        "sim: {} seeds on {threads} threads in {:.1}s",
        seeds.len(),
        started.elapsed().as_secs_f64()
    );
    let mut recovered = recovered
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    recovered.sort_unstable_by_key(|(seed, _)| *seed);
    let with = |f: fn(&Recovered) -> bool| {
        recovered
            .iter()
            .filter(|(_, r)| f(r))
            .map(|(seed, _)| *seed)
            .collect::<Vec<_>>()
    };
    let (tail, membership) = (with(|r| r.tail > 0), with(|r| r.tail_membership));
    eprintln!(
        "sim: recovery forced on {} seeds, {} with a tail past the applied entry {tail:?}, {} \
         with a membership in it {membership:?}",
        recovered.len(),
        tail.len(),
        membership.len()
    );
    let mut failed = failed.into_inner().unwrap_or_else(PoisonError::into_inner);
    failed.sort_unstable();
    assert!(
        failed.is_empty(),
        "failed seeds: {failed:?} (rerun with TORNGAT_SIM_SEED=<seed>)"
    );

    if std::env::var_os("TORNGAT_SIM_DETERMINISM").is_some() && !seeds.is_empty() {
        let seed = seeds[0];
        let (a, b) = (run_in_runtime(seed, config), run_in_runtime(seed, config));
        let common = a
            .schedule
            .iter()
            .zip(&b.schedule)
            .take_while(|(x, y)| x == y)
            .count();
        eprintln!(
            "determinism seed {seed}: schedule steps equal for the first {common} of {}/{}; \
             client intents hash equal {}, history hash equal {}; \
             run A acked/failed/unknown {}/{}/{}, run B {}/{}/{}",
            a.schedule.len(),
            b.schedule.len(),
            a.intents_hash == b.intents_hash,
            a.history_hash == b.history_hash,
            a.acked,
            a.failed,
            a.unknown,
            b.acked,
            b.failed,
            b.unknown,
        );
    }
}

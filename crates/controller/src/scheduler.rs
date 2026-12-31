//! Minimal scheduler: place each pending, desired-running instance on the live compute node with
//! the most free memory that can fit it, and where its volumes are or fit. Topology-aware placement
//! (claims, NUMA) comes later. An instance being deleted is never placed nor moved, and counts on
//! its node until it is removed.
//!
//! The scheduler is a loop of its own on every controller ([`run`], #157 PR B1, owner's decision
//! Q335 b), started and ended with [`crate::Controller::run_scheduler`]. It reaches the store only
//! through the scheduling caller's handle ([`Sched`], #144 S2-4b): its barriers and placements
//! carry its run and its view's number (the fence, owner's decision Q402 a). Each pass confirms the lead
//! first, then decides only from a settled view of the nodes and the instances ([`view`]), and
//! pins every placement to the lead that view was built in. The same pass completes the
//! operations its view holds as due, beside its placements (#157 PR B2, Q357 b); and after a new
//! lead it places nothing until the nodes that take instances were heard in it, or for at most
//! the controller's hold ([`crate::PLACEMENT_HOLD`], Q299 b). What it places, it also starts: the
//! starts that customers ask are answered in the same passes ([`starts`], #145).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use torngat_api::Name;
use torngat_api::compute::{Instance, InstancePhase};
use torngat_api::node::Node;
use torngat_seam::Fence;
use torngat_seam::holds::Suspended;
use torngat_store::{LeadToken, MAX_LIST, StoreError};
use uuid::Uuid;

use crate::disks::{self, World};
#[cfg(test)]
use crate::keys;
use crate::node_refs::{self, Placed};
use crate::ops::{COMPLETE_CAP, Completions};
use crate::{Sched, listening_since};

mod decide;
mod starts;
mod view;
use decide::Candidates;
use view::{HoldLine, Memory, Slot, Why};
pub(crate) use view::{SchedulerState, Views};

#[derive(Debug, thiserror::Error)]
pub enum ScheduleError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] torngat_store::KeyError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The task of a placement's write did not end (a panic): its outcome is unknown.
    #[error("a placement's write did not end: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// The leader could not build its view (the store answered no confirmation, barrier or read
    /// in time, or failed): nothing was placed. The scheduler is paused until it can
    /// ([`SchedulerState::Paused`]).
    #[error("the scheduler's view could not be settled: {0}")]
    NotSettled(#[source] StoreError),
}

/// Reads every object under a prefix, page by page.
pub(crate) async fn list_all(
    kv: &impl torngat_store::Kv,
    prefix: &torngat_store::Prefix,
) -> Result<Vec<(torngat_store::Key, torngat_store::Versioned)>, StoreError> {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = kv.list(prefix, after.as_ref(), MAX_LIST).await?;
        let full = page.len() == MAX_LIST;
        after = page.last().map(|(k, _)| k.clone());
        out.extend(page);
        if !full {
            return Ok(out);
        }
    }
}

fn node_memory_mib(n: &Node) -> u64 {
    n.status
        .inventory
        .numa_nodes
        .iter()
        .map(|z| z.memory_bytes / (1024 * 1024))
        .sum()
}

/// Most instances on one node: what a node holds of one kind (`torngat_proto::sync`). A node
/// that is full gets no more, so that it never refuses what it is sent.
pub const MAX_INSTANCES_PER_NODE: usize = torngat_proto::sync::MAX_OBJECTS_PER_KIND;

/// One scheduling pass, as the scheduler's loop makes it ([`pass`]). Returns the number of
/// instances placed. `world` is what a disks pass read; without it (an object that does not
/// decode), instances with disks wait. For tests and passes called directly: the loop takes the
/// `World` the round hands it.
pub async fn schedule_once(s: &Sched, world: Option<&World>) -> Result<usize, ScheduleError> {
    schedule_with(s, world, MAX_INSTANCES_PER_NODE).await
}

/// [`schedule_once`] with at most `max_per_node` instances on a node.
async fn schedule_with(
    s: &Sched,
    world: Option<&World>,
    max_per_node: usize,
) -> Result<usize, ScheduleError> {
    pass(s, None, Lane::Given(world), max_per_node, &Instant::now).await
}

/// The pass of [`schedule_with`] from `nodes`, as [`read_nodes`] read them, instead of the
/// view's (a test gives it a reading older than a write made since). The instances still come
/// from the view.
#[cfg(test)]
async fn schedule_from(
    s: &Sched,
    nodes: Vec<(Node, u64)>,
    world: Option<&World>,
    max_per_node: usize,
) -> Result<usize, ScheduleError> {
    pass(
        s,
        Some(nodes),
        Lane::Given(world),
        max_per_node,
        &Instant::now,
    )
    .await
}

/// Each node record with the revision it was read at: a placement is written on the condition
/// that its node's record is still at that revision (#181, owner's decision Q182 a). Named by its
/// key ([`crate::node_refs::node_name`]), as everywhere a node is looked up by name. For the
/// tests, which give a pass an older reading ([`schedule_from`]).
#[cfg(test)]
async fn read_nodes(s: &Sched) -> Result<Vec<(Node, u64)>, ScheduleError> {
    Ok(list_all(&s.seam, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(k, v)| decode_node(&k, &v))
        .collect())
}

/// The node of a record and the revision it was read at; none for a record that does not decode.
#[cfg(test)]
fn decode_node(key: &torngat_store::Key, v: &torngat_store::Versioned) -> Option<(Node, u64)> {
    node_of(key, &v.value, v.revision)
}

/// The node of the record `value` under `key`, written at `revision`; none if it does not decode.
fn node_of(key: &torngat_store::Key, value: &[u8], revision: u64) -> Option<(Node, u64)> {
    let mut n: Node = serde_json::from_slice(value).ok()?;
    n.metadata.name = crate::node_refs::node_name(key)?;
    Some((n, revision))
}

/// Most placements written and not answered yet on a controller (#157, owner's decision Q297 a+):
/// the store groups writes made together into one disk sync, so a pass no longer waits for each.
/// The lab run of #157 picks the value.
const WINDOW: usize = torngat_seam::bounds::PLACE_WINDOW;

/// How often the passes' counts reach the log, when any moved (#157): as the write budget's.
const PASS_LOG_EVERY: Duration = crate::write_budget::LOG_EVERY;

/// A controller's placement writes not answered yet, across passes: each holds one of
/// [`WINDOW`] permits until its store call ends. A pass waits for all of them (the gate) before
/// it builds or uses its view, so that a barrier is sent only after every earlier placement was
/// sent, and the view counts what the earlier passes placed, also those of a pass stopped with
/// writes in flight (whose writes are left to end, not stopped).
///
/// A write whose store call ended with an unknown outcome (`Unavailable` when the store does not
/// commit within its write timeout, or `Closed`, `Raft`, `Io`) can still commit after its call
/// ended: its room stays counted for the rest of its pass, and the view is no longer settled, so
/// the next pass builds a new one behind a barrier (#157 PR B1).
///
/// The wait holds the pass. A write's permit is held for its store write (at most the store's
/// write timeout) and, after a first try refused because its node's record changed, for the read
/// of that record again (at most the store's read timeout), so the wait is at most the write
/// timeout plus the read timeout.
#[derive(Debug, Clone)]
pub(crate) struct Placing(
    Arc<Semaphore>,
    #[cfg(test)] Arc<std::sync::Mutex<Option<Arc<dyn hooks::Placement>>>>,
);

impl Default for Placing {
    fn default() -> Self {
        Self(
            Arc::new(Semaphore::new(WINDOW)),
            #[cfg(test)]
            Arc::default(),
        )
    }
}

/// A test's hold on the scheduler's store writes (spec #157 B, section 12: the store's own hooks
/// cannot hold one write and answer it at once).
#[cfg(test)]
pub(crate) mod hooks {
    use futures::future::BoxFuture;

    /// What a placement's write answers.
    pub(crate) type Answer = Result<super::node_refs::Placed, super::ScheduleError>;

    pub(crate) trait Placement: Send + Sync + std::fmt::Debug {
        /// Awaited just before each store write of the scheduler.
        fn before_write(&self) -> BoxFuture<'static, ()>;
        /// Answers a placement in place of its write, `real`, which it may hold or let go.
        fn place(&self, real: BoxFuture<'static, Answer>) -> BoxFuture<'static, Answer>;
        /// Awaited once a view's watch is opened, before its barrier.
        fn subscribed(&self) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }
}

impl Placing {
    /// Puts `hook` on the scheduler's store writes (tests).
    #[cfg(test)]
    pub(crate) fn set_hook(&self, hook: Arc<dyn hooks::Placement>) {
        *self
            .1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    #[cfg(test)]
    fn hook(&self) -> Option<Arc<dyn hooks::Placement>> {
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Once every write taken before is answered.
    async fn answered(&self) {
        // Never closed: an error cannot happen, and would only mean there is nothing to wait for.
        let _all = self.0.acquire_many(WINDOW as u32).await;
    }

    /// A place for one more write, once there is one.
    async fn permit(&self) -> Option<OwnedSemaphorePermit> {
        self.0.clone().acquire_owned().await.ok()
    }
}

/// Whether a placement's write that answered an error may still land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing was written and nothing will be: its room is given back.
    Refused,
    /// It may still be committed: its room stays counted, and the view is no longer settled.
    Unknown,
}

/// The outcome of a placement whose write answered `e`. Every kind is named, so that a new one
/// must be classified to compile.
pub(crate) fn outcome(e: &ScheduleError) -> Outcome {
    match e {
        ScheduleError::Store(e) | ScheduleError::NotSettled(e) => store_outcome(e),
        // Made before anything is sent.
        ScheduleError::Key(_) | ScheduleError::Json(_) => Outcome::Refused,
        ScheduleError::Task(_) => Outcome::Unknown,
    }
}

/// [`outcome`] of a store error: definite refusals (`NotLeader` is answered only before the entry
/// is appended; `Refused`, a handle's list check or its fence, before anything is sent;
/// `SetTooLarge` is a read's, no write's answer; `UidNotIssued` and those of the quotas the customers'
/// API's alone), or unknown outcomes (`Unavailable`, `Closed`, `Raft`, `Io`, see
/// [`StoreError::Unavailable`]; `WatchLagged` is no write's answer, and is taken as unknown).
pub(crate) fn store_outcome(e: &StoreError) -> Outcome {
    match e {
        StoreError::ValueTooLarge
        | StoreError::PreconditionFailed { .. }
        | StoreError::ConditionFailed { .. }
        | StoreError::InvalidTransaction(_)
        | StoreError::TransactionTooLarge
        | StoreError::NotLeader { .. }
        | StoreError::Refused(_)
        | StoreError::SetTooLarge(_)
        | StoreError::UidNotIssued
        | StoreError::QuotaExceeded(_)
        | StoreError::QuotaUnreadable { .. }
        | StoreError::QuotaBusy => Outcome::Refused,
        StoreError::WatchLagged
        | StoreError::Closed
        | StoreError::Unavailable
        | StoreError::Raft(_)
        | StoreError::Io(_) => Outcome::Unknown,
    }
}

/// Where a pass gets its `World` (instances with disks).
#[derive(Clone, Copy)]
enum Lane<'a> {
    /// Given by its caller (tests).
    Given(Option<&'a World>),
    /// The one the round handed over, if it was read in the pass's lead ([`Views::take_world`]).
    Handed,
}

/// The scheduler's loop (spec #157 B, 4.3): a pass, then at once another if it placed or
/// completed something or answered a start, else one after `every`. It runs on every controller; a pass on one that does not lead ends at
/// its confirmation. When it ends (dropped with [`crate::Controller::run_scheduler`]), the view and its
/// feed are dropped.
pub(crate) async fn run(s: Sched, every: Duration) {
    struct Forget(Views);
    impl Drop for Forget {
        fn drop(&mut self) {
            self.0.forget();
        }
    }
    let _forget = Forget(s.views.clone());
    loop {
        let passed = pass_counted(
            &s,
            None,
            Lane::Handed,
            MAX_INSTANCES_PER_NODE,
            &Instant::now,
        )
        .await;
        match passed {
            Ok(p) if p.placed + p.completed + p.started > 0 => {
                tokio::task::yield_now().await;
                continue;
            }
            Ok(_) => {}
            // Another controller leads, or this one is stopping; or the view could not be built,
            // which the paused state logs once a minute.
            Err(ScheduleError::Store(StoreError::NotLeader { .. } | StoreError::Closed))
            | Err(ScheduleError::NotSettled(_)) => {}
            Err(e) => tracing::warn!(error = %e, "scheduling pass failed"),
        }
        tokio::time::sleep(every).await;
    }
}

/// What a pass did: instances placed, operations completed, starts answered ([`starts`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Passed {
    pub(crate) placed: usize,
    pub(crate) completed: usize,
    pub(crate) started: usize,
}

/// [`pass_counted`]: the number of instances placed.
async fn pass(
    s: &Sched,
    nodes: Option<Vec<(Node, u64)>>,
    lane: Lane<'_>,
    max_per_node: usize,
    clock: &(dyn Fn() -> Instant + Sync),
) -> Result<usize, ScheduleError> {
    pass_counted(s, nodes, lane, max_per_node, clock)
        .await
        .map(|p| p.placed)
}

/// One pass (spec #157 B, 4.3), one at a time on a controller: the gate, its own confirmation of
/// the lead, a settled view of its lead (built, or caught up with the confirmation); then the
/// completion of the operations the view holds as due, at most [`COMPLETE_CAP`], in their own
/// window, while it decides from one copy of the view, each placement pinned to the lead, unless
/// the hold after a new lead holds it. `nodes`, if given, are used instead of the view's (a test
/// gives an older reading); `clock` is the leader's clock, for the paused state and the hold.
async fn pass_counted(
    s: &Sched,
    nodes: Option<Vec<(Node, u64)>>,
    lane: Lane<'_>,
    max_per_node: usize,
    clock: &(dyn Fn() -> Instant + Sync),
) -> Result<Passed, ScheduleError> {
    let mut memory = s.views.pass().await;
    let began = Instant::now();
    // The gate first (it makes no store call): the confirmation's read index is then taken after
    // every placement call of this controller ended, so a view that holds every change up to it
    // holds every placement that landed.
    s.placing.answered().await;
    let gated = Instant::now();
    // Nothing before it: no watch, no barrier, no read. On a controller that does not lead it
    // answers at once, from memory; a leader just deposed with placements in flight first waits
    // at the gate for them to end (at most the store's write timeout plus its read timeout), with
    // no store call of its own.
    let (lead, index) = match confirm(s).await {
        Ok(confirmed) => confirmed,
        Err(e @ (StoreError::NotLeader { .. } | StoreError::Closed)) => {
            lost(s, &mut memory);
            return Err(e.into());
        }
        Err(e) => {
            s.views.drop_view();
            memory.pause.unsettled(clock());
            return Err(paused(s, &mut memory, clock(), e));
        }
    };
    let confirmed = Instant::now();
    if memory.confirmed(&lead, clock()) {
        restart_counts(&mut memory);
    }
    let number = settled_view(s, &lead, index, &mut memory, clock).await?;
    let counts = &mut memory.counts;
    counts.passes += 1;
    counts.gate += gated - began;
    counts.confirm += confirmed - gated;
    counts.catch_up += confirmed.elapsed();
    // Not held: a completion places nothing. Taken first, so that they run while it places.
    let due = s.views.due(number, &lead, COMPLETE_CAP).unwrap_or_default();
    let completing = Completions::start(s, due);
    let mut started = Ok(0);
    let placed = match held(s, &mut memory, number, clock) {
        Some(since) => {
            let waiting = SchedulerState::Paused {
                reason: view::WAITING_FOR_NODES,
                since,
                tries: 0,
            };
            s.views.set_state(waiting, clock());
            Ok(0)
        }
        None => {
            s.views.set_state(SchedulerState::Placing, clock());
            let from = hold_from(s, &memory);
            let young = |(since, limit)| clock().saturating_duration_since(since) < limit;
            let of = starts::Lead {
                token: lead,
                from,
                young: from.zip(s.placement_hold).is_some_and(young),
            };
            let mut granted = HashMap::new();
            started = starts::answer(s, of, number, COMPLETE_CAP, &mut granted).await;
            let input = (nodes, granted, lane);
            // A store that did not answer them would not answer the placements either.
            match &started {
                Ok(_) => place(s, lead, number, input, max_per_node, &mut memory).await,
                Err(_) => Ok(0),
            }
        }
    };
    let (completed, failed) = completing.end().await;
    if let Some(e) = failed {
        tracing::warn!(error = %e, "an operation's completion failed: tried again at the next pass");
    }
    memory.counts.completed += completed as u64;
    memory.counts.longest_pass = memory.counts.longest_pass.max(began.elapsed());
    if let Some((counts, window)) = memory.take_counts(Instant::now(), PASS_LOG_EVERY) {
        log_passes(&counts, window);
    }
    Ok(Passed {
        placed: placed?,
        completed,
        started: started?,
    })
}

/// The start of the hold that a pass decides over, if there is one: never one read later, so that an
/// opening of the liveness source since then counts.
fn hold_from(s: &Sched, memory: &Memory) -> Option<Instant> {
    s.placement_hold
        .and(memory.lead.as_ref().map(|l| l.hold.since))
}

/// Whether the hold after a new lead (#157 PR B2, owner's decisions Q299 b, Q362 b) holds this
/// pass: the controller has a hold, it is not over for the lead, and some `active` node of the
/// view `number` that takes instances was not heard since the lead began, which was less than
/// the hold ago. Since when it holds, if it does. It delays placements, never widens them.
///
/// The lead's start is the later of its first confirmation and the liveness source's opening
/// (`listening_since`, #144 S2-4c, owner's decision Q311 a), the one form of the rule the
/// reachability pass counts its minute by: an opening later than the hold's start, whenever it is
/// read (at the lead's first confirmation too: #144 S2-8a, the S2-4c review's case), starts the
/// hold again from it; while the source cannot tell, the hold holds.
fn held(
    s: &Sched,
    memory: &mut Memory,
    number: u64,
    clock: &(dyn Fn() -> Instant + Sync),
) -> Option<Instant> {
    let (Some(limit), Some(lead)) = (s.placement_hold, memory.lead.as_mut()) else {
        return None;
    };
    let hold = &mut lead.hold;
    let Some(opened) = s.live.since() else {
        return Some(*lead.blind.get_or_insert_with(|| {
            tracing::warn!(
                reason = view::WAITING_FOR_NODES,
                "the liveness source cannot tell since when it listens: the scheduler places \
                 nothing until it can"
            );
            if hold.is_over() { clock() } else { hold.since }
        }));
    };
    if lead.blind.take().is_some() {
        tracing::info!(
            "the liveness source tells again since when it listens: the hold counts from it"
        );
    }
    // The later of the two: only a later start restarts it.
    if let Some(from) = listening_since(Some(hold.since), Some(opened))
        && from > hold.since
    {
        *hold = view::Hold::new(from);
    }
    if hold.is_over() {
        return None;
    }
    // The view gone since (replaced by its feed's end): its nodes cannot be counted, so the hold
    // is decided by its time alone, and not ended (the next pass, from a new view, ends it).
    // Either way nothing is placed from a gone view.
    let Some(takers) = s.views.takers(number) else {
        return (clock().saturating_duration_since(hold.since) < limit).then_some(hold.since);
    };
    let unheard = takers
        .iter()
        .filter(|u| {
            s.live
                .last_heard(**u)
                .is_none_or(|heard| heard < hold.since)
        })
        .count();
    let (holds, line) = hold.holds(clock(), unheard, limit);
    if let Some(line) = line {
        log_hold(line, limit);
    }
    holds.then_some(hold.since)
}

/// What [`place`] decides from beside the view: the nodes, if they are given, the memory that the pass's
/// starts took on each node ([`starts::answer`]), and the instances with disks.
type Input<'a> = (Option<Vec<(Node, u64)>>, HashMap<Uuid, u64>, Lane<'a>);

/// The placements of a pass (spec #157 B, 4.3 from step 4), from the view `number` of `lead`. With
/// a hold set, it ends once the liveness source opened after the hold's start, or cannot tell
/// (#144 S2-8c): the nodes not heard again yet would only look dead, and all that is left would go
/// to the few that were. The next pass holds for them ([`held`]). `granted` is the memory, by node, that
/// the pass's starts took: counted beside what the view says, which may hold some of them by now (then
/// twice, for this pass alone).
async fn place(
    s: &Sched,
    lead: LeadToken,
    number: u64,
    (nodes, granted, lane): Input<'_>,
    max_per_node: usize,
    memory: &mut Memory,
) -> Result<usize, ScheduleError> {
    let from = hold_from(s, memory);
    let counts = &mut memory.counts;
    let handed;
    let world = match lane {
        Lane::Given(w) => w,
        Lane::Handed => {
            handed = s.views.take_world(&lead);
            handed.as_ref()
        }
    };
    // Changed by its feed since: built again at the next pass.
    let copying = Instant::now();
    let Some((
        nodes,
        Tally {
            mut used,
            count,
            pending,
        },
    )) = s.views.snapshot(number, nodes)
    else {
        return Ok(0);
    };
    for (node, mem) in granted {
        *used.entry(node).or_default() += mem;
    }
    counts.copy += copying.elapsed();
    counts.max_pending = counts.max_pending.max(pending.len() as u64);
    if pending.is_empty() {
        return Ok(0);
    }
    let deciding = Instant::now();
    // An instance with disks is decided only from a `World` that lists it (spec 4.6).
    let listed: HashSet<Uuid> = world
        .map(|w| w.instances.iter().map(|i| i.metadata.uid).collect())
        .unwrap_or_default();
    let mut burst = Burst {
        s,
        nodes: &nodes,
        world,
        lead,
        number,
        cands: Candidates::new(&nodes, used, count, max_per_node),
        writes: JoinSet::new(),
        placed: 0,
        failed: None,
        counts,
        deciding,
    };
    for (key, rev, inst) in pending {
        while burst.writes.len() >= WINDOW {
            burst.settle().await;
        }
        if burst.failed.is_some() || !s.seam.view().believes_leader() {
            break;
        }
        let no_disks = inst.spec.boot_disk.is_none() && inst.spec.disks.is_empty();
        let needs = match world {
            _ if no_disks => disks::Needs::default(),
            Some(w) if listed.contains(&inst.metadata.uid) => match disks::needs(w, &inst) {
                Ok(n) => n,
                Err(problem) => {
                    disks::tell(s, &inst, &problem).await?;
                    continue;
                }
            },
            // No `World`, or one read before the instance was made: it waits, untold.
            _ => continue,
        };
        let mem = inst.spec.memory_mib;
        let best = burst.cands.best(mem, |p| {
            // Liveness is asked now, for this decision, and not kept from before.
            s.live.is_live(nodes[p].0.metadata.uid) && volumes_ok(world, &needs, &nodes[p].0)
        });
        // After liveness was asked, so that no answer of a table opened since is used.
        if from.is_some_and(|f| s.live.since().is_none_or(|opened| opened > f)) {
            break;
        }
        let Some(pos) = best else {
            continue;
        };
        let (node, node_rev) = (&nodes[pos].0, nodes[pos].1);
        let (name, uid) = (&node.metadata.name, node.metadata.uid);
        // Its volumes first: an instance on a node always has them there. `attach_all` is awaited
        // here, one instance at a time (#157, owner's decision Q300 a); the placement write that
        // follows goes into the window like any other, so one instance's placement may still be
        // in flight while the next instance's `attach_all` runs.
        if let (Some(w), false) = (world, no_disks)
            && let Err(problem) = disks::attach_all(s, w, &inst, (name, uid)).await
        {
            disks::tell(s, &inst, &problem).await?;
            continue;
        }
        let mut inst = Instance::clone(&inst);
        inst.status.node = Some(name.clone());
        inst.status.node_uid = Some(uid);
        inst.status.parked = false;
        inst.status.phase = InstancePhase::Scheduled;
        inst.metadata.etag = None;
        let value = serde_json::to_vec(&inst)?;
        burst.cands.assume(pos, mem);
        let w = Write {
            pos,
            mem,
            key,
            rev,
            value,
            needs,
            again: true,
        };
        burst.write(node_rev, w).await;
    }
    while !burst.writes.is_empty() {
        burst.settle().await;
    }
    match burst.failed.take() {
        Some(e) => Err(e),
        None => Ok(burst.placed),
    }
}

/// The lead is over: the view, its feed, the `World` and the state are dropped, and the paused
/// state and the hold start again (a pause or a hold of the next lead is its own).
fn lost(s: &Sched, memory: &mut Memory) {
    s.views.forget();
    memory.pause = view::Pause::default();
    memory.lead = None;
    restart_counts(memory);
}

/// A lead lost or begun: the passes' counts so far are logged, if any moved, and the next start
/// from zero (#157: each lead's counts are its own).
fn restart_counts(memory: &mut Memory) {
    if let Some((counts, window)) = memory.restart_counts(Instant::now()) {
        log_passes(&counts, window);
    }
}

/// The pass's own confirmation of the lead: the lead it confirmed, and the confirmation's read
/// index (every write answered before it, the earlier passes' placements included, is at or
/// below it).
async fn confirm(s: &Sched) -> Result<(LeadToken, u64), StoreError> {
    let index = s.seam.confirm_leader_index().await?;
    Ok((s.seam.lead_token().await?, index))
}

/// The number of a settled view of `lead` that holds every change up to `index`, the pass's
/// confirmation: the one held, once its feed has caught up, or one built now (spec 4.2, 4.3
/// step 3).
async fn settled_view(
    s: &Sched,
    lead: &LeadToken,
    index: u64,
    memory: &mut Memory,
    clock: &(dyn Fn() -> Instant + Sync),
) -> Result<u64, ScheduleError> {
    let why = match s.views.settled(lead) {
        Ok(number) => {
            let by = tokio::time::Instant::now() + torngat_store::READ_TIMEOUT;
            if s.views.synced(number, index, by).await {
                return Ok(number);
            }
            // Its feed may have unsettled it meanwhile (a lag, an end): that reason holds.
            s.views.unsettle(number, Why::Behind).unwrap_or(Why::Behind)
        }
        Err(why) => why,
    };
    memory.pause.unsettled(clock());
    match view::build(s, lead).await {
        Ok(number) => {
            memory.settles.count(why);
            tracing::info!(why = ?why, settles = %memory.settles, "the scheduler's view was built");
            if let Some(line) = memory.pause.settled(clock()) {
                log(line, view::STORE_UNANSWERED, &memory.settles);
            }
            Ok(number)
        }
        Err(ScheduleError::Store(e @ (StoreError::NotLeader { .. } | StoreError::Closed))) => {
            lost(s, memory);
            Err(e.into())
        }
        Err(ScheduleError::Store(e)) => Err(paused(s, memory, clock(), e)),
        Err(e) => Err(e),
    }
}

/// A build of the view (or the confirmation before it) failed with `e` at `now`: the scheduler
/// is paused, and says so when a line is due. A refusal of the handle (`StoreError::Refused`) is
/// its fence's, not a store that does not answer (#144 S2-4b): it is paused the same way, and its
/// line says so.
fn paused(s: &Sched, memory: &mut Memory, now: Instant, e: StoreError) -> ScheduleError {
    memory.settles.failed += 1;
    let (state, line) = memory.pause.failed(now);
    s.views.set_state(state, now);
    if let Some(line) = line {
        if matches!(e, StoreError::Refused(_)) {
            log(line, view::FENCE_REFUSED, &memory.settles);
            tracing::warn!(error = %e,
                "the scheduling handle refused a call of the view's confirmation or build: its \
                 fence (run replaced or a later view asked), or a call off its lists");
        } else {
            log(line, view::STORE_UNANSWERED, &memory.settles);
            tracing::warn!(error = %e, "the scheduler's view could not be built");
        }
    }
    ScheduleError::NotSettled(e)
}

/// Logs `line` of a pause for `reason`, with the builds of the view so far. The first line says
/// what the reason means: a call of the view's confirmation or build that the scheduling handle
/// refused (any `StoreError::Refused`: its fence, or its lists) is not a slow store.
fn log(line: view::Line, reason: &str, settles: &view::Settles) {
    match line {
        view::Line::Paused { tries } if reason == view::FENCE_REFUSED => tracing::warn!(
            reason,
            tries,
            %settles,
            "the scheduler is paused: the scheduling handle refused a call of the view's \
             confirmation or build (its fence: run replaced or a later view asked; or a call off \
             its lists), nothing is placed until a view is built again"
        ),
        view::Line::Paused { tries } => tracing::warn!(
            reason,
            tries,
            %settles,
            "the scheduler is paused: the store answers no barrier or read in time, nothing is placed"
        ),
        view::Line::Still { paused_for, tries } => tracing::warn!(
            reason,
            paused_for_s = paused_for.as_secs(),
            tries,
            %settles,
            "the scheduler is still paused: nothing is placed"
        ),
        view::Line::Resumed { paused_for, tries } => tracing::info!(
            reason,
            paused_for_s = paused_for.as_secs(),
            tries,
            %settles,
            "the scheduler places again"
        ),
    }
}

/// Logs what the passes did in `window` (seconds, to the millisecond), as the write budget does:
/// counts and durations only, never a node, an instance or a project (#157).
fn log_passes(c: &view::PassCounts, window: Duration) {
    tracing::info!(
        window_s = window.as_millis() as f64 / 1000.0,
        passes = c.passes,
        placed = c.placed,
        node_changed = c.node_changed,
        retried_placed = c.retried_placed,
        retry_refused = c.retry_refused,
        instance_changed = c.instance_changed,
        unknown = c.unknown,
        left_in_flight = c.left_in_flight,
        completed = c.completed,
        max_pending = c.max_pending,
        longest_pass_ms = c.longest_pass.as_millis() as u64,
        gate_ms = c.gate.as_millis() as u64,
        confirm_ms = c.confirm.as_millis() as u64,
        catch_up_ms = c.catch_up.as_millis() as u64,
        copy_ms = c.copy.as_millis() as u64,
        decide_ms = c.decide.as_millis() as u64,
        "scheduler passes (counts and durations only)"
    );
}

/// Logs `line` of the hold, of at most `limit`: after a new lead, or a new opening of the liveness
/// source under a standing one (the stream's client logs each), so it names neither. Counts only,
/// never a node.
fn log_hold(line: HoldLine, limit: Duration) {
    let reason = view::WAITING_FOR_NODES;
    match line {
        HoldLine::Waits { nodes } => tracing::info!(
            reason,
            nodes,
            hold_s = limit.as_secs(),
            "the scheduler waits for the nodes that take instances to be heard before it places"
        ),
        HoldLine::Over { unheard: 0, waited } => tracing::info!(
            reason,
            waited_ms = waited.as_millis(),
            "the scheduler places: every node that takes instances was heard"
        ),
        HoldLine::Over { unheard, waited } => tracing::info!(
            reason,
            unheard,
            waited_ms = waited.as_millis(),
            "the scheduler places: its hold ran out with nodes not heard"
        ),
    }
}

/// Whether what an instance's volumes ask (`needs`) allows node `n`, beyond what the core decides.
fn volumes_ok(world: Option<&World>, needs: &disks::Needs, n: &Node) -> bool {
    let (name, uid) = (&n.metadata.name, n.metadata.uid);
    needs
        .node
        .as_ref()
        .is_none_or(|(x, u)| (x, *u) == (name, uid))
        && (needs.pending.is_empty()
            || world.is_some_and(|w| disks::fits(w, (name, uid), &needs.pending)))
}

/// A placement decided and counted on its node, its write in flight.
struct Write {
    /// Its node, by position in the pass's reading.
    pos: usize,
    /// The instance's memory, MiB, as counted on the node.
    mem: u64,
    /// The instance, the revision it was read at, and its value placed.
    key: torngat_store::Key,
    rev: u64,
    value: Vec<u8>,
    needs: disks::Needs,
    /// Whether "node changed" may be tried once more.
    again: bool,
}

/// What a placement's write gave.
enum Answer {
    /// Written.
    Done,
    /// The placement was refused, as `Placed` says (a node's record changed and was not read
    /// again, or the instance changed): nothing was written.
    Refused(Placed),
    /// The node's record changed: nothing was written, and the record of its name was read
    /// again (none: gone, or it does not decode), or that read failed.
    NodeRead(Result<Option<Box<(Node, u64)>>, ScheduleError>),
}

/// The placements of one pass, and their writes in flight.
struct Burst<'a> {
    s: &'a Sched,
    nodes: &'a [(Node, u64)],
    world: Option<&'a World>,
    /// The lead every placement is pinned to, and the view decided from.
    lead: LeadToken,
    number: u64,
    cands: Candidates,
    /// Left to end if the pass is dropped ([`Placing`]).
    writes: JoinSet<(Write, Result<Answer, ScheduleError>)>,
    placed: usize,
    /// The first error: nothing more is decided.
    failed: Option<ScheduleError>,
    /// What the pass counts for the log (#157).
    counts: &'a mut view::PassCounts,
    /// When the pass began to decide.
    deciding: Instant,
}

/// A pass dropped with writes in flight: they are left to end, and their answers are lost, so
/// the view is no longer settled. Its time deciding is counted here, so that a pass that ends
/// early (an error, or dropped) counts it too.
impl Drop for Burst<'_> {
    fn drop(&mut self) {
        if !self.writes.is_empty() {
            self.s.views.unsettle(self.number, Why::Dropped);
        }
        self.counts.left_in_flight += self.writes.len() as u64;
        self.counts.decide += self.deciding.elapsed();
        self.writes.detach_all();
    }
}

impl Burst<'_> {
    /// Sends `w`'s write, pinned to the pass's lead, once the controller has fewer than
    /// [`WINDOW`] in flight, on the condition that its node's record is still at `node_rev`
    /// (#181, Q182 a); a first try whose node's record changed reads that record again.
    async fn write(&mut self, node_rev: u64, w: Write) {
        let permit = self.s.placing.permit().await;
        let seam = self.s.seam.clone();
        let name = self.nodes[w.pos].0.metadata.name.clone();
        let lead = self.lead;
        let fence = Fence {
            run: self.s.run,
            view: self.number,
        };
        #[cfg(test)]
        let hook = self.s.placing.hook();
        self.writes.spawn(async move {
            let _permit = permit;
            let at = (w.key.clone(), w.rev);
            let real = {
                let (seam, name, value) = (seam.clone(), name.clone(), w.value.clone());
                async move {
                    node_refs::place_in(&seam, &lead, fence, &name, node_rev, at, value).await
                }
            };
            #[cfg(test)]
            let real: futures::future::BoxFuture<'static, hooks::Answer> = match &hook {
                Some(h) => {
                    h.before_write().await;
                    h.place(Box::pin(real))
                }
                None => Box::pin(real),
            };
            let answer = match real.await {
                Ok(Placed::Done) => Ok(Answer::Done),
                Ok(Placed::NodeChanged) if w.again => Ok(Answer::NodeRead(
                    node_refs::read_node(&seam, &name)
                        .await
                        .map(|read| read.map(Box::new)),
                )),
                Ok(refused) => Ok(Answer::Refused(refused)),
                Err(e) => Err(e),
            };
            (w, answer)
        });
    }

    /// Takes the next answer. Only the node's record changed (a report, its reachability), and
    /// still the same node and still fit: tried once more in this pass. A refusal gives the room
    /// back, and the next pass sees the instance again (changed by its user, or still pending).
    /// An unknown answer keeps the room, makes the view unsettled and ends the pass; `NotLeader`
    /// (a lead over) gives the room back and ends it too.
    async fn settle(&mut self) {
        let Some(joined) = self.writes.join_next().await else {
            return;
        };
        let (w, answer) = match joined {
            Ok(done) => done,
            // Its write may have been sent: unknown, its room unknown too (kept).
            Err(e) => {
                self.counts.unknown += 1;
                self.s.views.unsettle(self.number, Why::Unknown);
                self.failed.get_or_insert(e.into());
                return;
            }
        };
        let read = match answer {
            Ok(Answer::Done) => {
                self.placed += 1;
                self.counts.placed += 1;
                self.counts.retried_placed += u64::from(!w.again);
                return;
            }
            Ok(Answer::NodeRead(read)) => {
                self.counts.node_changed += 1;
                match read {
                    Ok(read) => read.map(|b| *b),
                    Err(e) => {
                        self.failed.get_or_insert(e);
                        None
                    }
                }
            }
            Ok(Answer::Refused(refused)) => {
                let c = &mut *self.counts;
                *match (w.again, refused) {
                    // A second try: its placement was counted in `node_changed` at the first.
                    (false, _) => &mut c.retry_refused,
                    (true, Placed::ObjectChanged) => &mut c.instance_changed,
                    // Not answered so: a first try whose node changed is read again (`NodeRead`).
                    (true, _) => &mut c.node_changed,
                } += 1;
                None
            }
            Err(e) => {
                let unknown = outcome(&e) == Outcome::Unknown;
                // Refused by the handle: the fence (the view is not the current one) or a list
                // (a bug). Its room is given back; the next pass builds a view again (#144 S2-4b).
                let refused = matches!(e, ScheduleError::Store(StoreError::Refused(_)));
                self.failed.get_or_insert(e);
                if unknown {
                    self.counts.unknown += 1;
                    self.s.views.unsettle(self.number, Why::Unknown);
                    return;
                }
                if refused {
                    self.s.views.unsettle(self.number, Why::Refused);
                }
                None
            }
        };
        self.cands.release(w.pos, w.mem);
        let uid = self.nodes[w.pos].0.metadata.uid;
        if let Some((n, r)) = read
            && self.failed.is_none()
            && n.metadata.uid == uid
            && self.cands.takes_now(&n, self.s.live.is_live(uid), w.mem)
            && volumes_ok(self.world, &w.needs, &n)
        {
            self.cands.assume(w.pos, w.mem);
            self.write(r, Write { again: false, ..w }).await;
        }
    }
}

/// What the instances of a pass say, before any placement.
struct Tally {
    /// Memory committed per node id, and how many instances each holds.
    used: HashMap<Uuid, u64>,
    count: HashMap<Uuid, usize>,
    /// The instances to place, in key order, with their revision.
    pending: Vec<(torngat_store::Key, u64, Arc<Instance>)>,
}

/// Counts what is on each node, by the node's id (#181): an instance on no node counts on none.
/// An instance that does not decode may be on any node: it is not counted (a full node then
/// refuses one, which its operator sees).
#[cfg(test)]
fn tally(
    nodes: &[(Node, u64)],
    instances: Vec<(torngat_store::Key, torngat_store::Versioned)>,
) -> Tally {
    tally_suspended(nodes, instances, &Suspended::default())
}

/// [`tally`] under the suspensions `suspended`.
#[cfg(test)]
fn tally_suspended(
    nodes: &[(Node, u64)],
    instances: Vec<(torngat_store::Key, torngat_store::Versioned)>,
    suspended: &Suspended,
) -> Tally {
    let uids: HashMap<Name, Uuid> = nodes
        .iter()
        .map(|(n, _)| (n.metadata.name.clone(), n.metadata.uid))
        .collect();
    let slots: Vec<(torngat_store::Key, Slot)> = instances
        .into_iter()
        .filter_map(|(k, v)| Slot::of(&k, v.revision, &v.value).map(|s| (k, s)))
        .collect();
    tally_slots(&uids, slots.iter().map(|(k, s)| (k, s)), suspended)
}

/// [`tally`] of instances already read ([`Slot`]), with the id of each node record by name.
fn tally_slots<'a>(
    uids: &HashMap<Name, Uuid>,
    slots: impl Iterator<Item = (&'a torngat_store::Key, &'a Slot)>,
    suspended: &Suspended,
) -> Tally {
    let mut t = Tally {
        used: HashMap::new(),
        count: HashMap::new(),
        pending: Vec::new(),
    };
    for (k, slot) in slots {
        match slot {
            Slot::On { node, uid, mem } => {
                if let Some(u) = uid.filter(|u| uids.get(node) == Some(u)) {
                    *t.used.entry(u).or_default() += mem;
                    *t.count.entry(u).or_default() += 1;
                }
            }
            // Not placed while it is suspended (#552); it stays in the view, for the resume.
            Slot::Pending { .. } if suspended.covers(k) => {}
            Slot::Pending { revision, inst } => {
                t.pending.push((k.clone(), *revision, inst.clone()))
            }
        }
    }
    t
}

#[cfg(test)]
mod oracle;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use serde_json::json;
    use torngat_api::node::NodePhase;
    use torngat_store::Precondition;

    use super::*;
    use crate::Controller;
    use crate::node_index::tests::{instance, n, store};

    /// A node holds at most so many instances: a full node gets no more, the others wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_node_gets_no_more_instances() {
        let (_dir, store) = store().await;
        let ctl = Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let node = json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid("n1"), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
        for name in ["a", "b", "c"] {
            store
                .put(
                    crate::node_index::tests::ikey(name),
                    instance(name, None, &[]),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        assert_eq!(schedule_with(ctl.sched(), None, 2).await.unwrap(), 2);
        assert_eq!(
            schedule_with(ctl.sched(), None, 2).await.unwrap(),
            0,
            "full"
        );
        assert_eq!(schedule_with(ctl.sched(), None, 3).await.unwrap(), 1);
        store.shutdown().await.unwrap();
    }

    /// An instance being deleted is never placed, and one on a node counts there until it is
    /// removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deleting_instance_is_never_placed_and_counts_on_its_node() {
        let (_dir, store) = store().await;
        let ctl = Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let node = json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid("n1"), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
        let deleting = |name: &str, node: Option<&str>| {
            let mut v: serde_json::Value =
                serde_json::from_slice(&instance(name, node, &[])).unwrap();
            v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
            serde_json::to_vec(&v).unwrap()
        };
        let ikey = crate::node_index::tests::ikey;
        for (name, node) in [("on", Some("n1")), ("nowhere", None)] {
            store
                .put(ikey(name), deleting(name, node), Precondition::None)
                .await
                .unwrap();
        }
        assert_eq!(
            schedule_with(ctl.sched(), None, 2).await.unwrap(),
            0,
            "not placed"
        );
        let nowhere = store.get(&ikey("nowhere")).await.unwrap().unwrap();
        let nowhere: Instance = serde_json::from_slice(&nowhere.value).unwrap();
        assert_eq!(nowhere.status.node, None);
        // n1 holds one of two: one more fits, not two.
        for name in ["a", "b"] {
            store
                .put(ikey(name), instance(name, None, &[]), Precondition::None)
                .await
                .unwrap();
        }
        assert_eq!(schedule_with(ctl.sched(), None, 2).await.unwrap(), 1);
        store.shutdown().await.unwrap();
    }

    /// Puts node `name` with `spec`, active, live and with room, as the controller has it.
    async fn put_node(ctl: &Controller, name: &str, spec: serde_json::Value) {
        put_node_reporting(ctl, name, spec, json!({"state": "active"})).await;
    }

    /// [`put_node`], the node reporting `compute` of its compute side (`null`: nothing).
    async fn put_node_reporting(
        ctl: &Controller,
        name: &str,
        spec: serde_json::Value,
        compute: serde_json::Value,
    ) {
        let node = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid(name), "generation": 1},
            "spec": spec,
            "status": {"phase": "active", "compute": compute, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        ctl.store
            .put(
                keys::node(&n(name)).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller(name));
    }

    async fn controller() -> (tempfile::TempDir, Controller) {
        let (dir, store) = store().await;
        let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        (dir, Controller::new(store, key))
    }

    /// [`controller`], its store's reads and writes answered within 60 s: a test may hold the
    /// apply for longer than the store's read or write timeout.
    async fn patient_controller() -> (tempfile::TempDir, Controller) {
        let (dir, store) = store().await;
        let long = std::time::Duration::from_secs(60);
        let store = store.with_timeouts(long, long);
        let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        (dir, Controller::new(store, key))
    }

    async fn put_instance(ctl: &Controller, name: &str, value: Vec<u8>) {
        let key = crate::node_index::tests::ikey(name);
        ctl.store.put(key, value, Precondition::None).await.unwrap();
    }

    /// The node instance `name` is on.
    async fn on(ctl: &Controller, name: &str) -> Option<Name> {
        let key = crate::node_index::tests::ikey(name);
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Instance>(&v.value)
            .unwrap()
            .status
            .node
    }

    /// Builds `ctl`'s view as the first pass of a lead does (#157 PR B1: a barrier, then one
    /// read), placing nothing: what a test counts or holds after it is a pass's own.
    async fn view_built(ctl: &Controller) {
        ctl.store.confirm_leader().await.unwrap();
        let lead = ctl.store.lead_token().unwrap();
        view::build(&ctl.sched, &lead).await.unwrap();
    }

    /// #167 PR 5: a node made `ineligible` gets no new instance, and the instance it has stays on
    /// it; opened again, it takes the one that waited.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ineligible_node_gets_no_new_instance_and_keeps_its_own() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "placement": "ineligible"});
        put_node(&ctl, "n1", closed).await;
        put_instance(&ctl, "kept", instance("kept", Some("n1"), &[])).await;
        put_instance(&ctl, "new", instance("new", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "new").await, None);
        assert_eq!(on(&ctl, "kept").await, Some(n("n1")));
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "new").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: `compute` made `ineligible` on a node gets it no new instance; another node whose
    /// `compute` is eligible takes it. (Image imports still go to the node: `tests/images.rs`
    /// `an_ineligible_compute_role_still_gets_imports`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ineligible_compute_role_gets_no_new_instance() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}});
        put_node(&ctl, "n1", closed).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n2")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: a node record that cannot be read (here a placement word this release does not
    /// know, as a later release could write) closes its node: no new instance goes there. The same
    /// node, readable, takes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_whose_record_cannot_be_read_gets_no_instance() {
        let (_dir, ctl) = controller().await;
        let unknown = json!({"roles": ["compute"], "placement": "draining"});
        put_node(&ctl, "n1", unknown).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: a node whose record is gone (the live table still knows it) gets no new
    /// instance; its record put back, it takes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_with_no_record_gets_no_instance() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        let key = keys::node(&n("n1")).unwrap();
        ctl.store.delete(key, Precondition::None).await.unwrap();
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5 (case 29): an instance of an `ineligible` node that its owner starts again stays
    /// on that node: the scheduler places only instances that have none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_started_again_stays_on_its_ineligible_node() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "placement": "ineligible",
            "role_placement": {"compute": "ineligible"}});
        put_node(&ctl, "n1", closed).await;
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        // Stopped on n1, then wanted running again.
        let mut v: serde_json::Value =
            serde_json::from_slice(&instance("vm", Some("n1"), &[])).unwrap();
        v["status"]["phase"] = json!("stopped");
        v["spec"]["power_state"] = json!("running");
        put_instance(&ctl, "vm", serde_json::to_vec(&v).unwrap()).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "vm").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// Whether one pass places a new instance on `n1`, which holds `compute`, is live and has room,
    /// and reports `compute` (`null`: nothing). The pass never writes the node record: its stored
    /// value and revision are the same after it, and a pass that places nothing writes nothing at
    /// all (the derived placement is computed, never written).
    async fn places(compute: serde_json::Value) -> bool {
        let (_dir, ctl) = controller().await;
        put_node_reporting(&ctl, "n1", json!({"roles": ["compute"]}), compute).await;
        put_instance(&ctl, "vm", instance("vm", None, &[])).await;
        let key = keys::node(&n("n1")).unwrap();
        let before = ctl.store.get(&key).await.unwrap().unwrap();
        view_built(&ctl).await;
        let writes = ctl.store.op_counts().1;
        let placed = schedule_once(ctl.sched(), None).await.unwrap() == 1;
        let after = ctl.store.get(&key).await.unwrap().unwrap();
        assert_eq!(
            (after.revision, &after.value),
            (before.revision, &before.value)
        );
        assert_eq!(ctl.store.op_counts().1 - writes, u64::from(placed));
        assert_eq!(on(&ctl, "vm").await.is_some(), placed);
        ctl.store.shutdown().await.unwrap();
        placed
    }

    /// The compute report `active` with `error`.
    fn erring(error: &str) -> serde_json::Value {
        json!({"state": "active", "error": error})
    }

    /// The node record `n1` holding `compute` and reporting `compute`, as the scheduler reads it.
    fn compute_node(compute: serde_json::Value) -> Node {
        serde_json::from_value(json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active", "compute": compute},
        }))
        .unwrap()
    }

    /// #167 PR 6 (cases 34, 55): `compute` given and not `ready` yet, its report absent, `off` or
    /// `held`: nothing is placed; `active`, it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_placed_on_a_compute_role_that_is_starting() {
        for report in [
            serde_json::Value::Null,
            json!({"state": "off", "instances": 0}),
            json!({"state": "held", "instances": 0}),
        ] {
            assert!(!places(report.clone()).await, "{report}");
        }
        assert!(places(json!({"state": "active", "instances": 0})).await);
    }

    /// #167 PR 6, the derived placement: the scheduler places by one function of `api/` on the
    /// node record (`Node::takes_instances`), only on a `ready` role, and a pass writes nothing
    /// on the node record ([`places`]).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_derived_placement_is_never_written() {
        for (report, ready) in [
            (json!({"state": "active"}), true),
            (serde_json::Value::Null, false),
            (erring("no_acceleration"), false),
            (json!({"state": "draining"}), false),
        ] {
            assert_eq!(compute_node(report.clone()).takes_instances(), ready);
            assert_eq!(places(report.clone()).await, ready, "{report}");
        }
    }

    /// #167 PR 6 (owner's decision Q255 b, cases 33, 35): a node that reports no hardware
    /// acceleration gets no new instance; once its report loses the error, it does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_instance_is_placed_on_a_node_that_reports_no_acceleration() {
        assert!(!places(erring(torngat_api::node::COMPUTE_ERROR_NO_ACCELERATION)).await);
        assert!(places(json!({"state": "active"})).await);
    }

    /// #167 PR 6 (case 36): an error token this release does not know closes the node too, and is
    /// shown as it came.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_error_token_of_a_later_release_closes_and_is_shown() {
        assert!(!places(erring("no_iommu2")).await);
        let h = compute_node(erring("no_iommu2"))
            .health_of(torngat_api::node::Role::Compute)
            .unwrap();
        assert_eq!(h.state, torngat_api::node::HealthState::Error);
        assert_eq!(h.reason.as_deref(), Some("no_iommu2"));
    }

    /// #167 PR 6 (case 38): a compute state of a later release (read as `unknown`) closes the node
    /// to new instances and releases nothing: a removal of `compute` it reports for does not end
    /// on it (only `off` ends one `done`; RR-6's own test,
    /// `a_later_compute_state_ends_no_removal_and_swept_still_releases`, has the rest).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_compute_state_closes_and_releases_nothing() {
        use torngat_api::node::Role;
        use torngat_members::removal;
        assert!(!places(json!({"state": "draining"})).await);
        let (_dir, ctl) = controller().await;
        let later = json!({"state": "draining", "instances": 0, "removal": 1});
        put_node_reporting(&ctl, "n2", json!({"roles": []}), later).await;
        let now = time::OffsetDateTime::now_utc();
        let open = removal::Removal::open(1, now);
        removal::change(&ctl.store, &n("n2"), Role::Compute, |_| Some(open.clone()))
            .await
            .unwrap();
        let steps = crate::removals::compute_once(&ctl.store, now + time::Duration::days(2))
            .await
            .unwrap();
        assert!(steps.is_empty(), "{steps:?}");
        let key = removal::removal_key(&n("n2"), Role::Compute).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        assert!(!removal::decode_removal(&v.value).unwrap().is_over());
        ctl.store.shutdown().await.unwrap();
    }

    /// The node instance `name` is on, by its id (#181).
    async fn on_uid(ctl: &Controller, name: &str) -> Option<uuid::Uuid> {
        let key = crate::node_index::tests::ikey(name);
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Instance>(&v.value)
            .unwrap()
            .status
            .node_uid
    }

    /// #181: a pass reads the nodes once and each placement is written on the condition that its
    /// node's record is still as read. `compute` taken away since (the record written), a pass
    /// from the older reading places nothing there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_placed_from_a_reading_older_than_the_loss_of_compute() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        put_node(&ctl, "n1", json!({"roles": []})).await;
        assert_eq!(schedule_from(ctl.sched(), read, None, 2).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        assert_eq!(on_uid(&ctl, "a").await, None);
        ctl.store.shutdown().await.unwrap();
    }

    /// #181: a placement and a node's removal exclude each other. The removal marks the record
    /// first; a pass that read the node before the mark places nothing on it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placement_racing_a_removal_is_refused() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        let key = keys::node(&n("n1")).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        let mut node: Node = serde_json::from_slice(&v.value).unwrap();
        node.status.phase = NodePhase::Decommissioned;
        ctl.store
            .put(
                key,
                serde_json::to_vec(&node).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        assert_eq!(schedule_from(ctl.sched(), read, None, 2).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        ctl.store.shutdown().await.unwrap();
    }

    /// #181: a node's record rewritten by its report alone (same node, still fit) fails the
    /// placement's condition; the pass reads the node again and places in the same pass, with the
    /// node's id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placement_is_tried_again_when_its_node_only_reported() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        put_node_reporting(
            &ctl,
            "n1",
            json!({"roles": ["compute"]}),
            json!({"state": "active", "instances": 0}),
        )
        .await;
        assert_eq!(schedule_from(ctl.sched(), read, None, 2).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        assert_eq!(
            on_uid(&ctl, "a").await,
            Some(crate::node_index::tests::node_uid("n1"))
        );
        ctl.store.shutdown().await.unwrap();
    }

    /// Waits until the store was asked `writes` writes in all (refused ones included), before
    /// `by`. Whether it was.
    async fn until_writes(
        store: &torngat_store::Store,
        writes: u64,
        by: tokio::time::Instant,
    ) -> bool {
        while store.op_counts().1 < writes {
            if tokio::time::Instant::now() >= by {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        true
    }

    /// #157: a pass sends its placements without waiting for each answer. With the store's apply
    /// held, all three are written before the first is answered; once it goes on, all three are
    /// placed, one write each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn placements_are_written_before_the_first_is_answered() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        for name in ["a", "b", "c"] {
            put_instance(&ctl, name, instance(name, None, &[])).await;
        }
        let read = read_nodes(ctl.sched()).await.unwrap();
        view_built(&ctl).await;
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        ctl.store.stall_apply_until(held).unwrap();
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(ctl.sched(), read, None, 1000).await.unwrap() }
        });
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 3, by).await,
            "{} of 3 placements written while none is answered",
            ctl.store.op_counts().1 - writes
        );
        assert!(!pass.is_finished(), "answered while the apply was held");
        assert_eq!(pass.await.unwrap(), 3);
        assert_eq!(ctl.store.op_counts().1 - writes, 3);
        for name in ["a", "b", "c"] {
            assert_eq!(on(&ctl, name).await, Some(n("n1")), "{name}");
        }
        ctl.store.shutdown().await.unwrap();
    }

    /// #181 with #157 (spec case 2): ten placements decided from a reading taken before the node's
    /// removal marked its record are all in flight together, and all ten are refused: the record
    /// read again shows the node unfit, nothing lands after the mark, and every instance waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ten_placements_in_flight_are_refused_after_the_removals_mark() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        let names: Vec<String> = (0..10).map(|i| format!("i{i}")).collect();
        for name in &names {
            put_instance(&ctl, name, instance(name, None, &[])).await;
        }
        let read = read_nodes(ctl.sched()).await.unwrap();
        // The removal's mark (as `a_placement_racing_a_removal_is_refused`).
        let key = keys::node(&n("n1")).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        let mut node: Node = serde_json::from_slice(&v.value).unwrap();
        node.status.phase = NodePhase::Decommissioned;
        let marked = ctl
            .store
            .put(
                key.clone(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        view_built(&ctl).await;
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        ctl.store.stall_apply_until(held).unwrap();
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(ctl.sched(), read, None, 1000).await.unwrap() }
        });
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 10, by).await,
            "{} of 10 placements in flight together",
            ctl.store.op_counts().1 - writes
        );
        assert_eq!(pass.await.unwrap(), 0);
        // Ten writes, all refused: none tried again on a node unfit.
        assert_eq!(ctl.store.op_counts().1 - writes, 10);
        for name in &names {
            assert_eq!(on(&ctl, name).await, None, "{name}");
            assert_eq!(on_uid(&ctl, name).await, None, "{name}");
        }
        assert_eq!(ctl.store.get(&key).await.unwrap().unwrap().revision, marked);
        ctl.store.shutdown().await.unwrap();
    }

    /// Puts node `name` with `mem_mib` of memory, `compute`, active and live.
    async fn put_node_of(ctl: &Controller, name: &str, mem_mib: u64) {
        let node = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid(name), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": mem_mib << 20}]}},
        });
        ctl.store
            .put(
                keys::node(&n(name)).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller(name));
    }

    /// The nodes of a burst, their memory (MiB), and most instances on one: 32, 40 (by count) and
    /// 16 instances of 64 MiB, 88 in all.
    const BURST_NODES: [(&str, u64); 3] = [("n1", 2048), ("n2", 4096), ("n3", 1024)];
    const BURST_MAX: usize = 40;
    /// Instances of a burst (of 64 MiB each, [`instance`]): all fit.
    const BURST: usize = 80;

    /// Every instance of a burst, by name, as a store has it at its end: each on one node, and no
    /// node over its memory or its count. Also that the changes `placed` saw (by instance, how many
    /// writes put it on a node) place each once.
    async fn check_burst(store: &torngat_store::Store, placed: &HashMap<String, usize>) {
        let mut on_node: HashMap<Uuid, (u64, usize)> = HashMap::new();
        for i in 0..BURST {
            let name = format!("i{i:03}");
            let v = store
                .get(&crate::node_index::tests::ikey(&name))
                .await
                .unwrap()
                .unwrap();
            let inst: Instance = serde_json::from_slice(&v.value).unwrap();
            let uid = inst.status.node_uid.expect("an instance lost");
            let node = inst.status.node.unwrap();
            assert_eq!(uid, crate::node_index::tests::node_uid(node.as_str()));
            let e = on_node.entry(uid).or_default();
            e.0 += inst.spec.memory_mib;
            e.1 += 1;
            assert_eq!(
                placed.get(&name),
                Some(&1),
                "{name}: placed {:?} times",
                placed.get(&name)
            );
        }
        for (name, mem) in BURST_NODES {
            let (used, count) = on_node
                .get(&crate::node_index::tests::node_uid(name))
                .copied()
                .unwrap_or_default();
            assert!(
                used <= mem && count <= BURST_MAX,
                "{name}: {used} MiB, {count}"
            );
        }
    }

    /// Counts, from a watch of the instances, the writes that put each on a node.
    fn count_placements(events: &[torngat_store::Event], placed: &mut HashMap<String, usize>) {
        for ev in events {
            let Some(value) = &ev.value else { continue };
            if let Ok(i) = serde_json::from_slice::<Instance>(value)
                && i.status.node.is_some()
            {
                *placed.entry(i.metadata.name.to_string()).or_default() += 1;
            }
        }
    }

    /// Takes every change the watch has until none comes for `quiet`.
    async fn drain(
        watch: &mut torngat_store::Watch,
        quiet: std::time::Duration,
        placed: &mut HashMap<String, usize>,
    ) {
        while let Ok(group) = tokio::time::timeout(quiet, watch.next_group()).await {
            count_placements(&group.unwrap(), placed);
        }
    }

    /// #157, spec 2.6: a pass stopped in the middle of a burst (its task aborted after a number of
    /// writes chosen by the seed, with writes in flight: for half of the seeds the store's apply is
    /// held), then passes run again: every instance is on exactly one node, placed by exactly one
    /// write, and no node holds more than its memory or its count.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_instance_is_placed_twice_or_lost_when_the_scheduler_is_stopped_mid_burst() {
        let mut mid_burst = 0;
        for seed in 0..8u64 {
            let mut rng = torngat_store::testnet::SplitMix64::new(seed);
            let (_dir, ctl) = patient_controller().await;
            for (name, mem) in BURST_NODES {
                put_node_of(&ctl, name, mem).await;
            }
            // The nodes are heard all along, as their agents' heartbeats are: a seed can last
            // longer than `LIVENESS_TIMEOUT` (the held apply alone is 5 s, and the puts on a busy
            // disk add seconds), and a node not heard for that long rightly takes nothing, which
            // left the rest of the burst pending.
            let heartbeats = tokio::spawn({
                let live = ctl.live.clone();
                async move {
                    loop {
                        for (name, _) in BURST_NODES {
                            live.touch(&crate::node_index::tests::caller(name));
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            });
            for i in 0..BURST {
                let name = format!("i{i:03}");
                put_instance(&ctl, &name, instance(&name, None, &[])).await;
            }
            let mut watch = ctl.store.watch(keys::all_instances().unwrap());
            view_built(&ctl).await;
            // Held, the pass writes a window's worth and waits.
            let held = seed % 2 == 1;
            let stop_after = 1 + rng.below(if held { WINDOW } else { BURST } as u64);
            let writes = ctl.store.op_counts().1;
            let until = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            if held {
                ctl.store.stall_apply_until(until).unwrap();
            }
            let pass = tokio::spawn({
                let ctl = ctl.clone();
                async move { schedule_with(ctl.sched(), None, BURST_MAX).await }
            });
            let by = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            assert!(
                until_writes(&ctl.store, writes + stop_after, by).await,
                "seed {seed}: {stop_after} writes never made"
            );
            // Counted only while held: an apply that went on may have let the pass end.
            if held && tokio::time::Instant::now() < until {
                assert!(!pass.is_finished(), "seed {seed}: answered while held");
                mid_burst += usize::from(!pass.is_finished());
            }
            pass.abort();
            let _ = pass.await;
            // Passes again until nothing is left (the first ones may still meet writes of the
            // stopped one that land).
            for _ in 0..10 {
                if schedule_with(ctl.sched(), None, BURST_MAX).await.unwrap() == 0 {
                    break;
                }
            }
            let mut placed = HashMap::new();
            drain(
                &mut watch,
                std::time::Duration::from_millis(300),
                &mut placed,
            )
            .await;
            heartbeats.abort();
            check_burst(&ctl.store, &placed).await;
            ctl.store.shutdown().await.unwrap();
        }
        // At least every held seed was stopped with its writes in flight.
        assert!(mid_burst >= 4, "{mid_burst} of 8 passes stopped mid-burst");
    }

    /// #157, spec 2.6 (case 6): the same across a real change of leader on three replicas. The
    /// leader's pass is in the middle of a burst, its apply held so that none of its writes is
    /// answered, when it is cut off from the others; it goes on deciding, deposed, while the new
    /// leader's passes place what is left. Once the old one is back: every instance on exactly one
    /// node, placed by one write, no node over its memory or its count.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_instance_is_placed_twice_or_lost_across_a_change_of_leader() {
        use torngat_store::testnet::TestNet;
        use torngat_store::{Store, default_config};
        for seed in 0..3u64 {
            let mut rng = torngat_store::testnet::SplitMix64::new(seed);
            let net = TestNet::default();
            let dirs: Vec<tempfile::TempDir> =
                (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
            let mut stores = Vec::new();
            for (i, d) in dirs.iter().enumerate() {
                let id = i as u64 + 1;
                let s = Store::open(d.path(), id, default_config(), net.factory(id))
                    .await
                    .unwrap();
                net.register(id, s.raft().clone());
                stores.push(s);
            }
            stores[0]
                .initialize(
                    (1..=3)
                        .map(|id| (id, torngat_store::Node::default()))
                        .collect(),
                )
                .await
                .unwrap();
            let leader = |not: Option<u64>| {
                let stores = stores.clone();
                async move {
                    tokio::time::timeout(std::time::Duration::from_secs(30), async {
                        loop {
                            if let Some(s) = stores
                                .iter()
                                .find(|s| s.believes_leader() && Some(s.id()) != not)
                            {
                                return s.clone();
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    })
                    .await
                    .expect("a leader")
                }
            };
            let first = crate::node_index::tests::settled_leader(&stores, None).await;
            let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
            // The nodes and instances are written with the store's own bounds (#139: through
            // the 2 s below, a put on a loaded machine failed `Unavailable`).
            let setup = Controller::new(first.clone(), key.clone());
            for (name, mem) in BURST_NODES {
                put_node_of(&setup, name, mem).await;
            }
            for i in 0..BURST {
                let name = format!("i{i:03}");
                put_instance(&setup, &name, instance(&name, None, &[])).await;
            }
            // Its writes give up after 2 s, so that the deposed pass ends within the test.
            let old = Controller::new(
                first.clone().with_timeouts(
                    std::time::Duration::from_secs(2),
                    std::time::Duration::from_secs(2),
                ),
                key,
            );
            for (name, _) in BURST_NODES {
                old.live.touch(&crate::node_index::tests::caller(name));
            }
            // A replica that keeps a majority, whichever of the two leads next.
            let follower = stores.iter().find(|s| s.id() != first.id()).unwrap();
            let mut watch = follower.watch(keys::all_instances().unwrap());
            let stop_after = 1 + rng.below(WINDOW as u64);
            view_built(&old).await;
            let writes = first.op_counts().1;
            let held = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            first.stall_apply_until(held).unwrap();
            let pass = tokio::spawn({
                let old = old.clone();
                async move { schedule_with(old.sched(), None, BURST_MAX).await }
            });
            let by = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            assert!(
                until_writes(&first, writes + stop_after, by).await,
                "seed {seed}"
            );
            net.isolate(first.id());
            assert!(
                !pass.is_finished(),
                "seed {seed}: the burst ended before its leader was cut off"
            );
            let next = leader(Some(first.id())).await;
            let new = Controller::new(
                next.clone(),
                Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
            );
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                for (name, _) in BURST_NODES {
                    new.live.touch(&crate::node_index::tests::caller(name));
                }
                // Its first reads can be refused while it takes over.
                if let Ok(0) = schedule_with(new.sched(), None, BURST_MAX).await {
                    let mut all = true;
                    for i in 0..BURST {
                        let key = crate::node_index::tests::ikey(&format!("i{i:03}"));
                        let v = next.get(&key).await.unwrap().unwrap();
                        all &= serde_json::from_slice::<Instance>(&v.value)
                            .unwrap()
                            .status
                            .node
                            .is_some();
                    }
                    if all {
                        break;
                    }
                }
                assert!(
                    tokio::time::Instant::now() < end,
                    "seed {seed}: never all placed"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            // The deposed pass ends: on its writes' unknown outcome, or once its replica knows it
            // no longer leads.
            tokio::time::timeout(std::time::Duration::from_secs(20), pass)
                .await
                .expect("the deposed pass ends")
                .unwrap()
                .ok();
            net.heal();
            let mut placed = HashMap::new();
            drain(
                &mut watch,
                std::time::Duration::from_millis(500),
                &mut placed,
            )
            .await;
            check_burst(&next, &placed).await;
            for s in &stores {
                s.shutdown().await.unwrap();
            }
        }
    }

    /// #157 ([`Placing`]): a pass reads the instances only once every placement write taken before
    /// it on its controller is answered. With one such write still in flight (its permit held
    /// here), a pass reads no instance and does not end; once it is answered, the pass goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_waits_for_the_placements_written_before_it() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        let in_flight = ctl.sched.placing.permit().await.unwrap();
        let reads = ctl.store.op_counts().0;
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(ctl.sched(), read, None, 1000).await.unwrap() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(ctl.store.op_counts().0, reads, "instances read");
        assert!(!pass.is_finished(), "ended with a write in flight");
        drop(in_flight);
        let placed = tokio::time::timeout(std::time::Duration::from_secs(10), pass)
            .await
            .expect("the pass goes on")
            .unwrap();
        assert_eq!(placed, 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #157 (docs/SECURITY-NOTES.md, node references): two placements of one instance in flight
    /// together, read at the same revision and sent to two nodes, are both written before either
    /// is answered; exactly one lands, the other is refused as "object changed".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_placements_of_one_instance_in_flight_land_once() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let key = crate::node_index::tests::ikey("a");
        let rev = ctl.store.get(&key).await.unwrap().unwrap().revision;
        let nodes = read_nodes(ctl.sched()).await.unwrap();
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        ctl.store.stall_apply_until(held).unwrap();
        let tries: Vec<_> = nodes
            .iter()
            .map(|(node, node_rev)| {
                let (store, key) = (ctl.store.clone(), key.clone());
                let (name, node_rev) = (node.metadata.name.clone(), *node_rev);
                let mut inst: Instance = serde_json::from_slice(&instance("a", None, &[])).unwrap();
                inst.status.node = Some(name.clone());
                inst.status.node_uid = Some(node.metadata.uid);
                let value = serde_json::to_vec(&inst).unwrap();
                tokio::spawn(async move {
                    node_refs::place(&store, &name, node_rev, (key, rev), value)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 2, by).await,
            "both in flight"
        );
        let mut answers = Vec::new();
        for t in tries {
            answers.push(t.await.unwrap());
        }
        answers.sort_by_key(|p| *p != Placed::Done);
        assert_eq!(answers, [Placed::Done, Placed::ObjectChanged]);
        assert!(on(&ctl, "a").await.is_some());
        ctl.store.shutdown().await.unwrap();
    }

    /// #157: a refused placement gives its room back in the pass ([`Candidates::release`]). On a
    /// node with room for one instance, the first write is refused because the node's record
    /// changed since the pass read it (a report: the same node, still fit); the room it held is
    /// free again, so the placement tried again in the same pass fits, and lands on that node.
    /// Kept, that room would fill the node and the instance would wait for the next pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_placement_gives_its_room_back() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        put_node_reporting(
            &ctl,
            "n1",
            json!({"roles": ["compute"]}),
            json!({"state": "active", "instances": 0}),
        )
        .await;
        view_built(&ctl).await;
        let writes = ctl.store.op_counts().1;
        assert_eq!(schedule_from(ctl.sched(), read, None, 1).await.unwrap(), 1);
        // The refused write and the one tried again.
        assert_eq!(ctl.store.op_counts().1 - writes, 2);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// Answers the scheduler's placements with `Placed` values from its queue, writing nothing,
    /// then lets them through once the queue is empty.
    #[derive(Debug, Default)]
    struct Answers(std::sync::Mutex<std::collections::VecDeque<Placed>>);

    impl Answers {
        fn of(answers: impl IntoIterator<Item = Placed>) -> Arc<Self> {
            Arc::new(Self(std::sync::Mutex::new(answers.into_iter().collect())))
        }
    }

    impl hooks::Placement for Answers {
        fn before_write(&self) -> futures::future::BoxFuture<'static, ()> {
            Box::pin(async {})
        }

        fn place(
            &self,
            real: futures::future::BoxFuture<'static, hooks::Answer>,
        ) -> futures::future::BoxFuture<'static, hooks::Answer> {
            match self.0.lock().unwrap().pop_front() {
                Some(answer) => Box::pin(async move { Ok(answer) }),
                None => real,
            }
        }
    }

    /// #157: what the passes did is counted, through real passes. The counts are kept from pass
    /// to pass until the log takes them (once a minute), so each check below is cumulative: the
    /// second pass's numbers include the first's, the third's both. The first pass: a placement
    /// refused because its node's record changed, tried again and placed. The second: one
    /// refused because its instance changed, and an operation completed. The third: the same
    /// instance refused twice because its node's record changed (the retry refused again),
    /// which is one placement whose node changed, not two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_scheduler_counts_what_its_passes_did() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(ctl.sched()).await.unwrap();
        put_node_reporting(
            &ctl,
            "n1",
            json!({"roles": ["compute"]}),
            json!({"state": "active", "instances": 0}),
        )
        .await;
        view_built(&ctl).await;
        assert_eq!(schedule_from(ctl.sched(), read, None, 2).await.unwrap(), 1);
        let first = ctl.sched.views.pass().await.counts;
        assert_eq!(
            (
                first.passes,
                first.placed,
                first.node_changed,
                first.retried_placed,
                first.instance_changed,
                first.unknown,
                first.completed,
                first.max_pending
            ),
            (1, 1, 1, 1, 0, 0, 0, 1),
            "{first:?}"
        );
        // Each of these waits on the store or the view at least once.
        for part in [
            first.longest_pass,
            first.confirm,
            first.catch_up,
            first.decide,
        ] {
            assert!(part > Duration::ZERO, "{first:?}");
        }
        assert!(first.longest_pass >= first.decide, "{first:?}");
        // An operation due: placed elsewhere, its link still set.
        let mut due: serde_json::Value =
            serde_json::from_slice(&instance("d", Some("elsewhere"), &[])).unwrap();
        due["status"]["pending_operation"] = json!(Uuid::now_v7());
        put_instance(&ctl, "d", serde_json::to_vec(&due).unwrap()).await;
        put_instance(&ctl, "b", instance("b", None, &[])).await;
        ctl.sched
            .placing
            .set_hook(Answers::of([Placed::ObjectChanged]));
        let passed = pass_counted(ctl.sched(), None, Lane::Given(None), 2, &Instant::now)
            .await
            .unwrap();
        assert_eq!((passed.placed, passed.completed), (0, 1));
        let second = ctl.sched.views.pass().await.counts;
        assert_eq!(
            (
                second.passes,
                second.placed,
                second.node_changed,
                second.instance_changed,
                second.unknown,
                second.completed
            ),
            (2, 1, 1, 1, 0, 1),
            "{second:?}"
        );
        // `b` again: refused because its node changed, read again, tried again, refused again.
        ctl.sched
            .placing
            .set_hook(Answers::of([Placed::NodeChanged, Placed::NodeChanged]));
        assert_eq!(schedule_with(ctl.sched(), None, 2).await.unwrap(), 0);
        let third = ctl.sched.views.pass().await.counts;
        assert_eq!(
            (
                third.passes,
                third.placed,
                third.node_changed,
                third.retried_placed,
                third.retry_refused,
                third.instance_changed,
                third.unknown,
                third.left_in_flight,
                third.completed
            ),
            (3, 1, 2, 1, 1, 1, 0, 0, 1),
            "{third:?}"
        );
        ctl.store.shutdown().await.unwrap();
    }

    /// Lets the first [`WINDOW`] placements through, and holds the next one until `release`;
    /// `has` is told once it holds it.
    #[derive(Debug, Default)]
    struct HoldAfterWindow {
        calls: std::sync::atomic::AtomicUsize,
        has: tokio::sync::Notify,
        release: Arc<tokio::sync::Notify>,
    }

    impl hooks::Placement for HoldAfterWindow {
        fn before_write(&self) -> futures::future::BoxFuture<'static, ()> {
            Box::pin(async {})
        }

        fn place(
            &self,
            real: futures::future::BoxFuture<'static, hooks::Answer>,
        ) -> futures::future::BoxFuture<'static, hooks::Answer> {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < WINDOW {
                return real;
            }
            self.has.notify_one();
            let release = self.release.clone();
            Box::pin(async move {
                release.notified().await;
                real.await
            })
        }
    }

    /// #157: a pass that ends early, after some of its placements landed and were answered
    /// (here: dropped, as when the loop is stopped; a store error of `disks::tell` ends it the
    /// same way), still counts them and the time it spent deciding. One more instance than the
    /// window: the last is written only once an earlier one was answered, and is held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_that_ends_early_counts_what_it_placed() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        for i in 0..=WINDOW {
            let name = format!("p{i:03}");
            put_instance(&ctl, &name, instance(&name, None, &[])).await;
        }
        let seam = Arc::new(HoldAfterWindow::default());
        // Heard again after the setup's writes: a node is live for `LIVENESS_TIMEOUT` (10 s of
        // real time) after it was heard, and on a loaded machine the setup took longer (#139:
        // the pass placed nothing, "not held: Ok(0)").
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
        ctl.sched.placing.set_hook(seam.clone());
        tokio::select! {
            ended = schedule_with(ctl.sched(), None, WINDOW + 1) => panic!("not held: {ended:?}"),
            () = seam.has.notified() => {}
        }
        let counts = ctl.sched.views.pass().await.counts;
        assert!(counts.placed >= 1, "{counts:?}");
        // Every write is answered and taken, or left in flight: the held one at least.
        assert!(counts.left_in_flight >= 1, "{counts:?}");
        assert_eq!(
            counts.placed + counts.left_in_flight,
            WINDOW as u64 + 1,
            "{counts:?}"
        );
        assert!(counts.decide > Duration::ZERO, "{counts:?}");
        seam.release.notify_one();
        // The next pass waits at its gate for the held write.
        schedule_with(ctl.sched(), None, WINDOW + 1).await.unwrap();
        for i in 0..=WINDOW {
            assert_eq!(on(&ctl, &format!("p{i:03}")).await, Some(n("n1")), "{i}");
        }
        ctl.store.shutdown().await.unwrap();
    }

    /// #157: the passes' counts are a lead's own: once the lead is lost they start again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_lead_starts_the_counts_again() {
        let (_dir, ctl) = controller().await;
        let mut memory = ctl.sched.views.pass().await;
        memory.counts.passes = 4;
        memory.counts.placed = 2;
        let before = Instant::now();
        lost(&ctl.sched, &mut memory);
        assert_eq!(memory.counts, view::PassCounts::default());
        // The next line's window begins at the loss, not before it.
        memory.counts.passes = 1;
        let (_, window) = memory.restart_counts(before).unwrap();
        assert_eq!(window, Duration::ZERO, "began after {before:?}");
        drop(memory);
        ctl.store.shutdown().await.unwrap();
    }

    /// Holds the first placement's write and answers it `Unavailable` at once (as a store that
    /// did not commit it in time); sends it just before the scheduler's next store write, whatever
    /// that write is, and waits for its answer.
    #[derive(Default)]
    struct HoldFirst {
        held: std::sync::Mutex<Option<futures::future::BoxFuture<'static, hooks::Answer>>>,
        taken: std::sync::atomic::AtomicBool,
        landed: std::sync::atomic::AtomicBool,
    }

    impl std::fmt::Debug for HoldFirst {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("HoldFirst")
        }
    }

    impl hooks::Placement for HoldFirst {
        fn before_write(&self) -> futures::future::BoxFuture<'static, ()> {
            let held = self.held.lock().unwrap().take();
            let landed = held.is_some();
            if landed {
                self.landed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Box::pin(async move {
                if let Some(w) = held {
                    w.await.unwrap();
                }
            })
        }

        fn place(
            &self,
            real: futures::future::BoxFuture<'static, hooks::Answer>,
        ) -> futures::future::BoxFuture<'static, hooks::Answer> {
            if self.taken.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return real;
            }
            *self.held.lock().unwrap() = Some(real);
            Box::pin(async { Err(StoreError::Unavailable.into()) })
        }
    }

    /// #157 PR B (spec case 1, the gap of A2): a placement answered with an unknown outcome that
    /// lands late overfills no node. Node n1 and n2 each have room for one instance (n2 a little
    /// more memory, so that it is chosen first); n2 is not live yet. The first pass places `a` on
    /// n1; its write is held and answered `Unavailable`. n2 becomes live, and the next pass runs;
    /// the held write is let through just before that pass's first store write. n1 holds one
    /// instance, never two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placement_answered_unknown_that_lands_late_overfills_no_node() {
        let (_dir, ctl) = controller().await;
        put_node_of(&ctl, "n1", 64).await;
        // n2, written as `put_node_of` writes it, but not heard yet. On A2 the next pass puts `a`
        // on n2 (the most free memory) and `b` on n1, and the held write puts `a` on n1 too.
        let n2 = json!({
            "metadata": {"name": "n2", "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid("n2"), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 100u64 << 20}]}},
        });
        ctl.store
            .put(
                keys::node(&n("n2")).unwrap(),
                serde_json::to_vec(&n2).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        for name in ["a", "b"] {
            put_instance(&ctl, name, instance(name, None, &[])).await;
        }
        let seam = Arc::new(HoldFirst::default());
        ctl.sched.placing.set_hook(seam.clone());
        let first = schedule_with(ctl.sched(), None, 1000).await;
        assert!(
            matches!(first, Err(ScheduleError::Store(StoreError::Unavailable))),
            "{first:?}"
        );
        let counts = ctl.sched.views.pass().await.counts;
        assert_eq!((counts.placed, counts.unknown), (0, 1), "{counts:?}");
        assert_eq!(on(&ctl, "a").await, None, "held");
        ctl.live.touch(&crate::node_index::tests::caller("n2"));
        schedule_with(ctl.sched(), None, 1000).await.unwrap();
        assert!(
            seam.landed.load(std::sync::atomic::Ordering::SeqCst),
            "the held write was let through"
        );
        let mut on_n1 = Vec::new();
        for name in ["a", "b"] {
            if on(&ctl, name).await == Some(n("n1")) {
                on_n1.push(name);
            }
        }
        assert!(on_n1.len() <= 1, "n1 holds {on_n1:?}");
        assert_eq!(on(&ctl, "a").await, Some(n("n1")), "the late write landed");
        assert_eq!(on(&ctl, "b").await, Some(n("n2")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #157 PR B: a pass decides from the view its feed keeps, so a second pass with nothing
    /// changed asks the store for no read (its confirmation reads no key).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_with_nothing_new_reads_no_instance() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        let (reads, writes) = ctl.store.op_counts();
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        assert_eq!(ctl.store.op_counts(), (reads, writes), "no read, no write");
        ctl.store.shutdown().await.unwrap();
    }
}

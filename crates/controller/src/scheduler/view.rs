//! The scheduler's view (#157 PR B1; owner's decisions Q333 d, Q334 a, Q335 b, Q337 a, Q340 a,
//! Q341 a, Q342 a): the nodes and the instances, as the scheduler decides from them, kept in
//! memory by a task of its own (the feed) from the store's changes.
//!
//! A view belongs to one lead of this controller ([`LeadToken`]) and is used only while it is
//! **settled**: every placement the scheduler sent before it was built is either in it or can
//! never land. It is built by three steps in this order: every placement call ended (the gate,
//! [`super::Placing`]), a barrier answered ([`Seam::barrier`], with the view's fence: the run and
//! the view's number, so that the handle lets in no placement of an older view from then on and
//! waits for those it let in, #144 S2-4b, owner's decision Q402 a), then one linearizable read of
//! the nodes, the instances and the suspensions; the lead token is compared after the read. A
//! barrier's success does not prove the lead: the read (a read index) and the token comparison do.
//! Every call goes through the scheduling caller's handle.
//!
//! It stops being settled when its feed lags or ends, when a placement's answer was unknown, when
//! a pass was dropped with writes in flight, or when it did not reach a pass's confirmation in
//! time; and it is dropped when the lead it was built in is over. Its feed makes no store call.
//!
//! It also keeps the operator's suspensions ([`torngat_seam::holds`], #552), read and watched with the
//! rest: a suspended instance is kept as any other and left out where a pass takes its copy
//! ([`Views::snapshot`]), so that a resume, which writes no instance, has it placed at the next pass.
//!
//! It also keeps the instances with a pending operation (#157 PR B2, owner's decision Q357 b): the
//! scheduler's pass completes the finished ones from it, beside its placements. And what the
//! scheduler says of itself is told to the API through [`torngat_seam::SchedulerStatusHandle`]
//! (`status.scheduler`).
//!
//! [`Seam::barrier`]: torngat_seam::Seam::barrier

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use torngat_api::Name;
use torngat_api::compute::{Instance, PowerState};
use torngat_api::node::{Node, NodePhase, SchedulerRunState, SchedulerStatus};
use torngat_seam::holds::{self, Suspended};
use torngat_seam::record::Record;
use torngat_seam::{Fence, Watch};
use torngat_store::{Event, Key, LeadToken, Prefix, StoreError};
use uuid::Uuid;

use super::starts::{Start, Starts};
use super::{ScheduleError, Tally, node_of, tally_slots};
use crate::disks::World;
use crate::{Sched, keys};

/// What the scheduler reads of an instance (what [`super::tally`] reads): nothing for one that
/// does not decode, or that is neither counted on a node nor to be placed.
#[derive(Debug, Clone)]
pub(super) enum Slot {
    /// On a node, by its name and the id its status carries: counted there while the node's
    /// record holds that id.
    On {
        node: Name,
        uid: Option<Uuid>,
        mem: u64,
    },
    /// To place (running, on no node, not being deleted), at its revision; kept whole, for the
    /// placement's write.
    Pending { revision: u64, inst: Arc<Instance> },
}

impl Slot {
    #[cfg(test)]
    pub(super) fn of(key: &Key, revision: u64, value: &[u8]) -> Option<Self> {
        read_instance(key, revision, value).0
    }

    fn of_instance(revision: u64, i: Arc<Instance>) -> Option<Self> {
        // One being deleted counts on its node until it is removed, and is never placed. One on
        // no node is neither counted nor placed again: its status says why (the disks pass).
        if let Some(n) = &i.status.node {
            return Some(Slot::On {
                node: n.clone(),
                uid: i.status.node_uid,
                // Parked: it holds a place there and no memory, until a start gives that back (#145).
                mem: if i.status.parked && i.spec.power_state == PowerState::Stopped {
                    0
                } else {
                    i.spec.memory_mib
                },
            });
        }
        (i.spec.power_state == PowerState::Running && i.metadata.delete_time.is_none())
            .then_some(Slot::Pending { revision, inst: i })
    }
}

/// An instance with a pending operation ([`crate::ops::is_pending`]) or to park
/// ([`crate::ops::to_park`]), at its revision, kept whole for its completion's write.
type Op = (u64, Arc<Instance>);

/// What the view keeps of the instance record `value` under `key`, written at `revision`, from one decode:
/// what the scheduler counts or places, and what it has to complete. An instance can be both.
/// Nothing for a record that does not decode.
fn read_instance(key: &Key, revision: u64, value: &[u8]) -> (Option<Slot>, Option<Op>) {
    let Ok(i) = Instance::decode(key, value) else {
        return (None, None);
    };
    let i = Arc::new(i);
    let to_write = crate::ops::is_pending(&i) || crate::ops::to_park(&i);
    let op = to_write.then(|| (revision, i.clone()));
    (Slot::of_instance(revision, i), op)
}

/// Why a view was built (again): counted, and in the scheduler's log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// No view of this lead: the first pass of a lead.
    First,
    /// Its feed fell behind the store's changes, or the replica installed a snapshot.
    Lagged,
    /// Its feed ended (its watch closed, or the task ended).
    Ended,
    /// A placement's answer was unknown: it may still land.
    Unknown,
    /// A pass was dropped with placements in flight: their answers are lost.
    Dropped,
    /// It did not reach a pass's confirmation (its own placements included) in time.
    Behind,
    /// A placement was refused by the handle (the fence: the view is not the current one; or a
    /// list, which is a bug) (#144 S2-4b).
    Refused,
}

impl Why {
    const ALL: [Why; 7] = [
        Why::First,
        Why::Lagged,
        Why::Ended,
        Why::Unknown,
        Why::Dropped,
        Why::Behind,
        Why::Refused,
    ];

    fn token(self) -> &'static str {
        match self {
            Why::First => "first",
            Why::Lagged => "lagged",
            Why::Ended => "ended",
            Why::Unknown => "unknown_answer",
            Why::Dropped => "dropped_pass",
            Why::Behind => "behind",
            Why::Refused => "refused",
        }
    }
}

fn uids<'a>(nodes: impl Iterator<Item = &'a Node>) -> HashMap<Name, Uuid> {
    nodes
        .map(|n| (n.metadata.name.clone(), n.metadata.uid))
        .collect()
}

/// The view itself, behind [`Shared::view`].
struct View {
    /// Its number: a feed changes only the view it was started for.
    number: u64,
    lead: LeadToken,
    /// The last log entry applied to it (its read's, then each group's).
    index: u64,
    /// Set once it is no longer settled.
    unsettled: Option<Why>,
    /// Every node record that decodes, by key, with its revision.
    nodes: BTreeMap<Key, (Node, u64)>,
    instances: BTreeMap<Key, Slot>,
    /// The instances to complete ([`Op`]), each gone at its completion's change. Whether one is due is
    /// asked when a pass takes them ([`Views::due`]): it depends on the suspensions.
    ops: BTreeMap<Key, Op>,
    /// The organizations and projects suspended (#552), by their records' keys.
    suspended: Suspended,
    nodes_prefix: Prefix,
    holds_prefix: Prefix,
    /// What a pass asks its feed to hold: every change up to this index, by this instant.
    sync: tokio::sync::watch::Sender<(u64, tokio::time::Instant)>,
    /// Aborted when the view is dropped.
    feed: Option<Feed>,
}

impl View {
    /// The id of each node, by its name.
    fn uids(&self) -> HashMap<Name, Uuid> {
        uids(self.nodes.values().map(|(n, _)| n))
    }

    /// Applies one group of changes (one log entry), unless the view has it already.
    fn apply(&mut self, group: &[Event]) {
        let Some(revision) = group.first().map(|e| e.revision) else {
            return;
        };
        if revision <= self.index {
            return;
        }
        for e in group {
            let value = e.value.as_deref().map(Vec::as_slice);
            if e.key.has_prefix(&self.nodes_prefix) {
                match value.and_then(|v| node_of(&e.key, v, e.revision)) {
                    Some(n) => self.nodes.insert(e.key.clone(), n),
                    None => self.nodes.remove(&e.key),
                };
            } else if e.key.has_prefix(&self.holds_prefix) {
                self.suspended.apply(&e.key, value);
            } else {
                self.put_instance(&e.key, e.revision, value);
            }
        }
        self.index = revision;
    }

    /// The instance record `value` (none: deleted) under `key`, written at `revision`.
    fn put_instance(&mut self, key: &Key, revision: u64, value: Option<&[u8]>) {
        let (slot, op) = value.map_or((None, None), |v| read_instance(key, revision, v));
        match slot {
            Some(s) => self.instances.insert(key.clone(), s),
            None => self.instances.remove(key),
        };
        match op {
            Some(o) => self.ops.insert(key.clone(), o),
            None => self.ops.remove(key),
        };
    }
}

/// A view's feed task: aborted with its view.
struct Feed(tokio::task::JoinHandle<()>);

impl Drop for Feed {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How many views were built, by why, and how many tries failed: a pass whose confirmation,
/// barrier or read did not answer in time (counted together).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settles {
    by: [u64; 7],
    /// Passes whose confirmation, barrier or read failed (not `NotLeader` or `Closed`).
    pub(crate) failed: u64,
}

impl Settles {
    /// How many views were built for `why` (tests).
    #[cfg(test)]
    pub(crate) fn of(&self, why: Why) -> u64 {
        Why::ALL
            .iter()
            .position(|w| *w == why)
            .map_or(0, |i| self.by[i])
    }

    pub(super) fn count(&mut self, why: Why) {
        if let Some(i) = Why::ALL.iter().position(|w| *w == why) {
            self.by[i] += 1;
        }
    }
}

impl std::fmt::Display for Settles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (why, n) in Why::ALL.iter().zip(self.by) {
            write!(f, "{}={n} ", why.token())?;
        }
        write!(f, "failed={}", self.failed)
    }
}

/// The scheduler of the confirmed leader, as it says: placing, or paused with a reason since
/// when, and how many of its tries failed since (a confirmation, a barrier or a read not answered
/// in time). None on a controller that does not lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchedulerState {
    Placing,
    Paused {
        /// A lowercase token: `store_unanswered` (#157 PR B1).
        reason: &'static str,
        since: Instant,
        /// Passes since then whose confirmation, barrier or read failed.
        tries: u64,
    },
}

/// The reason of a scheduler paused because the store answers no barrier, read or confirmation
/// in time.
pub(crate) const STORE_UNANSWERED: &str = torngat_api::node::SCHEDULER_STORE_UNANSWERED;

/// The reason, in the pause's log lines only, of a view whose confirmation or build the
/// scheduling handle refused (#144 S2-4b; any `StoreError::Refused`): its fence (this run
/// replaced, or a later view asked) or its lists.
/// The pause itself is counted and shown as any other.
pub(crate) const FENCE_REFUSED: &str = "fence_refused";

/// The reason of a scheduler that waits, after a new lead, for its nodes to be heard (#157 PR B2,
/// owner's decision Q299 b).
pub(crate) const WAITING_FOR_NODES: &str = torngat_api::node::SCHEDULER_WAITING_FOR_NODES;

impl SchedulerState {
    /// As `status.scheduler` shows it, at `now` on the leader's clock: `since` on the wall clock.
    fn shown(self, now: Instant) -> SchedulerStatus {
        match self {
            SchedulerState::Placing => SchedulerStatus {
                state: SchedulerRunState::Placing,
                reason: None,
                since: None,
            },
            SchedulerState::Paused { reason, since, .. } => SchedulerStatus {
                state: SchedulerRunState::Paused,
                reason: Some(reason.to_owned()),
                since: Some(time::OffsetDateTime::now_utc() - now.saturating_duration_since(since)),
            },
        }
    }

    /// What it says to people: placing, or paused for a reason since when (its tries apart).
    fn said(self) -> Option<(&'static str, Instant)> {
        match self {
            SchedulerState::Placing => None,
            SchedulerState::Paused { reason, since, .. } => Some((reason, since)),
        }
    }
}

/// How often a paused scheduler says so in the log.
pub(crate) const PAUSED_LOG_EVERY: Duration = Duration::from_secs(60);

/// A line the scheduler logs about its state ([`Pause`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line {
    /// It paused.
    Paused { tries: u64 },
    /// Still paused, a minute (or more) after its last line.
    Still { paused_for: Duration, tries: u64 },
    /// It places again.
    Resumed { paused_for: Duration, tries: u64 },
}

/// The paused state, on the leader's clock: what to say, and when.
#[derive(Debug, Default)]
pub(crate) struct Pause {
    /// Since when the view is not settled (the first pass that found it so).
    unsettled: Option<Instant>,
    /// Passes since then whose confirmation, barrier or read failed.
    tries: u64,
    /// Its last line, while paused.
    logged: Option<Instant>,
}

impl Pause {
    /// A pass found the view not settled at `now`.
    pub(crate) fn unsettled(&mut self, now: Instant) {
        self.unsettled.get_or_insert(now);
    }

    /// A pass's confirmation, barrier or read failed at `now`: paused, and the line to log if one
    /// is due.
    pub(crate) fn failed(&mut self, now: Instant) -> (SchedulerState, Option<Line>) {
        let since = *self.unsettled.get_or_insert(now);
        self.tries += 1;
        let line = match self.logged {
            None => Some(Line::Paused { tries: self.tries }),
            Some(at) if now.saturating_duration_since(at) >= PAUSED_LOG_EVERY => {
                Some(Line::Still {
                    paused_for: now.saturating_duration_since(since),
                    tries: self.tries,
                })
            }
            Some(_) => None,
        };
        if line.is_some() {
            self.logged = Some(now);
        }
        let state = SchedulerState::Paused {
            reason: STORE_UNANSWERED,
            since,
            tries: self.tries,
        };
        (state, line)
    }

    /// A view was settled at `now`: placing, and the line to log if it was paused.
    pub(crate) fn settled(&mut self, now: Instant) -> Option<Line> {
        let was = std::mem::take(self);
        let since = was.unsettled?;
        was.logged.map(|_| Line::Resumed {
            paused_for: now.saturating_duration_since(since),
            tries: was.tries,
        })
    }
}

/// A line the scheduler logs about the hold after a new lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldLine {
    /// It holds: so many nodes that take instances are not heard in this lead yet.
    Waits { nodes: usize },
    /// It is over: every node was heard (`unheard` 0), or its time ran out after `waited`.
    Over { unheard: usize, waited: Duration },
}

/// The lead the scheduler last confirmed (#157 PR B2), and the hold after it.
#[derive(Debug)]
pub(crate) struct Lead {
    token: LeadToken,
    pub(crate) hold: Hold,
    /// Whether the source could not tell at the last look: the hold's warning is logged once per
    /// change, not at every pass.
    pub(crate) blind: bool,
}

/// The hold after a new lead: since when the lead is, on the leader's clock (its first
/// confirmation of it, or the later opening of the liveness source, #144 S2-4c), and whether the
/// hold is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hold {
    pub(crate) since: Instant,
    over: bool,
    /// Whether it said it holds.
    told: bool,
}

impl Hold {
    pub(crate) fn new(since: Instant) -> Self {
        Self {
            since,
            over: false,
            told: false,
        }
    }

    /// Whether it is over for its lead (it stays so).
    pub(crate) fn is_over(&self) -> bool {
        self.over
    }

    /// Whether the hold still holds at `now`, with `unheard` of the nodes that take instances
    /// not heard since the lead began, for at most `limit`; and the line to log. Once over, it
    /// stays over for the lead.
    pub(crate) fn holds(
        &mut self,
        now: Instant,
        unheard: usize,
        limit: Duration,
    ) -> (bool, Option<HoldLine>) {
        if self.over {
            return (false, None);
        }
        let waited = now.saturating_duration_since(self.since);
        if unheard == 0 || waited >= limit {
            self.over = true;
            let line = self.told.then_some(HoldLine::Over { unheard, waited });
            return (false, line);
        }
        let line = (!std::mem::replace(&mut self.told, true))
            .then_some(HoldLine::Waits { nodes: unheard });
        (true, line)
    }
}

/// What a pass keeps from one pass to the next, held for its whole length (one pass at a time).
#[derive(Debug, Default)]
pub(crate) struct Memory {
    pub(crate) settles: Settles,
    pub(crate) pause: Pause,
    /// The lead last confirmed: none before the first confirmation and once a lead is lost.
    pub(crate) lead: Option<Lead>,
    /// What the passes did since the last line of the log (#157).
    pub(crate) counts: PassCounts,
    /// When `counts` began: the last line of the log, or the lead's first confirmation.
    window: Option<Instant>,
}

/// What the passes of a leader did since the log last said so (#157): counts and durations only,
/// never a node, an instance or a project.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PassCounts {
    /// Passes that confirmed the lead and had a settled view.
    pub(crate) passes: u64,
    /// Instances placed, each once (one placed on its second try included).
    pub(crate) placed: u64,
    /// Placements whose first write was refused because the node's record changed since it was
    /// read: each counted once, whatever its second try gave.
    pub(crate) node_changed: u64,
    /// Of those, the ones tried a second time and placed.
    pub(crate) retried_placed: u64,
    /// Of those, the ones tried a second time and refused again (the node's record changed
    /// again, or the instance changed). The rest of `node_changed` was not tried again (the node
    /// gone, replaced or full, its read failed, the pass ending) or its second try answered an
    /// error.
    pub(crate) retry_refused: u64,
    /// Placements whose first write was refused because the instance changed since it was read.
    pub(crate) instance_changed: u64,
    /// Placement writes whose outcome is unknown (their room is kept, the view unsettled).
    pub(crate) unknown: u64,
    /// Placement writes a pass left in flight when it ended early (an error, or dropped): their
    /// answers are not taken, so they are in neither `placed` nor a refusal.
    pub(crate) left_in_flight: u64,
    /// Operations completed.
    pub(crate) completed: u64,
    /// The most instances pending at the start of a pass.
    pub(crate) max_pending: u64,
    /// The longest pass, from its gate to its end (a pass that ends with an error included).
    pub(crate) longest_pass: Duration,
    /// Time spent in each part of the passes.
    pub(crate) gate: Duration,
    pub(crate) confirm: Duration,
    pub(crate) catch_up: Duration,
    pub(crate) copy: Duration,
    pub(crate) decide: Duration,
}

impl Memory {
    /// The counts to log at `now`, with the time they cover: once `every` has passed since
    /// their window began (at the first call, if no lead began it) and only if any moved (else
    /// the window goes on); they start again from zero, in a window that begins at `now`.
    pub(crate) fn take_counts(
        &mut self,
        now: Instant,
        every: Duration,
    ) -> Option<(PassCounts, Duration)> {
        let began = *self.window.get_or_insert(now);
        if now.saturating_duration_since(began) < every || self.counts == PassCounts::default() {
            return None;
        }
        self.restart_counts(now)
    }

    /// The counts so far, if any moved, with the time they cover until `now`; the next start
    /// from zero, in a window that begins at `now` (a lead lost or begun: each lead's counts are
    /// its own).
    pub(crate) fn restart_counts(&mut self, now: Instant) -> Option<(PassCounts, Duration)> {
        let began = self.window.replace(now).unwrap_or(now);
        let counts = std::mem::take(&mut self.counts);
        (counts != PassCounts::default()).then(|| (counts, now.saturating_duration_since(began)))
    }

    /// The pass confirmed `token` at `now`: a lead other than the one kept starts now, its hold not
    /// over, and the answer is true. The same lead keeps its start (also after a failed
    /// confirmation between). The liveness source's opening moves the hold's start in
    /// [`super::held`], never here.
    pub(crate) fn confirmed(&mut self, token: &LeadToken, now: Instant) -> bool {
        let new = self.lead.as_ref().is_none_or(|l| l.token != *token);
        if new {
            self.lead = Some(Lead {
                token: *token,
                hold: Hold::new(now),
                blind: false,
            });
        }
        new
    }
}

#[derive(Default)]
struct Shared {
    view: Mutex<Option<View>>,
    /// Woken when the view's index moves or it stops being settled.
    moved: tokio::sync::Notify,
    pass: tokio::sync::Mutex<Memory>,
    /// The `World` the round hands over, with the lead it was read in.
    world: Mutex<Option<(LeadToken, World)>>,
    state: Mutex<Option<SchedulerState>>,
    /// The state as the API shows it (`status.scheduler`).
    shown: torngat_seam::SchedulerStatusHandle,
    next: AtomicU64,
    /// A test holds every feed: it takes nothing from its watch.
    #[cfg(test)]
    hold_feed: std::sync::atomic::AtomicBool,
}

/// The scheduler's view and what goes with it, on a scheduling context ([`Sched`]).
#[derive(Clone, Default)]
pub(crate) struct Views(Arc<Shared>);

impl std::fmt::Debug for Views {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Views")
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Views {
    /// The pass's lock and memory: a second pass waits for the first to end.
    pub(super) async fn pass(&self) -> tokio::sync::MutexGuard<'_, Memory> {
        self.0.pass.lock().await
    }

    /// The lead is over: the view (and its feed), the `World` and the state are dropped.
    pub(crate) fn forget(&self) {
        self.drop_view();
        lock(&self.0.state).take();
        self.0.shown.set(None);
    }

    /// None yet, telling its state in `shown`.
    pub(crate) fn telling(shown: torngat_seam::SchedulerStatusHandle) -> Self {
        Self(Arc::new(Shared {
            shown,
            ..Shared::default()
        }))
    }

    /// The handle the API reads the state from (`status.scheduler`).
    pub(crate) fn shown(&self) -> torngat_seam::SchedulerStatusHandle {
        self.0.shown.clone()
    }

    /// The view and the `World` are dropped (the state is kept).
    pub(super) fn drop_view(&self) {
        let view = lock(&self.0.view).take();
        drop(view);
        lock(&self.0.world).take();
        self.0.moved.notify_waiters();
    }

    pub(crate) fn state(&self) -> Option<SchedulerState> {
        *lock(&self.0.state)
    }

    /// Sets the state at `now` on the leader's clock, and tells the API when what it says changed
    /// (a pause's tries apart, so that its wall-clock `since` stays as first told).
    pub(super) fn set_state(&self, state: SchedulerState, now: Instant) {
        let mut held = lock(&self.0.state);
        let same = held.is_some_and(|h| h.said() == state.said());
        *held = Some(state);
        if !same {
            self.0.shown.set(Some(state.shown(now)));
        }
    }

    /// Hands the round's `World`, read in `lead`, to the next pass; one not taken yet is
    /// replaced.
    pub(crate) fn hand_world(&self, lead: LeadToken, world: World) {
        *lock(&self.0.world) = Some((lead, world));
    }

    /// The `World` handed, if it was read in `lead`; one of another lead is dropped.
    pub(super) fn take_world(&self, lead: &LeadToken) -> Option<World> {
        lock(&self.0.world)
            .take()
            .filter(|(l, _)| l == lead)
            .map(|(_, w)| w)
    }

    /// The view `number` is no longer settled, for `why` unless it was already for another
    /// reason; the reason it holds now (none if it is gone or replaced).
    pub(super) fn unsettle(&self, number: u64, why: Why) -> Option<Why> {
        let held = lock(&self.0.view)
            .as_mut()
            .filter(|v| v.number == number)
            .map(|v| *v.unsettled.get_or_insert(why));
        self.0.moved.notify_waiters();
        held
    }

    /// The number of the view, if it is of `lead` and settled; else why it must be built.
    pub(super) fn settled(&self, lead: &LeadToken) -> Result<u64, Why> {
        let mut guard = lock(&self.0.view);
        let Some(v) = guard.as_mut().filter(|v| v.lead == *lead) else {
            return Err(Why::First);
        };
        if v.unsettled.is_none() && v.feed.as_ref().is_some_and(|f| f.0.is_finished()) {
            v.unsettled = Some(Why::Ended);
        }
        v.unsettled.map_or(Ok(v.number), Err)
    }

    /// Whether the view `number`, still settled, holds every change up to `index`, a pass's
    /// confirmation; its feed is asked to take them all once its watch holds them
    /// ([`Watch::reached`], owner's decision Q403 a: at once in one process, where the store
    /// queues a change before Raft records it applied), and waited for until `by`.
    pub(super) async fn synced(&self, number: u64, index: u64, by: tokio::time::Instant) -> bool {
        if let Some(v) = lock(&self.0.view).as_ref().filter(|v| v.number == number) {
            v.sync.send_if_modified(|want| {
                let ask = want.0 < index;
                if ask {
                    *want = (index, by);
                }
                ask
            });
        }
        self.caught_up(number, index, by).await
    }

    /// Whether the view `number`, still settled, has applied everything up to `rev`, waiting
    /// until `by` for its feed.
    pub(super) async fn caught_up(&self, number: u64, rev: u64, by: tokio::time::Instant) -> bool {
        loop {
            let moved = self.0.moved.notified();
            tokio::pin!(moved);
            moved.as_mut().enable();
            match lock(&self.0.view)
                .as_ref()
                .filter(|v| v.number == number && v.unsettled.is_none())
            {
                None => return false,
                Some(v) if v.index >= rev => return true,
                Some(_) => {}
            }
            if tokio::time::timeout_at(by, moved).await.is_err() {
                return false;
            }
        }
    }

    /// From the view `number`, if it is still settled, as one copy: the nodes (`given`, or the
    /// view's) and the tally, nothing suspended among what is to be placed (#552). The nodes are
    /// copied only if something is to be placed.
    pub(super) fn snapshot(
        &self,
        number: u64,
        given: Option<Vec<(Node, u64)>>,
    ) -> Option<(Vec<(Node, u64)>, Tally)> {
        let guard = lock(&self.0.view);
        let v = guard
            .as_ref()
            .filter(|v| v.number == number && v.unsettled.is_none())?;
        let uids = match &given {
            Some(g) => uids(g.iter().map(|(n, _)| n)),
            None => v.uids(),
        };
        let tally = tally_slots(&uids, v.instances.iter(), &v.suspended);
        let nodes = match given {
            Some(g) => g,
            None if tally.pending.is_empty() => Vec::new(),
            None => v.nodes.values().cloned().collect(),
        };
        Some((nodes, tally))
    }

    /// The instances whose operation is due or that are to be parked, at most `cap`, in key order, as
    /// one copy from the view `number` if it is of `lead` and settled; none otherwise (spec #157 B,
    /// section 10).
    pub(super) fn due(
        &self,
        number: u64,
        lead: &LeadToken,
        cap: usize,
    ) -> Option<Vec<(Key, u64, Arc<Instance>)>> {
        let guard = lock(&self.0.view);
        let v = guard
            .as_ref()
            .filter(|v| v.number == number && v.lead == *lead && v.unsettled.is_none())?;
        Some(
            v.ops
                .iter()
                .filter(|(k, (_, inst))| crate::ops::is_to_write(inst, v.suspended.covers(k)))
                .take(cap)
                .map(|(k, (rev, inst))| (k.clone(), *rev, inst.clone()))
                .collect(),
        )
    }

    /// The starts that are asked, at most `cap`, in key order, with what they are answered from: one
    /// copy from the view `number` if it is of `lead` and settled; none otherwise.
    pub(super) fn starts(&self, number: u64, lead: &LeadToken, cap: usize) -> Option<Starts> {
        let guard = lock(&self.0.view);
        let v = guard
            .as_ref()
            .filter(|v| v.number == number && v.lead == *lead && v.unsettled.is_none())?;
        let node_of = |inst: &Instance| {
            let key = keys::node(inst.status.node.as_ref()?).ok()?;
            let node = v.nodes.get(&key)?;
            (Some(node.0.metadata.uid) == inst.status.node_uid).then(|| node.clone())
        };
        let asked: Vec<_> = v
            .ops
            .iter()
            .filter(|(_, (_, inst))| inst.status.start_asked)
            .take(cap)
            .map(|(key, (revision, inst))| Start {
                key: key.clone(),
                revision: *revision,
                inst: inst.clone(),
                suspended: v.suspended.covers(key),
                node: node_of(inst),
            })
            .collect();
        if asked.is_empty() {
            return None;
        }
        let used = tally_slots(&v.uids(), v.instances.iter(), &v.suspended).used;
        Some(Starts { asked, used })
    }

    /// The ids of the view `number`'s nodes that are in service and take instances, by their
    /// record alone ([`Node::takes_instances`]; owner's decision Q362 b): the nodes the hold
    /// after a new lead waits for. None if the view is gone.
    pub(super) fn takers(&self, number: u64) -> Option<Vec<Uuid>> {
        let guard = lock(&self.0.view);
        let v = guard.as_ref().filter(|v| v.number == number)?;
        Some(
            v.nodes
                .values()
                .filter(|(n, _)| n.status.phase == NodePhase::Active && n.takes_instances())
                .map(|(n, _)| n.metadata.uid)
                .collect(),
        )
    }

    /// The view's number and index, and whether it is settled (tests).
    #[cfg(test)]
    pub(crate) fn current(&self) -> Option<(u64, u64, bool)> {
        lock(&self.0.view)
            .as_ref()
            .map(|v| (v.number, v.index, v.unsettled.is_none()))
    }

    /// Holds (or lets go) every feed (tests): a view that reaches nothing new.
    #[cfg(test)]
    pub(crate) fn hold_feed(&self, hold: bool) {
        self.0.hold_feed.store(hold, Ordering::SeqCst);
    }

    /// The nodes of the view `number` (tests).
    #[cfg(test)]
    pub(crate) fn nodes(&self, number: u64) -> Option<Vec<(Node, u64)>> {
        lock(&self.0.view)
            .as_ref()
            .filter(|v| v.number == number)
            .map(|v| v.nodes.values().cloned().collect())
    }

    /// Ends the feed of the view in place, as a panic of its task would (tests).
    #[cfg(test)]
    pub(crate) async fn abort_feed(&self) {
        let handle = lock(&self.0.view)
            .as_mut()
            .and_then(|v| v.feed.as_ref())
            .map(|f| f.0.abort_handle());
        if let Some(h) = handle {
            h.abort();
            while !h.is_finished() {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Whether the feed of the view `number` has ended (tests): true once it is dropped.
    #[cfg(test)]
    pub(crate) async fn feed_ended(&self, number: u64) -> bool {
        lock(&self.0.view)
            .as_ref()
            .filter(|v| v.number == number)
            .and_then(|v| v.feed.as_ref())
            .is_none_or(|f| f.0.is_finished())
    }
}

/// Builds a settled view of `lead` (spec 4.2): watch, barrier (with the view's fence), linearizable
/// read, lead compared again; then starts its feed with the watch opened before the barrier. Its
/// number, taken before the barrier, which carries it: a build that fails leaves its number unused.
/// The caller has passed the gate. A test's hook is told before the watch's subscription is used
/// and before the barrier.
pub(super) async fn build(s: &Sched, lead: &LeadToken) -> Result<u64, ScheduleError> {
    let nodes = keys::nodes()?;
    let instances = keys::all_instances()?;
    let holds = holds::prefix()?;
    let read = [nodes.clone(), instances, holds.clone()];
    let watch = s.seam.watch_any(read.to_vec()).await?;
    #[cfg(test)]
    if let Some(h) = s.placing.hook() {
        h.subscribed().await;
        h.before_write().await;
    }
    let shared = &s.views.0;
    let number = shared.next.fetch_add(1, Ordering::SeqCst);
    let fence = Fence {
        run: s.run,
        view: number,
    };
    s.seam.barrier(fence).await?;
    let (rows, index) = s.seam.read_prefixes(&read).await?;
    if s.seam.lead_token().await? != *lead {
        return Err(StoreError::NotLeader {
            leader: s.seam.view().known_leader(),
        }
        .into());
    }
    let index = index.unwrap_or(0);
    let (sync, asked) = tokio::sync::watch::channel((index, tokio::time::Instant::now()));
    let mut view = View {
        number,
        lead: *lead,
        index,
        unsettled: None,
        nodes: BTreeMap::new(),
        instances: BTreeMap::new(),
        ops: BTreeMap::new(),
        suspended: Suspended::default(),
        nodes_prefix: nodes,
        holds_prefix: holds,
        sync,
        feed: None,
    };
    for (k, v) in rows {
        if k.has_prefix(&view.nodes_prefix) {
            if let Some(n) = node_of(&k, &v.value, v.revision) {
                view.nodes.insert(k, n);
            }
        } else if k.has_prefix(&view.holds_prefix) {
            view.suspended.apply(&k, Some(&v.value));
        } else {
            view.put_instance(&k, v.revision, Some(&v.value));
        }
    }
    let mut slot = lock(&shared.view);
    // Started under the lock: its first group waits until the view is in place.
    view.feed = Some(Feed(tokio::spawn(feed(
        Arc::downgrade(shared),
        number,
        watch,
        asked,
    ))));
    // The view replaced, if any, aborts its own feed as it is dropped.
    *slot = Some(view);
    drop(slot);
    shared.moved.notify_waiters();
    Ok(number)
}

/// The feed of the view `number`: applies each group of changes as it comes, in order, and
/// publishes its index; asked by a pass to hold every change up to an index by an instant, waits
/// until its watch holds them ([`Watch::reached`]), takes what its watch has queued and publishes
/// that index. On a lag or an end of its watch, or a watch that does not reach the index asked in
/// time, marks its view not settled and ends. It makes no store call. It ends when its view is
/// replaced or dropped (aborted, or at its next group).
async fn feed(
    shared: Weak<Shared>,
    number: u64,
    mut watch: Watch,
    mut asked: tokio::sync::watch::Receiver<(u64, tokio::time::Instant)>,
) {
    loop {
        // Both are cancel-safe: a group not taken stays queued.
        let (got, index) = tokio::select! {
            got = watch.next_group() => (Some(got), None),
            changed = asked.changed() => match changed {
                Ok(()) => (None, Some(*asked.borrow_and_update())),
                // Its view is gone.
                Err(_) => return,
            },
        };
        // A test's hold: what was taken waits.
        #[cfg(test)]
        while shared
            .upgrade()
            .is_some_and(|s| s.hold_feed.load(Ordering::SeqCst))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Asked to hold every change up to `index`: once the watch holds them.
        let reached = match index {
            Some((index, by)) => watch.reached(index, by).await.is_ok(),
            None => true,
        };
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let mut guard = lock(&shared.view);
        let Some(view) = guard.as_mut().filter(|v| v.number == number) else {
            return;
        };
        let mut end = None;
        match got {
            Some(Ok(group)) => view.apply(&group),
            Some(Err(e)) => end = Some(e),
            // Not reached in time, or the watch could not say: as a feed that lags.
            None if !reached => end = Some(StoreError::WatchLagged),
            None => {
                // Every change up to `index` is queued: taken, it is all applied.
                while let Some(got) = watch.try_next_group() {
                    match got {
                        Ok(group) => view.apply(&group),
                        Err(e) => {
                            end = Some(e);
                            break;
                        }
                    }
                }
                if end.is_none()
                    && let Some((index, _)) = index
                {
                    view.index = view.index.max(index);
                }
            }
        }
        if let Some(e) = &end {
            view.unsettled.get_or_insert(match e {
                StoreError::WatchLagged => Why::Lagged,
                _ => Why::Ended,
            });
        }
        drop(guard);
        shared.moved.notify_waiters();
        if end.is_some() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;

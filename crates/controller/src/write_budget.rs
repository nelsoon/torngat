//! The write budget of a node (#158): a token bucket per node, spent by the store writes its
//! control calls cause, so that one node changing its reports in a loop cannot flood the store's
//! log. The arithmetic is that of the `Sync` stream limit ([`crate::sync_service::SyncLimit`]):
//! whole tokens, one per `every`, at most [`MAX_NODES`] nodes remembered, and only a full bucket
//! is ever forgotten, so forgetting gives nothing away.
//!
//! - **Charged** writes take a token each: one per store write proposed, a lost compare-and-swap
//!   try included (the log takes it too). A call that changes nothing proposes none.
//! - **Exempt** writes are never refused (a write that gives something back: a delete confirmed,
//!   a volume or a pool released, a volume closed, a node's first registration, and a
//!   registration only while the leader holds a removal of the node's controller role, and only
//!   for the one step that ends its wait, `crate::removals::step_of_removal`; any other change of
//!   the compute or the membership report is charged; and the writes of a key request, made
//!   before they are counted, [`Spend::made`]). They take a token when there is one.
//! - The bucket is soft state of the leader: a new leader starts every bucket full.
//! - Its parameters ([`Params`]: the mode, the burst, the time per token) are the platform
//!   setting `platform/settings/nodewrites` ([`torngat_api::settings::NodeWrites`]), which the
//!   control service follows through its node index ([`follow_setting`]): until the index has
//!   read it, and for a stored value that does not decode, the setting's defaults ([`MODE`],
//!   [`BURST`], [`EVERY`]), never "no limit". [`Mode::Enforce`] refuses a charge on an empty bucket
//!   (with the time to the next token); [`Mode::CountOnly`] (the setting's `count`) serves it all
//!   the same and counts it. A change cuts each bucket down to the new burst at once and never
//!   raises one: it fills at the new rate from the change on ([`WriteBudget::set`]).
//!
//! What is counted (never a key, a token or a report's content): writes charged, writes exempt,
//! charges that found the bucket empty, the nodes in that case, and, in each interval, the lowest
//! level any bucket reached and the lowest among the nodes that were not over (the margin).
//! [`WriteBudget::take_summary`] gives what moved since its last call, for one log line a minute;
//! a node over its budget is named in the log at most once a minute.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use torngat_api::settings::{BudgetMode, NodeWrites};
use uuid::Uuid;

use crate::identity::Caller;
use crate::service::Faults;

/// Writes a node may cause at once before the rate applies (owner's decision of 2026-12-01 on
/// #158), while the setting does not say otherwise.
pub const BURST: u32 = 200;

/// Then, one write per this: 5 a second, while the setting does not say otherwise.
pub const EVERY: Duration = Duration::from_millis(200);

/// What a charge on an empty bucket does while the setting does not say otherwise: refused
/// (owner's decision of 2026-12-19 on #158).
pub const MODE: Mode = Mode::Enforce;

/// Nodes remembered; past it, those whose bucket is full are forgotten.
pub const MAX_NODES: usize = 65_536;

/// Writing calls of one node in flight at once; the others wait, they are not refused (a
/// real agent has about 5 at most). Per node, not per connection: it holds with any number of
/// connections, and a heartbeat on the same connection never waits behind them.
pub const WRITES_IN_FLIGHT: usize = 16;

/// The least a refused node is told to wait: with it an honest node that ran dry sends 5 writes,
/// waits a second, and sends 5 more, which is its rate.
pub const MIN_RETRY: Duration = Duration::from_secs(1);

/// How often the counters are logged, and a node over its budget is named at most.
pub const LOG_EVERY: Duration = Duration::from_secs(60);

/// What a charge on an empty bucket does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Served, and counted (the setting's `count`).
    CountOnly,
    /// Refused, with the time to the next token.
    Enforce,
}

/// What the budget runs on: the setting's values in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub mode: Mode,
    /// Tokens of a full bucket: at least one.
    pub burst: u32,
    /// The time per token.
    pub every: Duration,
}

impl Params {
    /// The values in effect of `setting`: its fields, or the release's default for those it
    /// leaves out. A rate of 0 (which the setting's bounds never give) is taken as 1 a second.
    pub fn of(setting: &NodeWrites) -> Self {
        Self {
            mode: match setting.mode() {
                BudgetMode::Count => Mode::CountOnly,
                BudgetMode::Enforce => Mode::Enforce,
            },
            burst: setting.burst().max(1),
            every: Duration::from_secs(1) / setting.writes_per_second().max(1),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u32,
    /// When the last token was counted in.
    at: Instant,
}

/// `b` brought up to `now` under `p`: whole tokens, never above the burst.
fn refill(p: &Params, b: &mut Bucket, now: Instant) {
    if p.every.is_zero() {
        b.tokens = p.burst;
        b.at = now;
        return;
    }
    let n = now.saturating_duration_since(b.at).as_nanos() / p.every.as_nanos();
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    if n > 0 {
        b.tokens = b.tokens.saturating_add(n).min(p.burst);
        b.at = if b.tokens == p.burst {
            now
        } else {
            b.at + p.every * n
        };
    }
}

#[derive(Debug)]
struct State {
    /// The parameters in effect.
    params: Params,
    nodes: HashMap<Uuid, Bucket>,
    /// The nodes found over their budget since the last summary.
    over: HashSet<Uuid>,
    /// The lowest level each node's bucket reached since the last summary.
    low: HashMap<Uuid, u32>,
}

impl State {
    fn reached(&mut self, node: Uuid, level: u32) {
        let low = self.low.entry(node).or_insert(level);
        *low = (*low).min(level);
    }
}

/// What moved since the last summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Charged writes served: with [`Mode::CountOnly`] this includes the `over` ones, which are
    /// served all the same (in [`Mode::Enforce`] they are refused and not counted here).
    pub charged: u64,
    /// Exempt writes, a key request's included ([`Spend::made`]).
    pub exempt: u64,
    /// Charges that found the bucket empty: refused in [`Mode::Enforce`], served in
    /// [`Mode::CountOnly`].
    pub over: u64,
    /// Those of `over` that were refused, by the mode in effect at each charge (a mode changed
    /// inside the interval splits `over`: the rest were served).
    pub refused: u64,
    /// Distinct nodes among them.
    pub nodes_over: usize,
    /// The lowest level any bucket reached since the last summary (of the burst in effect).
    pub lowest_level: u32,
    /// The lowest level among the nodes that were not over their budget in that time: the margin
    /// of the nodes that behaved. `None` if every node touched was over.
    pub lowest_level_not_over: Option<u32>,
}

/// Each counter on its own: a summary loads them one after the other while charges go on, so
/// no count may be derived from two of them (#158). `over` is `refused` plus `served_over`: a
/// charge counted in one of them is counted whole, in this summary or the next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Totals {
    charged: u64,
    exempt: u64,
    refused: u64,
    served_over: u64,
}

/// The write budget of every node, by the node's id.
#[derive(Debug)]
pub struct WriteBudget {
    max_nodes: usize,
    state: Mutex<State>,
    charged: AtomicU64,
    exempt: AtomicU64,
    /// Charges over the budget refused ([`Mode::Enforce`]).
    refused: AtomicU64,
    /// Charges over the budget served all the same ([`Mode::CountOnly`]).
    served_over: AtomicU64,
    /// The totals at the last summary.
    logged: Mutex<Totals>,
    /// The nodes named in the log for being over, at most once a minute each.
    named: Faults<u64>,
    /// Run once by [`WriteBudget::take_summary`] between its loads of the counters (the tests').
    #[cfg(test)]
    between_loads: Mutex<Option<fn(&WriteBudget)>>,
}

/// The product's budget, until it reads its setting: [`MODE`], [`BURST`], [`EVERY`], which are the
/// setting's defaults (`the_constants_are_the_settings_defaults`).
impl Default for WriteBudget {
    fn default() -> Self {
        Self::with(MODE, BURST, EVERY, MAX_NODES, LOG_EVERY)
    }
}

impl WriteBudget {
    /// A budget of its own parameters (the tests').
    pub fn with(
        mode: Mode,
        burst: u32,
        every: Duration,
        max_nodes: usize,
        name_every: Duration,
    ) -> Self {
        let params = Params {
            mode,
            burst: burst.max(1),
            every,
        };
        Self {
            max_nodes,
            state: Mutex::new(State {
                params,
                nodes: HashMap::new(),
                over: HashSet::new(),
                low: HashMap::new(),
            }),
            charged: AtomicU64::new(0),
            exempt: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            served_over: AtomicU64::new(0),
            logged: Mutex::default(),
            named: Faults::default().spaced(name_every),
            #[cfg(test)]
            between_loads: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The parameters in effect.
    pub fn params(&self) -> Params {
        self.lock().params
    }

    /// Runs on the values in effect of `setting` from now on ([`WriteBudget::set_at`]).
    pub fn set(&self, setting: &NodeWrites) {
        self.set_at(Params::of(setting), Instant::now());
    }

    /// Runs on the values in effect of `setting`, the first the node index read, in place of
    /// those it was built with. If they differ, every bucket is forgotten: a node's next write
    /// starts a full bucket of the new burst, as on a new leader. Without it a node that wrote
    /// while the index was being built would keep the defaults' bucket, and never get a higher
    /// stored burst until it refilled. At most one burst more per node, once per control service.
    /// The same parameters change nothing.
    pub fn start(&self, setting: &NodeWrites) {
        let params = Params::of(setting);
        let mut st = self.lock();
        if st.params == params {
            return;
        }
        st.params = params;
        st.nodes.clear();
        // `over` and `low` are kept: they are what happened since the last summary (a node
        // refused, the lowest level a bucket reached), still true, and the minute's log line must
        // name them; `set_at` keeps them too. They are emptied by the summary only.
        drop(st);
        tracing::info!(mode = ?params.mode, burst = params.burst, every = ?params.every,
            "node write budget: the stored setting is in effect");
    }

    /// Runs on `params` from `now` on. A change gives no node more than the new burst: each
    /// bucket is first brought up to `now` at the old rate, then cut down to the new burst, and
    /// fills at the new rate from `now` (what it had earned towards its next token is dropped). A
    /// higher burst raises no bucket at once. A node with no bucket gets a full one of the new
    /// burst when it first spends, as it would have before. The same parameters change nothing.
    pub(crate) fn set_at(&self, params: Params, now: Instant) {
        let mut st = self.lock();
        let old = st.params;
        if old == params {
            return;
        }
        for b in st.nodes.values_mut() {
            refill(&old, b, now);
            b.tokens = b.tokens.min(params.burst);
            b.at = now;
        }
        st.params = params;
        drop(st);
        tracing::info!(mode = ?params.mode, burst = params.burst, every = ?params.every,
            "node write budget: the setting in effect changed");
    }

    /// The bucket of `node` as of `now`, a full one if it has none; making room first, by
    /// forgetting full buckets only.
    fn bucket<'a>(&self, st: &'a mut State, node: Uuid, now: Instant) -> &'a mut Bucket {
        let p = st.params;
        if st.nodes.len() >= self.max_nodes && !st.nodes.contains_key(&node) {
            st.nodes.retain(|_, b| {
                let mut b = *b;
                refill(&p, &mut b, now);
                b.tokens < p.burst
            });
        }
        let b = st.nodes.entry(node).or_insert(Bucket {
            tokens: p.burst,
            at: now,
        });
        refill(&p, b, now);
        b
    }

    /// Takes one token of `node` for a write it causes, and says how long to wait if there is
    /// none: `Err` only in [`Mode::Enforce`]; in [`Mode::CountOnly`] the write goes on and is
    /// counted. The second is true when the node is to be named in the log (over its budget, and
    /// not named within the last [`LOG_EVERY`]).
    fn charge_at(&self, node: Uuid, now: Instant) -> (Result<(), Duration>, bool) {
        let mut st = self.lock();
        let Params { mode, every, .. } = st.params;
        let b = self.bucket(&mut st, node, now);
        if b.tokens > 0 {
            b.tokens -= 1;
            let left = b.tokens;
            st.reached(node, left);
            drop(st);
            self.charged.fetch_add(1, Ordering::Relaxed);
            return (Ok(()), false);
        }
        let wait = (b.at + every).saturating_duration_since(now);
        st.over.insert(node);
        st.reached(node, 0);
        drop(st);
        let verdict = match mode {
            Mode::CountOnly => {
                self.served_over.fetch_add(1, Ordering::Relaxed);
                self.charged.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Mode::Enforce => {
                self.refused.fetch_add(1, Ordering::Relaxed);
                Err(wait)
            }
        };
        // Any value that changes with the count: the node is named once per interval, not once.
        let over = self.refused.load(Ordering::Relaxed) + self.served_over.load(Ordering::Relaxed);
        (verdict, self.named.note_at(node, Some(over), now))
    }

    /// Takes one token of `node` for a write that is never refused, if there is one.
    fn exempt_at(&self, node: Uuid, now: Instant) {
        let mut st = self.lock();
        let b = self.bucket(&mut st, node, now);
        b.tokens = b.tokens.saturating_sub(1);
        let left = b.tokens;
        st.reached(node, left);
        drop(st);
        self.exempt.fetch_add(1, Ordering::Relaxed);
    }

    /// A charged write of `node`, about to be proposed: `Err(wait)` when it is to be refused
    /// ([`Mode::Enforce`] with an empty bucket).
    pub fn charge(&self, node: &Caller) -> Result<(), Duration> {
        let (verdict, say) = self.charge_at(node.uid, Instant::now());
        if say {
            tracing::warn!(node = %node, "node over its write budget");
        }
        verdict
    }

    /// An exempt write of `node`, about to be proposed: counted, never refused.
    pub fn exempt(&self, node: &Caller) {
        self.exempt_at(node.uid, Instant::now());
    }

    /// What moved since the last call, or `None` if nothing did.
    pub fn take_summary(&self) -> Option<Summary> {
        let now = Totals {
            charged: self.charged.load(Ordering::Relaxed),
            exempt: self.exempt.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            served_over: {
                #[cfg(test)]
                self.run_between_loads();
                self.served_over.load(Ordering::Relaxed)
            },
        };
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        let before = std::mem::replace(&mut *logged, now);
        drop(logged);
        let (over, low, burst) = {
            let mut st = self.lock();
            let burst = st.params.burst;
            (
                std::mem::take(&mut st.over),
                std::mem::take(&mut st.low),
                burst,
            )
        };
        let lowest_level = low.values().copied().min().unwrap_or(burst);
        let lowest_level_not_over = low
            .iter()
            .filter(|(n, _)| !over.contains(n))
            .map(|(_, l)| *l)
            .min();
        let refused = now.refused - before.refused;
        (now != before).then(|| Summary {
            charged: now.charged - before.charged,
            exempt: now.exempt - before.exempt,
            over: refused + (now.served_over - before.served_over),
            refused,
            nodes_over: over.len(),
            lowest_level,
            lowest_level_not_over,
        })
    }

    #[cfg(test)]
    fn run_between_loads(&self) {
        let hook = self
            .between_loads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    /// How many nodes it remembers.
    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.lock().nodes.len()
    }
}

/// The places of the writing calls of each node ([`WRITES_IN_FLIGHT`] each), by the node's id.
/// Only the calls that write take one (`Register`, the four reports, `GetVolumeKey`): never
/// `Heartbeat`, the streams, or the reads. A node's entry is forgotten only when it has no call
/// in flight or waiting, so forgetting gives nothing away; past [`MAX_NODES`] idle ones are
/// dropped when a new node comes.
#[derive(Debug)]
pub(crate) struct WriteSlots {
    per_node: usize,
    max_nodes: usize,
    nodes: Mutex<HashMap<Uuid, std::sync::Arc<tokio::sync::Semaphore>>>,
}

impl Default for WriteSlots {
    fn default() -> Self {
        Self::with(WRITES_IN_FLIGHT, MAX_NODES)
    }
}

impl WriteSlots {
    pub(crate) fn with(per_node: usize, max_nodes: usize) -> Self {
        Self {
            per_node: per_node.max(1),
            max_nodes,
            nodes: Mutex::default(),
        }
    }

    /// A place of `node`, waiting for one if its calls hold them all. Given back when the permit
    /// is dropped: the call ended, failed, or was cut.
    /// `None` only if the semaphore was closed, which nothing does.
    pub(crate) async fn take(&self, node: Uuid) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let slots = {
            let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
            if nodes.len() >= self.max_nodes && !nodes.contains_key(&node) {
                // Idle: nobody holds or waits on it.
                nodes.retain(|_, s| std::sync::Arc::strong_count(s) > 1);
            }
            nodes
                .entry(node)
                .or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(self.per_node)))
                .clone()
        };
        slots.acquire_owned().await.ok()
    }

    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Logs what moved, once a [`LOG_EVERY`], until the budget is dropped. Needs a runtime.
pub(crate) fn log_every_minute(budget: &std::sync::Arc<WriteBudget>) {
    let budget = std::sync::Arc::downgrade(budget);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(LOG_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(budget) = budget.upgrade() else {
                return;
            };
            if let Some(s) = budget.take_summary() {
                let p = budget.params();
                tracing::info!(
                    charged = s.charged,
                    exempt = s.exempt,
                    over = s.over,
                    refused = s.refused,
                    served_over = s.over.saturating_sub(s.refused),
                    nodes_over = s.nodes_over,
                    lowest_level = s.lowest_level,
                    lowest_level_not_over = s.lowest_level_not_over,
                    burst = p.burst,
                    every = ?p.every,
                    "node write budget"
                );
            }
        }
    });
}

/// Runs `budget` on the setting `setting` gives (`None` until the node index is first built),
/// until the budget is dropped or the sender is (then on the last values). The first value read
/// is what the budget starts on ([`WriteBudget::start`]); each later one changes it
/// ([`WriteBudget::set`]). Needs a runtime.
pub(crate) fn follow_setting(
    budget: &std::sync::Arc<WriteBudget>,
    mut setting: tokio::sync::watch::Receiver<Option<NodeWrites>>,
) {
    let budget = std::sync::Arc::downgrade(budget);
    tokio::spawn(async move {
        let mut started = false;
        loop {
            let s = *setting.borrow_and_update();
            let Some(b) = budget.upgrade() else {
                return;
            };
            if let Some(s) = s {
                if started {
                    b.set(&s);
                } else {
                    b.start(&s);
                    started = true;
                }
            }
            drop(b);
            if setting.changed().await.is_err() {
                return;
            }
        }
    });
}

/// The writes of one call of `node`: what a handler spends from.
#[derive(Clone, Copy)]
pub(crate) struct Spend<'a> {
    pub budget: &'a WriteBudget,
    pub node: &'a Caller,
}

impl Spend<'_> {
    /// A charged write is about to be proposed: `RESOURCE_EXHAUSTED` with the time to come back
    /// (`torngat-retry-after-ms`, at least [`MIN_RETRY`]) if the node's bucket is empty and the
    /// budget enforces. Count-only always answers `Ok`. A refused call writes nothing: each caller
    /// spends before the write it proposes and returns the refusal.
    pub fn charged(&self) -> Result<(), tonic::Status> {
        self.budget.charge(self.node).map_err(|wait| {
            crate::sync_service::retry_after(
                tonic::Status::resource_exhausted(
                    "the node's write budget is used up, retry later",
                ),
                wait.max(MIN_RETRY),
            )
        })
    }

    /// `writes` writes already proposed (`Volume.Key`'s, which the control service counts after
    /// the call: #144 S2-3b, owner's decision Q367 a): exempt, each taking a token when there is
    /// one, never refused (a refusal would refuse nothing: they were made) and never counted as
    /// over, so that under [`Mode::Enforce`] `over` means refused and nothing else (#158). Bounded
    /// apart from the bucket: two per volume whose key is first made for the node, each record
    /// once.
    pub fn made(&self, writes: u8) {
        for _ in 0..writes {
            self.exempt();
        }
    }

    /// A write that gives back is about to be proposed: never refused.
    pub fn exempt(&self) {
        self.budget.exempt(self.node);
    }

    /// [`Spend::exempt`] if `exempt`, else [`Spend::charged`].
    pub fn write(&self, exempt: bool) -> Result<(), tonic::Status> {
        if exempt {
            self.exempt();
            Ok(())
        } else {
            self.charged()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn budget(mode: Mode, burst: u32, max_nodes: usize) -> WriteBudget {
        WriteBudget::with(
            mode,
            burst,
            Duration::from_millis(200),
            max_nodes,
            Duration::from_secs(60),
        )
    }

    fn ok(r: (Result<(), Duration>, bool)) -> bool {
        r.0.is_ok()
    }

    #[test]
    fn the_product_budget_is_5_a_second_with_a_burst_of_200() {
        assert_eq!(BURST, 200);
        assert_eq!(EVERY * 5, Duration::from_secs(1));
        assert_eq!(MAX_NODES, 65_536);
    }

    /// #158: what the budget runs on until it reads its setting (and for a stored value that does
    /// not decode) is the setting's defaults, the mode included, so that the two cannot drift
    /// apart; and the product's budget is built on them.
    #[test]
    fn the_constants_are_the_settings_defaults() {
        let d = torngat_api::settings::NodeWrites::default();
        assert_eq!(BURST, d.burst());
        assert_eq!(EVERY * d.writes_per_second(), Duration::from_secs(1));
        assert_eq!(d.mode(), BudgetMode::Enforce);
        assert_eq!(MODE, Mode::Enforce);
        let defaults = Params {
            mode: MODE,
            burst: BURST,
            every: EVERY,
        };
        assert_eq!(Params::of(&d), defaults);
        assert_eq!(WriteBudget::default().params(), defaults);
    }

    /// #158: the values in effect of a setting: `every` is a second over the rate, and `count`
    /// serves.
    #[test]
    fn the_params_are_the_settings_values_in_effect() {
        let s = NodeWrites::new(Some(4), Some(50), Some(BudgetMode::Count)).unwrap();
        assert_eq!(
            Params::of(&s),
            Params {
                mode: Mode::CountOnly,
                burst: 50,
                every: Duration::from_millis(250),
            }
        );
        let s = NodeWrites::new(Some(50), None, None).unwrap();
        assert_eq!(Params::of(&s).every, Duration::from_millis(20));
        assert_eq!(Params::of(&s).burst, BURST);
        assert_eq!(Params::of(&s).mode, Mode::Enforce);
    }

    /// #158: a change of the setting gives no node more than the new burst. A lower burst cuts a
    /// bucket above it at once and leaves one below it as it was; a higher burst raises no bucket
    /// at once, which then fills at the new rate from the change.
    #[test]
    fn a_lower_burst_cuts_a_bucket_and_a_higher_one_fills_at_its_rate() {
        let b = budget(Mode::Enforce, 10, 10);
        let (full, spent) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let t = Instant::now();
        let served = |n: Uuid, at: Instant| (0..100).take_while(|_| ok(b.charge_at(n, at))).count();
        // 9 left for one, 2 for the other.
        assert!(ok(b.charge_at(full, t)));
        for _ in 0..8 {
            assert!(ok(b.charge_at(spent, t)));
        }
        let params = |burst, ms| Params {
            mode: Mode::Enforce,
            burst,
            every: Duration::from_millis(ms),
        };
        b.set_at(params(4, 200), t);
        assert_eq!(b.params(), params(4, 200));
        assert_eq!(served(full, t), 4, "cut to the new burst");
        assert_eq!(served(spent, t), 2, "below it: as it was");
        // A node with no bucket yet: a full one of the burst in effect.
        assert_eq!(served(Uuid::from_u128(3), t), 4);
        // Higher, and faster: nothing at once.
        b.set_at(params(20, 100), t);
        assert!(b.charge_at(full, t).0.is_err(), "not raised at once");
        assert_eq!(b.charge_at(full, t).0, Err(Duration::from_millis(100)));
        // One token per 100 ms from the change.
        let later = t + Duration::from_millis(100);
        assert_eq!(served(full, later), 1);
        // Never more than the new burst, however long it waited.
        assert_eq!(served(full, later + Duration::from_secs(60)), 20);
        // Bucket time is the change's: a lower rate set at `t2` counts from `t2`.
        let t2 = later + Duration::from_secs(60);
        b.set_at(params(20, 1000), t2);
        assert_eq!(served(full, t2 + Duration::from_millis(999)), 0);
        assert_eq!(served(full, t2 + Duration::from_millis(1000)), 1);
    }

    /// How many charges of `n` at `at` are served (at most 10,000).
    fn served_at(b: &WriteBudget, n: Uuid, at: Instant) -> usize {
        (0..10_000).take_while(|_| ok(b.charge_at(n, at))).count()
    }

    /// Waits until `budget` runs on a burst of `burst`, at most 5 s.
    async fn burst_becomes(budget: &WriteBudget, burst: u32) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while budget.params().burst != burst {
            assert!(Instant::now() < deadline, "not {burst} within 5 s");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// #158: a node that wrote before the node index was first built (on the defaults the budget
    /// starts on) gets the stored setting's burst once it is read: the first value replaces the
    /// startup buckets. A later change raises no bucket at once, as before. And nothing is read
    /// until the index is built (`None`): the startup values stay.
    #[tokio::test]
    async fn the_first_setting_read_replaces_the_buckets_of_the_startup_window() {
        let budget = std::sync::Arc::new(budget(Mode::Enforce, 50, 10));
        let (tx, rx) = tokio::sync::watch::channel(None);
        follow_setting(&budget, rx);
        let n = Uuid::from_u128(1);
        let t = Instant::now();
        assert_eq!(served_at(&budget, n, t), 50, "the startup burst");
        // Not built yet: nothing changes.
        tx.send_modify(|_| {});
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(budget.params().burst, 50);
        let stored = NodeWrites::new(Some(1), Some(400), None).unwrap();
        tx.send(Some(stored)).unwrap();
        burst_becomes(&budget, 400).await;
        let t = Instant::now();
        assert_eq!(served_at(&budget, n, t), 400, "the stored burst, full");
        // A later change cuts and never raises.
        let higher = NodeWrites::new(Some(1), Some(500), None).unwrap();
        tx.send(Some(higher)).unwrap();
        burst_becomes(&budget, 500).await;
        assert_eq!(
            served_at(&budget, n, Instant::now()),
            0,
            "not raised at once"
        );
    }

    /// #158: the first value read that is the defaults the budget started on forgets nothing.
    #[test]
    fn a_first_setting_equal_to_the_startup_values_forgets_nothing() {
        let b = WriteBudget::default();
        let n = Uuid::from_u128(1);
        let t = Instant::now();
        assert_eq!(served_at(&b, n, t), 200);
        b.start(&NodeWrites::default());
        assert_eq!(served_at(&b, n, t), 0);
        assert_eq!(b.remembered(), 1);
    }

    /// #158: the mode is the setting's (owner's decision of 2026-12-19: a stored `count` is
    /// honoured): `count` serves a node with an empty bucket, `enforce` refuses it again.
    #[test]
    fn the_mode_comes_from_the_setting() {
        let b = budget(Mode::Enforce, 2, 10);
        let n = Uuid::from_u128(1);
        let t = Instant::now();
        assert!(ok(b.charge_at(n, t)) && ok(b.charge_at(n, t)));
        assert!(b.charge_at(n, t).0.is_err());
        let count = NodeWrites::new(Some(5), Some(50), Some(BudgetMode::Count)).unwrap();
        b.set_at(Params::of(&count), t);
        assert!(ok(b.charge_at(n, t)), "count serves");
        b.set_at(Params::of(&NodeWrites::default()), t);
        assert!(b.charge_at(n, t).0.is_err(), "the default enforces");
        let s = b.take_summary().unwrap();
        assert_eq!((s.charged, s.over), (3, 3));
    }

    #[test]
    fn a_bucket_serves_its_burst_then_one_write_per_200_ms() {
        let b = budget(Mode::Enforce, 3, 10);
        let n = Uuid::from_u128(1);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(ok(b.charge_at(n, t0)));
        }
        let (r, _) = b.charge_at(n, t0);
        assert_eq!(r, Err(Duration::from_millis(200)));
        // Whole tokens: 199 ms gives none, 200 ms one, and the wait shrinks as time passes.
        let (r, _) = b.charge_at(n, t0 + Duration::from_millis(150));
        assert_eq!(r, Err(Duration::from_millis(50)));
        assert!(b.charge_at(n, t0 + Duration::from_millis(199)).0.is_err());
        assert!(ok(b.charge_at(n, t0 + Duration::from_millis(200))));
        assert!(b.charge_at(n, t0 + Duration::from_millis(200)).0.is_err());
        // Never more than the burst, however long it waited.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(ok(b.charge_at(n, later)));
        }
        assert!(b.charge_at(n, later).0.is_err());
    }

    #[test]
    fn one_node_over_its_budget_leaves_the_others_theirs() {
        let b = budget(Mode::Enforce, 2, 10);
        let (a, c) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let t = Instant::now();
        assert!(ok(b.charge_at(a, t)));
        assert!(ok(b.charge_at(a, t)));
        assert!(b.charge_at(a, t).0.is_err());
        assert!(ok(b.charge_at(c, t)));
    }

    #[test]
    fn count_only_serves_an_empty_bucket_and_counts_it() {
        let b = budget(Mode::CountOnly, 2, 10);
        let n = Uuid::from_u128(7);
        let t = Instant::now();
        for _ in 0..5 {
            assert!(ok(b.charge_at(n, t)));
        }
        let s = b.take_summary().unwrap();
        assert_eq!((s.charged, s.over, s.nodes_over), (5, 3, 1));
        assert_eq!(s.lowest_level, 0);
    }

    /// #158: the minute's counts say what was done to the writes they count, whatever the mode is
    /// when the line is written: a mode changed inside the minute splits `over` into `refused`
    /// and the rest, served.
    #[test]
    fn a_mode_changed_inside_the_interval_splits_over_into_refused_and_served() {
        let b = budget(Mode::CountOnly, 1, 10);
        let n = Uuid::from_u128(7);
        let t = Instant::now();
        for _ in 0..4 {
            let _ = b.charge_at(n, t);
        }
        let mut p = b.params();
        p.mode = Mode::Enforce;
        b.set_at(p, t);
        for _ in 0..2 {
            let _ = b.charge_at(n, t);
        }
        let s = b.take_summary().unwrap();
        assert_eq!((s.over, s.refused), (5, 2));
        assert_eq!(s.over - s.refused, 3, "served over their budget");
    }

    /// #158: a charge counted while a summary loads the counters is counted whole in that summary
    /// or the next one: never more refused than over in a summary (the log line's `served_over`
    /// is their difference), and none lost. Deterministic: the charge runs between the loads.
    #[test]
    fn a_charge_while_a_summary_loads_the_counters_is_counted_whole_once() {
        // No token comes back within the test (an hour each).
        let b = WriteBudget::with(
            Mode::Enforce,
            1,
            Duration::from_secs(3600),
            10,
            Duration::from_secs(60),
        );
        let n = Uuid::from_u128(7);
        let _ = b.charge_at(n, Instant::now());
        *b.between_loads.lock().unwrap() = Some(|b| {
            assert!(b.charge_at(Uuid::from_u128(7), Instant::now()).0.is_err());
        });
        let first = b.take_summary();
        assert!(b.between_loads.lock().unwrap().is_none(), "the hook ran");
        assert!(b.charge_at(n, Instant::now()).0.is_err());
        let summaries: Vec<Summary> = [first, b.take_summary()].into_iter().flatten().collect();
        for s in &summaries {
            assert!(s.refused <= s.over, "{s:?}");
        }
        let total = |f: fn(&Summary) -> u64| summaries.iter().map(f).sum::<u64>();
        assert_eq!(
            (
                total(|s| s.charged),
                total(|s| s.over),
                total(|s| s.refused)
            ),
            (1, 2, 2)
        );
    }

    #[test]
    fn enforce_refuses_an_empty_bucket_and_counts_the_refusal_not_a_charge() {
        let b = budget(Mode::Enforce, 2, 10);
        let n = Uuid::from_u128(7);
        let t = Instant::now();
        for _ in 0..5 {
            let _ = b.charge_at(n, t);
        }
        let s = b.take_summary().unwrap();
        assert_eq!((s.charged, s.over), (2, 3));
    }

    #[test]
    fn an_exempt_write_is_never_refused_and_takes_a_token_when_there_is_one() {
        for mode in [Mode::CountOnly, Mode::Enforce] {
            let b = budget(mode, 2, 10);
            let n = Uuid::from_u128(3);
            let t = Instant::now();
            b.exempt_at(n, t);
            assert!(ok(b.charge_at(n, t)));
            // Empty now: exempt goes on, takes nothing, and the bucket stays empty (not
            // negative), so the next charge is over.
            b.exempt_at(n, t);
            b.exempt_at(n, t);
            assert_eq!(ok(b.charge_at(n, t)), mode == Mode::CountOnly);
            let s = b.take_summary().unwrap();
            assert_eq!(s.exempt, 3);
            assert_eq!(s.over, 1);
            assert_eq!(s.lowest_level, 0);
        }
    }

    #[test]
    fn the_lowest_level_is_what_the_fullest_use_left() {
        let b = budget(Mode::CountOnly, 10, 10);
        let t = Instant::now();
        for _ in 0..3 {
            let _ = b.charge_at(Uuid::from_u128(1), t);
        }
        let _ = b.charge_at(Uuid::from_u128(2), t);
        let s = b.take_summary().unwrap();
        assert_eq!(s.lowest_level, 7);
        assert_eq!((s.charged, s.over, s.nodes_over), (4, 0, 0));
    }

    #[test]
    fn the_lowest_levels_are_of_the_interval_and_of_the_nodes_not_over() {
        let b = budget(Mode::CountOnly, 4, 10);
        let t = Instant::now();
        let (calm, noisy) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let _ = b.charge_at(calm, t);
        for _ in 0..6 {
            let _ = b.charge_at(noisy, t);
        }
        let s = b.take_summary().unwrap();
        assert_eq!((s.lowest_level, s.lowest_level_not_over), (0, Some(3)));
        assert_eq!(s.nodes_over, 1);
        // The next interval starts again: only the calm node, and a higher level.
        let _ = b.charge_at(calm, t);
        let s = b.take_summary().unwrap();
        assert_eq!((s.lowest_level, s.lowest_level_not_over), (2, Some(2)));
        // Only a node that was over: no margin of nodes that behaved.
        let _ = b.charge_at(noisy, t);
        let s = b.take_summary().unwrap();
        assert_eq!((s.lowest_level, s.lowest_level_not_over), (0, None));
    }

    #[test]
    fn the_summary_gives_what_moved_and_nothing_when_nothing_did() {
        let b = budget(Mode::CountOnly, 1, 10);
        assert_eq!(b.take_summary(), None);
        let t = Instant::now();
        let n = Uuid::from_u128(1);
        let _ = b.charge_at(n, t);
        let _ = b.charge_at(n, t);
        let s = b.take_summary().unwrap();
        assert_eq!((s.charged, s.over, s.nodes_over), (2, 1, 1));
        assert_eq!(b.take_summary(), None);
        b.exempt_at(n, t);
        let s = b.take_summary().unwrap();
        assert_eq!((s.charged, s.exempt, s.over, s.nodes_over), (0, 1, 0, 0));
    }

    #[test]
    fn a_node_over_its_budget_is_named_once_a_minute() {
        let b = budget(Mode::CountOnly, 1, 10);
        let (n, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let t = Instant::now();
        let _ = b.charge_at(n, t);
        assert!(b.charge_at(n, t).1, "named the first time");
        assert!(!b.charge_at(n, t).1);
        // Refilled, spent, and over again within the minute: not named.
        let _ = b.charge_at(n, t + Duration::from_secs(59));
        assert!(!b.charge_at(n, t + Duration::from_secs(59)).1);
        let _ = b.charge_at(n, t + Duration::from_secs(61));
        assert!(b.charge_at(n, t + Duration::from_secs(61)).1, "and again");
        // Another node is named for itself.
        let _ = b.charge_at(other, t);
        assert!(b.charge_at(other, t).1);
    }

    type Permits = Vec<tokio::sync::OwnedSemaphorePermit>;

    async fn held(s: &WriteSlots, n: u128, k: usize) -> Permits {
        let mut v = Vec::new();
        for _ in 0..k {
            v.extend(s.take(Uuid::from_u128(n)).await);
        }
        v
    }

    #[tokio::test]
    async fn a_call_over_a_nodes_places_waits_and_a_second_node_is_not_slowed() {
        let s = WriteSlots::with(3, 10);
        let mut first = held(&s, 1, 3).await;
        // The 4th of the node waits, it is not refused.
        let waiting = s.take(Uuid::from_u128(1));
        tokio::pin!(waiting);
        let early = tokio::time::timeout(Duration::from_millis(100), &mut waiting).await;
        assert!(early.is_err(), "waits");
        // Another node has its own places.
        let other = tokio::time::timeout(Duration::from_millis(100), held(&s, 2, 3)).await;
        assert!(other.is_ok(), "a second node is not slowed");
        // It goes on when a place is given back.
        first.pop();
        let got = tokio::time::timeout(Duration::from_secs(2), waiting).await;
        assert!(got.is_ok(), "gets the place given back");
    }

    #[tokio::test]
    async fn a_place_is_given_back_when_the_call_is_cut_or_ends() {
        let s = std::sync::Arc::new(WriteSlots::with(1, 10));
        let n = Uuid::from_u128(1);
        let call = {
            let s = s.clone();
            tokio::spawn(async move {
                let _slot = s.take(n).await;
                std::future::pending::<()>().await;
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let blocked = tokio::time::timeout(Duration::from_millis(50), s.take(n)).await;
        assert!(blocked.is_err());
        // A call whose future is dropped (as the server timeout does) gives its place back.
        call.abort();
        let got = tokio::time::timeout(Duration::from_secs(2), s.take(n)).await;
        assert!(got.is_ok());
        // And one that ends with an error: the permit is a value of the handler's scope.
        drop(got);
        let again = tokio::time::timeout(Duration::from_secs(2), s.take(n)).await;
        assert!(again.is_ok());
    }

    #[tokio::test]
    async fn only_an_idle_node_is_forgotten_from_the_places() {
        let s = WriteSlots::with(2, 2);
        let busy = held(&s, 1, 1).await;
        drop(held(&s, 2, 1).await);
        // Node 1 holds a place, node 2 is idle: a third node drops node 2 only.
        let _third = held(&s, 3, 1).await;
        assert_eq!(s.remembered(), 2);
        assert!(!busy.is_empty());
        let s2 = WriteSlots::with(1, 1);
        let _kept = held(&s2, 1, 1).await;
        // Node 1 is still holding its only place: it is not forgotten, and a new call of it
        // still waits.
        let _other = held(&s2, 2, 1).await;
        let again = tokio::time::timeout(Duration::from_millis(50), s2.take(Uuid::from_u128(1)));
        assert!(again.await.is_err());
    }

    #[test]
    fn only_a_full_bucket_is_forgotten() {
        let b = budget(Mode::Enforce, 2, 2);
        let t = Instant::now();
        let (a, c, d) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        // `a` has spent, `c` has not been charged at all but exists through an exempt write that
        // took one token; both are below full.
        let _ = b.charge_at(a, t);
        b.exempt_at(c, t);
        assert_eq!(b.remembered(), 2);
        // A third node: nobody is full, nobody is forgotten.
        let _ = b.charge_at(d, t);
        assert_eq!(b.remembered(), 3);
        // Once `a` and `c` have refilled, the next new node makes room: they are forgotten, and
        // asking again gives a full bucket, which is what they had.
        let later = t + Duration::from_secs(10);
        let e = Uuid::from_u128(4);
        let _ = b.charge_at(e, later);
        assert_eq!(b.remembered(), 1);
        assert!(ok(b.charge_at(a, later)));
        assert!(ok(b.charge_at(a, later)));
        assert!(b.charge_at(a, later).0.is_err());
    }

    #[test]
    fn a_forgotten_node_that_was_not_full_would_have_given_something_away() {
        // The converse of the above: a bucket that is not full is kept, so a node cannot get a
        // full one by making others fill the table.
        let b = budget(Mode::Enforce, 2, 1);
        let t = Instant::now();
        let a = Uuid::from_u128(1);
        let _ = b.charge_at(a, t);
        let _ = b.charge_at(a, t);
        let _ = b.charge_at(Uuid::from_u128(2), t);
        assert!(b.charge_at(a, t).0.is_err());
    }
}

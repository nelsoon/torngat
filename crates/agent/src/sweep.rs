//! The forced sweep of a node's guests, for a removal of `compute` whose force has started
//! (#240 RR-5, owner's decisions Q187 a and Q233 b).
//!
//! - **When:** each time the node keeps roles that carry a removal of `compute` forced
//!   ([`torngat_api::node::NodeRoles::compute_forced`]) after roles that did not, and at each
//!   start of the agent with such roles kept ([`crate::Kept`]). Only roles written to disk count:
//!   roles that could not be written begin none. A sweep that began runs to its end in that run
//!   of the agent; told forced again meanwhile, another follows it at once.
//! - **Its steps** ([`Sweeper`]): every running guest is asked to shut down, all at once, and
//!   given [`FORCED_STOP_GRACE`]; then every `torngat-vm-*` unit is stopped, then the VM slice;
//!   then the slice's processes are read from the kernel. The units are listed from systemd, never
//!   from the node's own list of instance state, and the agent goes through systemd for every
//!   stop (it has no `CAP_KILL`). Disks, volumes, pools and keys are not touched.
//! - **Its end:** the slice empty, and no start of an instance in flight when it began, begun
//!   until its slice was read, or cut since the sweep before ([`Starts`], owner's decision
//!   Q462 a), the node reports the removal swept (`status.compute.swept`), only while the roles it
//!   keeps still carry that removal forced; otherwise (processes left, the slice cannot be read,
//!   or a start ran) it reports `unfinished: units` and sweeps again after [`SWEEP_RETRY`],
//!   doubled at each sweep that is not clean up to [`MAX_SWEEP_RETRY`].
//! - **Where it runs:** a task owned by what the agent keeps across its sessions, never a wait in
//!   the session's loop, which must keep reading the stream: a session that ends does not start
//!   the wait again. It does not depend on the node running its guest paths. The loop is woken
//!   when a sweep ends.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How long the guests are given to shut down, all at once, before their units are stopped
/// (owner's decision Q233 b).
pub const FORCED_STOP_GRACE: Duration = Duration::from_secs(120);

/// The first wait before a sweep that was not clean is done again; doubled at each one that is
/// not, up to [`MAX_SWEEP_RETRY`] (as the agent's waits on a QEMU that fails).
pub const SWEEP_RETRY: Duration = Duration::from_secs(10);
/// The longest wait between two sweeps.
pub const MAX_SWEEP_RETRY: Duration = Duration::from_secs(300);

/// A step of a sweep, as a future.
pub type Step<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The steps of a sweep: on the node, through systemd ([`crate::qemu::SystemdSweep`]).
pub trait Sweeper: std::fmt::Debug + Send + Sync + 'static {
    /// Asks every running guest to shut down, all at once, and waits until they are gone or
    /// `grace` has passed. What it could not ask is logged; the units go next whatever.
    fn ask_guests(&self, grace: Duration) -> Step<'_, ()>;
    /// Stops every `torngat-vm-*` unit, then the VM slice.
    fn stop_units(&self) -> Step<'_, Result<(), String>>;
    /// How many processes are left in the VM slice, as the kernel lists them. An error is never
    /// an empty slice.
    fn left(&self) -> Step<'_, std::io::Result<usize>>;
}

/// The node's starts of instances, counted for its sweeps (owner's decision Q462 a): a sweep is
/// clean only if no start was in flight when it began, none began until its slice was read, and no
/// start was cut since the sweep before, so that a VM a start makes during a sweep is never taken
/// for swept.
#[derive(Debug, Default)]
pub struct Starts {
    /// Starts begun in this run of the agent.
    begun: AtomicU64,
    /// Starts begun and not ended.
    in_flight: AtomicU64,
    /// A start was cut (its pass dropped before it ended): what it spawned may still make a unit
    /// after a sweep listed them. The next sweep that looks is not clean, once; a cut start's
    /// spawned `systemd-run` is taken to end before the next sweep lists the units.
    cut: AtomicBool,
}

/// A start in flight ([`Starts::begin`]) until it ends ([`Begun::end`]); dropped before that (its
/// pass dropped mid-start), the start is cut.
#[derive(Debug)]
pub struct Begun<'a> {
    starts: &'a Starts,
    ended: bool,
}

impl Begun<'_> {
    /// The start ended: what it made is there to be listed.
    pub fn end(mut self) {
        self.ended = true;
    }
}

impl Drop for Begun<'_> {
    fn drop(&mut self) {
        if !self.ended {
            self.starts.cut.store(true, Ordering::SeqCst);
        }
        self.starts.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Starts {
    /// A start begins, before it makes anything.
    pub fn begin(&self) -> Begun<'_> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.begun.fetch_add(1, Ordering::SeqCst);
        Begun {
            starts: self,
            ended: false,
        }
    }

    /// The starts begun, when none is in flight: read when a sweep begins.
    fn quiet(&self) -> Option<u64> {
        let begun = self.begun.load(Ordering::SeqCst);
        (self.in_flight.load(Ordering::SeqCst) == 0).then_some(begun)
    }

    /// Whether a start may have run during a sweep that read `before` ([`Self::quiet`]) when it
    /// began: one was in flight then or is now, one began since, or one was cut since the last
    /// sweep looked (its mark is taken).
    fn ran_since(&self, before: Option<u64>) -> bool {
        let cut = self.cut.swap(false, Ordering::SeqCst);
        cut || before.is_none() || self.quiet() != before
    }
}

/// How a sweep ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ended {
    /// The removal it swept for.
    number: u64,
    /// [`State::told`] when it began.
    told: u64,
    /// The slice was empty after it.
    clean: bool,
}

/// What the agent keeps of its sweeps, in one run.
#[derive(Debug, Default)]
struct State {
    /// The removal the kept roles carry forced, as last noted.
    forced: Option<u64>,
    /// How many times the node was newly told a removal forced.
    told: u64,
    /// A sweep runs (or waits to be done again).
    running: bool,
    /// Another is to follow it: the node was newly told forced meanwhile.
    again: bool,
    /// The last sweep that ended.
    last: Option<Ended>,
    /// The [`Self::told`] whose sweep was logged as begun: logged once each time it is told.
    logged: Option<u64>,
    /// What the last sweep that was not clean logged: the same again is not logged again.
    failure: Option<String>,
}

/// The sweeps of one run of the agent: the task that sweeps, and what it found. The task is
/// aborted when this goes (the agent's run ends): the next run sweeps again from its start.
#[derive(Debug)]
pub(crate) struct Sweeps {
    sweeper: Arc<dyn Sweeper>,
    /// The node's starts of instances: a sweep during one is not clean.
    starts: Arc<Starts>,
    state: Arc<Mutex<State>>,
    /// The task that sweeps, aborted when this goes; set under the state's lock.
    task: Mutex<Option<crate::Aborting>>,
    /// What the node reports changed: its status is sent at once.
    changed: Arc<tokio::sync::Notify>,
    /// A sweep ended: the session's loop makes a pass.
    ended: Arc<tokio::sync::Notify>,
    /// The node was newly told forced while the task waits to sweep again: it sweeps at once.
    wake: Arc<tokio::sync::Notify>,
}

impl Sweeps {
    pub(crate) fn new(sweeper: Arc<dyn Sweeper>) -> Self {
        Self {
            sweeper,
            starts: Arc::default(),
            state: Arc::default(),
            task: Mutex::default(),
            changed: Arc::default(),
            ended: Arc::default(),
            wake: Arc::default(),
        }
    }

    /// The kept roles now carry removal `forced` forced (`None`: none). Newly told one (none
    /// before, or another), a sweep begins, or follows the one that runs (at once, also when it
    /// waits to be done again). Needs a Tokio runtime when it begins one.
    pub(crate) fn note(&self, forced: Option<u64>) {
        let mut st = lock(&self.state);
        if st.forced == forced {
            return;
        }
        st.forced = forced;
        self.changed.notify_one();
        if forced.is_none() {
            return;
        }
        st.told += 1;
        if st.running {
            st.again = true;
            self.wake.notify_one();
            return;
        }
        st.running = true;
        // The task's lock is taken before the state's is let go (always in that order: state,
        // then task), so a later `note` that spawns again stores its task after this one, never
        // before. The spawn is not under the state's lock; the task never takes the task's lock.
        let mut slot = lock(&self.task);
        drop(st);
        // The task this replaces, if any, cleared `running` under the state's lock after its
        // last step and then only returns: aborting it stops no step of a sweep.
        *slot = Some(crate::Aborting(tokio::spawn(sweep(
            self.sweeper.clone(),
            self.starts.clone(),
            self.state.clone(),
            [self.changed.clone(), self.ended.clone(), self.wake.clone()],
        ))));
    }

    /// What the node reports of its sweeps for removal `forced`, the one the roles it reports
    /// carry forced: the removal swept, and whether it is unfinished. Both only when that is the
    /// one noted, and only from a sweep begun since the node was last newly told it.
    pub(crate) fn report(&self, forced: Option<u64>) -> (Option<u64>, bool) {
        let st = lock(&self.state);
        let Some(n) = forced.filter(|n| st.forced == Some(*n)) else {
            return (None, false);
        };
        match st.last {
            Some(e) if e.number == n && e.told == st.told => (e.clean.then_some(n), !e.clean),
            _ => (None, false),
        }
    }

    /// The node's starts of instances, which its sweeps look at.
    pub(crate) fn starts(&self) -> &Starts {
        &self.starts
    }

    /// Waits until what the node reports of its sweeps changed.
    pub(crate) async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Tells that what the node reports changed (outside its sweeps).
    pub(crate) fn note_changed(&self) {
        self.changed.notify_one();
    }

    /// Waits until a sweep ends.
    pub(crate) async fn ended(&self) {
        self.ended.notified().await;
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sweeps for the removal the kept roles carry forced: again after a wait while one does not
/// end clean ([`SWEEP_RETRY`], doubled up to [`MAX_SWEEP_RETRY`]), and at once when the node was
/// newly told forced meanwhile (`wake` ends the wait); ends when one ends clean, or when the
/// roles no longer carry a removal forced. `notify`: what changed, a sweep ended, `wake`.
async fn sweep(
    sweeper: Arc<dyn Sweeper>,
    starts: Arc<Starts>,
    state: Arc<Mutex<State>>,
    notify: [Arc<tokio::sync::Notify>; 3],
) {
    let [changed, ended, wake] = notify;
    let mut wait = SWEEP_RETRY;
    loop {
        let (number, told, log) = {
            let mut st = lock(&state);
            let Some(n) = st.forced else {
                st.running = false;
                return;
            };
            if st.again {
                // Newly told: the waits start again.
                (st.again, wait) = (false, SWEEP_RETRY);
            }
            let told = st.told;
            let log = st.logged.replace(told) != Some(told);
            (n, told, log)
        };
        let before = starts.quiet();
        let failure = once(sweeper.as_ref(), number, log).await;
        let ran = starts.ran_since(before);
        let failure =
            failure.or_else(|| ran.then(|| "an instance was starting during the sweep".to_owned()));
        // At once, later, or no more: decided under the lock that `note` takes.
        let next = {
            let mut st = lock(&state);
            let clean = failure.is_none();
            st.last = Some(Ended {
                number,
                told,
                clean,
            });
            match &failure {
                Some(f) if st.failure.as_ref() != Some(f) => tracing::error!(
                    removal = number,
                    "{f}: swept again later (logged again when this changes)"
                ),
                // The same as before, but the first sweep since the node was newly told forced.
                Some(f) if log => tracing::warn!(
                    removal = number,
                    "{f}, as before: swept again later (logged again when this changes)"
                ),
                Some(_) => tracing::debug!(removal = number, "the sweep is still not clean"),
                None => tracing::info!(
                    removal = number,
                    "no process is left in the VM slice: swept"
                ),
            }
            st.failure = failure;
            if st.again {
                Some(Duration::ZERO)
            } else if !clean && st.forced.is_some() {
                Some(wait)
            } else {
                st.running = false;
                None
            }
        };
        changed.notify_one();
        ended.notify_one();
        let Some(next) = next else { return };
        if !next.is_zero() {
            wait = (wait * 2).min(MAX_SWEEP_RETRY);
            let until = tokio::time::Instant::now() + next;
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(until) => break,
                    // A permit left from a `note` the last sweep already followed is not a wake.
                    () = wake.notified() => if lock(&state).again { break },
                }
            }
        }
    }
}

/// One sweep for removal `number` (logged as begun when `log`): `None` when the VM slice was
/// empty after it, else what was found.
async fn once(sweeper: &dyn Sweeper, number: u64, log: bool) -> Option<String> {
    if log {
        tracing::warn!(
            removal = number,
            grace = ?FORCED_STOP_GRACE,
            "the removal of compute is forced: every guest is asked to shut down, then every VM \
             unit and the VM slice are stopped (disks are kept)"
        );
    }
    sweeper.ask_guests(FORCED_STOP_GRACE).await;
    if let Err(e) = sweeper.stop_units().await {
        tracing::error!(error = %e, "the VM units cannot all be stopped");
    }
    match sweeper.left().await {
        Ok(0) => None,
        Ok(n) => Some(format!("{n} processes are left in the VM slice")),
        Err(e) => Some(format!("the VM slice's processes cannot be read ({e})")),
    }
}

/// A step a [`FakeSweeper`] took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeStep {
    /// The guests asked, with this grace.
    Ask(Duration),
    /// The units and the slice stopped.
    Stop,
    /// The slice's processes read.
    Left,
}

#[derive(Debug, Default)]
struct Fake {
    steps: Vec<FakeStep>,
    /// The VM units "systemd" lists.
    units: std::collections::BTreeSet<String>,
    /// What the next reads of the slice give, before the units' count (`None`: an error).
    left: std::collections::VecDeque<Option<usize>>,
    /// The guests' step waits until released.
    held: bool,
}

/// Sweeps in memory, for tests: units "systemd" lists (whatever the node's own state says),
/// stopped by the stop step; the slice's processes are those units, unless told otherwise
/// ([`FakeSweeper::leaving`], [`FakeSweeper::unreadable`]); the guests' step can be held
/// ([`FakeSweeper::hold`]).
#[derive(Debug, Clone, Default)]
pub struct FakeSweeper(Arc<Mutex<Fake>>, Arc<tokio::sync::Notify>);

impl FakeSweeper {
    /// Units that run, as systemd lists them.
    pub fn with_units<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let s = Self::default();
        lock(&s.0).units = names.into_iter().map(str::to_owned).collect();
        s
    }

    /// The next reads of the slice give `counts`, in order.
    pub fn leaving(&self, counts: impl IntoIterator<Item = usize>) {
        lock(&self.0).left.extend(counts.into_iter().map(Some));
    }

    /// The next `times` reads of the slice fail.
    pub fn unreadable(&self, times: usize) {
        lock(&self.0).left.extend(std::iter::repeat_n(None, times));
    }

    /// The guests' step waits until [`Self::release`].
    pub fn hold(&self) {
        lock(&self.0).held = true;
    }

    /// Ends the hold.
    pub fn release(&self) {
        lock(&self.0).held = false;
        self.1.notify_waiters();
    }

    /// The steps taken, in order.
    pub fn steps(&self) -> Vec<FakeStep> {
        lock(&self.0).steps.clone()
    }

    /// How many sweeps began.
    pub fn sweeps(&self) -> usize {
        self.steps()
            .iter()
            .filter(|s| matches!(s, FakeStep::Ask(_)))
            .count()
    }

    /// A unit that runs now, as systemd would list it (a VM a start made).
    pub fn runs(&self, unit: &str) {
        lock(&self.0).units.insert(unit.to_owned());
    }

    /// The units that still run.
    pub fn units(&self) -> Vec<String> {
        lock(&self.0).units.iter().cloned().collect()
    }
}

impl Sweeper for FakeSweeper {
    fn ask_guests(&self, grace: Duration) -> Step<'_, ()> {
        Box::pin(async move {
            lock(&self.0).steps.push(FakeStep::Ask(grace));
            loop {
                let released = self.1.notified();
                if !lock(&self.0).held {
                    return;
                }
                released.await;
            }
        })
    }

    fn stop_units(&self) -> Step<'_, Result<(), String>> {
        Box::pin(async move {
            let mut f = lock(&self.0);
            f.steps.push(FakeStep::Stop);
            f.units.clear();
            Ok(())
        })
    }

    fn left(&self) -> Step<'_, std::io::Result<usize>> {
        Box::pin(async move {
            let mut f = lock(&self.0);
            f.steps.push(FakeStep::Left);
            match f.left.pop_front() {
                Some(Some(n)) => Ok(n),
                Some(None) => Err(std::io::Error::other("the slice cannot be read")),
                None => Ok(f.units.len()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Starts;

    /// Owner's decision Q462 a: a sweep that began with no start in flight, and saw none begin
    /// nor any cut until its slice was read, is clean.
    #[test]
    fn a_sweep_with_no_start_is_clean() {
        let s = Starts::default();
        s.begin().end();
        let before = s.quiet();
        assert!(before.is_some());
        assert!(!s.ran_since(before));
    }

    /// A start in flight when the sweep began: not clean, also once it ended.
    #[test]
    fn a_start_in_flight_at_the_first_read_is_seen() {
        let s = Starts::default();
        let begun = s.begin();
        let before = s.quiet();
        assert_eq!(before, None);
        begun.end();
        assert!(s.ran_since(before));
    }

    /// A start begun between the two reads, ended before the second: not clean.
    #[test]
    fn a_start_begun_between_the_reads_is_seen() {
        let s = Starts::default();
        let before = s.quiet();
        s.begin().end();
        assert!(s.ran_since(before));
        // Still in flight at the second read: not clean either.
        let before = s.quiet();
        let begun = s.begin();
        assert!(s.ran_since(before));
        begun.end();
    }

    /// A start cut (its pass dropped mid-start, as a session that ends drops it): what it spawned
    /// may still make a unit, so the next sweep is not clean, once; the one after is.
    #[test]
    fn a_start_cut_makes_the_next_sweep_unclean_once() {
        let s = Starts::default();
        drop(s.begin());
        let before = s.quiet();
        assert!(before.is_some(), "no start in flight once it is cut");
        assert!(s.ran_since(before), "the sweep after the cut");
        let before = s.quiet();
        assert!(!s.ran_since(before), "only once");
    }
}

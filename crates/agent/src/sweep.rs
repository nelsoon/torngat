//! The forced sweep of a node's guests, for a removal of `compute` whose force has started
//! (#240 RR-5, owner's decisions Q187 a and Q233 b).
//!
//! - **When:** each time the node keeps roles that carry a removal of `compute` forced
//!   ([`torngat_api::node::NodeRoles::compute_forced`]) after roles that did not, and at each
//!   start of the agent with such roles kept ([`crate::Kept`]). A sweep that began runs to its
//!   end in that run of the agent; told forced again meanwhile, another follows it.
//! - **Its steps** ([`Sweeper`]): every running guest is asked to shut down, all at once, and
//!   given [`FORCED_STOP_GRACE`]; then every `torngat-vm-*` unit is stopped, then the VM slice;
//!   then the slice's processes are read from the kernel. The units are listed from systemd, never
//!   from the node's own list of instance state, and the agent goes through systemd for every
//!   stop (it has no `CAP_KILL`). Disks, volumes, pools and keys are not touched.
//! - **Its end:** the slice empty, the node reports the removal swept (`status.compute.swept`),
//!   only while the roles it keeps still carry that removal forced; otherwise it reports
//!   `unfinished: units` and sweeps again after [`crate::STORAGE_RETRY`].
//! - **Where it runs:** a task owned by what the agent keeps across its sessions, never a wait in
//!   the session's loop, which must keep reading the stream: a session that ends does not start
//!   the wait again. It does not depend on the node running its guest paths. The loop is woken
//!   when a sweep ends.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How long the guests are given to shut down, all at once, before their units are stopped
/// (owner's decision Q233 b).
pub const FORCED_STOP_GRACE: Duration = Duration::from_secs(120);

/// A step of a sweep, as a future.
pub type Step<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The steps of a sweep: on the node, through systemd ([`crate::qemu::SystemdSweep`]).
pub trait Sweeper: std::fmt::Debug + Send + Sync + 'static {
    /// Asks every running guest to shut down, all at once, and waits until they are gone or
    /// `grace` has passed. What it could not ask is logged; the units go next whatever.
    fn ask_guests(&self, grace: Duration) -> Step<'_, ()>;
    /// Stops every `torngat-vm-*` unit, then the VM slice.
    fn stop_units(&self) -> Step<'_, Result<(), String>>;
    /// How many processes are left in the VM slice, as the kernel lists them.
    fn left(&self) -> Step<'_, std::io::Result<usize>>;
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
    /// A sweep runs.
    running: bool,
    /// Another is to follow it: the node was newly told forced meanwhile.
    again: bool,
    /// The last sweep that ended.
    last: Option<Ended>,
}

/// The sweeps of one run of the agent: the task that sweeps, and what it found. The task is
/// aborted when this goes (the agent's run ends): the next run sweeps again from its start.
#[derive(Debug)]
pub(crate) struct Sweeps {
    sweeper: Arc<dyn Sweeper>,
    state: Arc<Mutex<State>>,
    /// The task that sweeps, aborted when this goes.
    task: Mutex<Option<crate::Aborting>>,
    /// What the node reports changed: its status is sent at once.
    changed: Arc<tokio::sync::Notify>,
    /// A sweep ended: the session's loop makes a pass.
    ended: Arc<tokio::sync::Notify>,
}

impl Sweeps {
    pub(crate) fn new(sweeper: Arc<dyn Sweeper>) -> Self {
        Self {
            sweeper,
            state: Arc::default(),
            task: Mutex::default(),
            changed: Arc::default(),
            ended: Arc::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The kept roles now carry removal `forced` forced (`None`: none). Newly told one (none
    /// before, or another), a sweep begins, or follows the one that runs. Needs a Tokio runtime
    /// when it begins one.
    pub(crate) fn note(&self, forced: Option<u64>) {
        let mut st = self.state();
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
            return;
        }
        st.running = true;
        drop(st);
        let task = tokio::spawn(sweep(
            self.sweeper.clone(),
            self.state.clone(),
            self.changed.clone(),
            self.ended.clone(),
        ));
        // The one it replaces ended already: it cleared `running` before it returned.
        *lock(&self.task) = Some(crate::Aborting(task));
    }

    /// What the node reports of its sweeps: the removal swept, and whether it is unfinished. Both
    /// only for the removal the kept roles carry forced, and only from a sweep begun since the
    /// node was last newly told it.
    pub(crate) fn report(&self) -> (Option<u64>, bool) {
        let st = self.state();
        let Some(n) = st.forced else {
            return (None, false);
        };
        match st.last {
            Some(e) if e.number == n && e.told == st.told => (e.clean.then_some(n), !e.clean),
            _ => (None, false),
        }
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

/// Sweeps for the removal the kept roles carry forced, again after [`crate::STORAGE_RETRY`]
/// while one does not end clean, and again at once when the node was newly told forced
/// meanwhile; ends when one ends clean, or when the roles no longer carry a removal forced.
async fn sweep(
    sweeper: Arc<dyn Sweeper>,
    state: Arc<Mutex<State>>,
    changed: Arc<tokio::sync::Notify>,
    ended: Arc<tokio::sync::Notify>,
) {
    loop {
        let (number, told) = {
            let mut st = lock(&state);
            let Some(n) = st.forced else {
                st.running = false;
                return;
            };
            st.again = false;
            (n, st.told)
        };
        let clean = once(sweeper.as_ref(), number).await;
        // At once, later, or no more: decided under the lock that `note` takes.
        let next = {
            let mut st = lock(&state);
            st.last = Some(Ended {
                number,
                told,
                clean,
            });
            if st.again {
                Some(Duration::ZERO)
            } else if !clean && st.forced.is_some() {
                Some(crate::STORAGE_RETRY)
            } else {
                st.running = false;
                None
            }
        };
        changed.notify_one();
        ended.notify_one();
        match next {
            Some(wait) => tokio::time::sleep(wait).await,
            None => return,
        }
    }
}

/// One sweep for removal `number`: whether the VM slice was empty after it.
async fn once(sweeper: &dyn Sweeper, number: u64) -> bool {
    tracing::warn!(
        removal = number,
        grace = ?FORCED_STOP_GRACE,
        "the removal of compute is forced: every guest is asked to shut down, then every VM \
         unit and the VM slice are stopped (disks are kept)"
    );
    sweeper.ask_guests(FORCED_STOP_GRACE).await;
    if let Err(e) = sweeper.stop_units().await {
        tracing::error!(error = %e, "the VM units cannot all be stopped");
    }
    match sweeper.left().await {
        Ok(0) => {
            tracing::info!(
                removal = number,
                "no process is left in the VM slice: swept"
            );
            true
        }
        Ok(n) => {
            tracing::error!(
                removal = number,
                processes = n,
                "processes are left in the VM slice: swept again later"
            );
            false
        }
        Err(e) => {
            tracing::error!(removal = number, error = %e,
                "the VM slice's processes cannot be read: swept again later");
            false
        }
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
    /// What the next reads of the slice give, before the units' count.
    left: std::collections::VecDeque<usize>,
    /// The guests' step waits until released.
    held: bool,
}

/// Sweeps in memory, for tests: units "systemd" lists (whatever the node's own state says),
/// stopped by the stop step; the slice's processes are those units, unless told otherwise
/// ([`FakeSweeper::leaving`]); the guests' step can be held ([`FakeSweeper::hold`]).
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
        lock(&self.0).left.extend(counts);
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
            Ok(f.left.pop_front().unwrap_or(f.units.len()))
        })
    }
}

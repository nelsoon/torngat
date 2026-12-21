//! The fence of the scheduling caller's handle (#144 S2-4a, owner's decision Q402 a): each barrier
//! and each write pinned to a lead names the scheduling run and the number of the view it is for
//! ([`Fence`]). At a barrier the handle refuses from then on every pinned write of another pair,
//! waits until those it let in have ended, and only then asks the store's barrier; a pinned write
//! of the barrier's own pair is let in only once that barrier answered. So a placement whose
//! answer was lost is in the view behind the barrier or never lands.
//!
//! The order is the table's own: a run is older because the table saw a later one, not by any
//! number the scheduler chose, and the lead token plays no part. One table per store in a process
//! ([`Table::of`], #144 S2-4b): every handle [`crate::Seam::scheduling`] makes on a store while
//! another lives shares it, clones and handles made apart alike. Limits: the last
//! [`REMEMBERED_RUNS`] runs replaced are remembered, an older one is taken for a new run; the table
//! is memory and does not outlive the controller program, whose log orders what it sent, nor the
//! last handle of its store.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::watch;
use tokio::time::Instant;
use torngat_store::StoreError;
use uuid::Uuid;

/// One run of the scheduling code: made once per controller value (`torngat_controller::Sched::new`,
/// in `Controller::new`, #144 S2-4b), not each time its loops start. Safe because the view
/// numbers of one run only grow, across its loops' restarts and leads alike (the clones of its
/// context share one counter), so a later barrier of the same run is never an older view; and a
/// second controller value on the same store makes a new run, which fences the first's. Not a
/// secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Run(Uuid);

impl Run {
    /// A new run: a random (v4) uuid, as the repo's uids.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// The run of id `id`, as the seam's socket carries it (`torngat_seam::wire`). A run made up
    /// by a client of the scheduling socket fences every other run, the real scheduler's too,
    /// until the controller program restarts: placements stop, and no key or data is given that
    /// way. Until S2-8 that socket admits the serving program's user too (docs/SECURITY-NOTES.md,
    /// the seam's socket, **The places**).
    pub(crate) fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    /// Its id, for the seam's socket.
    pub(crate) fn uuid(self) -> Uuid {
        self.0
    }
}

/// A new run ([`Run::new`]).
impl Default for Run {
    fn default() -> Self {
        Self::new()
    }
}

/// What each barrier and each pinned write of the scheduling caller carries (Q402 a): its run and
/// the number of the view it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fence {
    pub run: Run,
    pub view: u64,
}

/// The runs replaced that the table remembers, to refuse them; an older one is taken for a new
/// run.
pub const REMEMBERED_RUNS: usize = 16;

#[derive(Debug, Default)]
struct State {
    /// The pair of the last barrier asked.
    current: Option<Fence>,
    /// Whether the store's barrier of `current` answered: no pinned write is let in before.
    ready: bool,
    /// The barriers asked so far: the number of the last one. Only the last barrier's answer
    /// makes its pair ready, also when an earlier one was of the same pair.
    asked: u64,
    /// The runs replaced, the latest last.
    left: VecDeque<Run>,
    /// The pinned writes let in and not ended, by pair; a pair with none is not here.
    in_flight: HashMap<Fence, usize>,
}

/// The fence's table: in a watch channel, so that a barrier can wait for the writes to end.
#[derive(Debug)]
pub(crate) struct Table(watch::Sender<State>);

impl Default for Table {
    fn default() -> Self {
        Self(watch::Sender::new(State::default()))
    }
}

/// The tables of the process, each by the store it fences: a store is known by its Raft's
/// settings, one `Arc` that every clone of the store shares and no other store does. Both are
/// held weakly: an entry whose table is gone is dropped, and a weak hold keeps the settings'
/// allocation, so its address cannot name another store while the entry is here.
type Tables = Vec<(Weak<openraft::Config>, Weak<Table>)>;

static TABLES: Mutex<Tables> = Mutex::new(Vec::new());

impl Table {
    /// The table of `store` in this process: the one a live scheduling handle of it holds, or a
    /// new one, then held for it.
    pub(crate) fn of(store: &torngat_store::Store) -> Arc<Table> {
        let key = store.raft().config();
        let mut tables = TABLES.lock().unwrap_or_else(PoisonError::into_inner);
        tables.retain(|(_, t)| t.strong_count() > 0);
        let held = tables
            .iter()
            .find(|(k, _)| std::ptr::eq(k.as_ptr(), Arc::as_ptr(key)))
            .and_then(|(_, t)| t.upgrade());
        held.unwrap_or_else(|| {
            let table = Arc::new(Table::default());
            tables.push((Arc::downgrade(key), Arc::downgrade(&table)));
            table
        })
    }
}

/// A refusal of the fence, logged: definite, no placement was let in by it (a barrier refused by
/// [`Table::taken`] did send the store's barrier, a blank entry that changes nothing).
fn refused(what: &str, fence: Fence) -> StoreError {
    tracing::info!(run = ?fence.run, view = fence.view, what, "the fence refused a call");
    StoreError::Refused(format!("the fence refused {what}"))
}

impl Table {
    /// The barrier's first steps for `fence`: a run replaced, or an older view of the current run,
    /// is refused; any other pair becomes the current one (a run never seen replaces the current
    /// run, which is remembered), not ready ([`Table::taken`]). Then waits, until `deadline`, until
    /// no write of another pair is in flight: [`StoreError::Unavailable`] past it (nothing is
    /// placed; the table stays at `fence`, not ready, so the next barrier of the same or a later
    /// pair is taken). A barrier replaced by a later one (of any pair) while it waited is refused:
    /// the store's barrier is not to be asked for it. Returns the barrier's number, for
    /// [`Table::taken`].
    pub(crate) async fn before_barrier(
        &self,
        fence: Fence,
        deadline: Instant,
    ) -> Result<u64, StoreError> {
        let mut refusal = None;
        let mut number = 0;
        self.0.send_if_modified(|s| {
            if s.left.contains(&fence.run) {
                refusal = Some("a barrier of a run replaced by a later one");
                return false;
            }
            match s.current {
                Some(c) if c.run == fence.run && fence.view < c.view => {
                    refusal = Some("a barrier of an older view");
                    return false;
                }
                Some(c) if c.run != fence.run => {
                    if s.left.len() == REMEMBERED_RUNS {
                        s.left.pop_front();
                    }
                    s.left.push_back(c.run);
                }
                _ => {}
            }
            s.current = Some(fence);
            s.ready = false;
            s.asked += 1;
            number = s.asked;
            true
        });
        if let Some(what) = refusal {
            return Err(refused(what, fence));
        }
        let mut changes = self.0.subscribe();
        let ended_or_replaced =
            |s: &State| s.asked != number || s.in_flight.keys().all(|f| *f == fence);
        match tokio::time::timeout_at(deadline, changes.wait_for(ended_or_replaced)).await {
            // Checked under the channel's lock the wait returns with.
            Ok(Ok(s)) if s.asked != number => {
                drop(s);
                Err(refused("a barrier replaced while it waited", fence))
            }
            Ok(Ok(_)) => Ok(number),
            // The sender is this table, alive while it is borrowed: cannot happen.
            Ok(Err(_)) => Err(StoreError::Unavailable),
            Err(_) => {
                tracing::warn!(run = ?fence.run, view = fence.view,
                    "a barrier waited too long for the pinned writes of an older view");
                Err(StoreError::Unavailable)
            }
        }
    }

    /// The store's barrier number `number` answered: its pair's pinned writes are let in from now
    /// on. Refused when a later barrier was asked meanwhile, of another pair or of the same one
    /// (whose answer, still pending, is the one that lets them in).
    pub(crate) fn taken(&self, fence: Fence, number: u64) -> Result<(), StoreError> {
        let mut taken = false;
        // Wakes no barrier: none waits for a pair to be ready.
        self.0.send_if_modified(|s| {
            if s.asked == number {
                s.ready = true;
                taken = true;
            }
            false
        });
        if taken {
            Ok(())
        } else {
            Err(refused("a barrier replaced before it answered", fence))
        }
    }

    /// Lets a pinned write of `fence` in, counted until the returned guard is dropped; refused
    /// unless `fence` is the pair of the last barrier asked and that barrier answered.
    pub(crate) fn admit(&self, fence: Fence) -> Result<Admitted<'_>, StoreError> {
        let mut admitted = false;
        // A write let in wakes no barrier: only one that ends can.
        self.0.send_if_modified(|s| {
            if s.current == Some(fence) && s.ready {
                *s.in_flight.entry(fence).or_default() += 1;
                admitted = true;
            }
            false
        });
        if admitted {
            Ok(Admitted { table: self, fence })
        } else {
            Err(refused("a pinned write of another view", fence))
        }
    }

    /// The pinned writes in flight, every pair together (tests).
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        self.0.borrow().in_flight.values().sum()
    }

    /// The pair of the last barrier taken (tests).
    #[cfg(test)]
    pub(crate) fn current(&self) -> Option<Fence> {
        self.0.borrow().current
    }
}

/// A pinned write let in by the fence, counted until dropped: when the store's call returns, or
/// when its caller drops the call. A call dropped before it reached the store sends nothing; one
/// dropped after is in Raft's queue before any later barrier's blank entry, so either way the
/// barrier's order holds.
#[derive(Debug)]
pub(crate) struct Admitted<'a> {
    table: &'a Table,
    fence: Fence,
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        let fence = self.fence;
        self.table.0.send_if_modified(|s| {
            let Some(n) = s.in_flight.get_mut(&fence) else {
                return false;
            };
            *n -= 1;
            if *n == 0 {
                s.in_flight.remove(&fence);
            }
            true
        });
    }
}

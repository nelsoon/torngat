//! What the credentials of an organization that come from one address can make the API read (#558).
//! Two rules, each with its figures here, chosen and not measured:
//!
//! 1. A share: one address holds at most [`READS_EACH`] of the places of the reads of sessions, as
//!    many of those of account keys, and [`PROVIDER_READS_EACH`] of those of provider lists
//!    ([`ReadPlaces`]). Past it the answer is `503` to come again, which counts nothing.
//! 2. A refused credential that comes back: once refused, it is remembered for [`REFUSAL_WINDOW`],
//!    is not counted against its address again, and after [`MAX_ASKS`] refusals is answered `429`,
//!    it alone, before anything is read for it ([`Remembered`]). One that ended, or is of a disabled
//!    account, was somebody's and is not counted the first time either.
//!
//! An address is what refusals are counted by ([`Source`]).

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use torngat_api::Name;
use torngat_pki::SessionId;

use super::*;

/// Of the places for the reads of sessions, and of those for account keys, what one address holds at
/// once.
pub const READS_EACH: usize = 8;
/// The same of the places for the reads of provider lists.
pub const PROVIDER_READS_EACH: usize = 4;
/// How often a credential is refused for one address in [`REFUSAL_WINDOW`] before it is not looked at.
pub const MAX_ASKS: u32 = 120;
/// Refused credentials remembered for one address at once. Past it nothing is forgotten to make
/// room: one more that nobody knows counts at each refusal, and one that ended has only the share as
/// its bound, as many people behind one address have sessions that end in the same minute.
pub const MAX_REMEMBERED: usize = 16;

/// Places for one kind of read, in all and for each address; shared by its clones.
#[derive(Debug, Clone)]
pub(crate) struct ReadPlaces {
    all: Arc<Semaphore>,
    each: usize,
    /// Only the addresses that hold one, so never more than there are places.
    held: Arc<Mutex<HashMap<Source, usize>>>,
}

/// One of [`ReadPlaces`], held until it is dropped.
#[derive(Debug)]
pub(crate) struct ReadPlace {
    of: ReadPlaces,
    from: Option<Source>,
    _one: OwnedSemaphorePermit,
}

impl ReadPlaces {
    pub(crate) fn new(all: usize, each: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(all)),
            each,
            held: Arc::default(),
        }
    }

    /// `None`: all are taken, or the address `from` has its share. Without an address, as where no
    /// refusal is counted, only the first.
    pub(crate) fn take(&self, from: Option<Source>) -> Option<ReadPlace> {
        let one = self.all.clone().try_acquire_owned().ok()?;
        if let Some(source) = from {
            let mut held = self.lock();
            let its = held.entry(source).or_default();
            if *its >= self.each {
                return None;
            }
            *its += 1;
        }
        Some(ReadPlace {
            of: self.clone(),
            from,
            _one: one,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Source, usize>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(all(test, feature = "test-util"))]
    pub(crate) fn all(&self) -> &Semaphore {
        &self.all
    }
}

impl Drop for ReadPlace {
    fn drop(&mut self) {
        let Some(source) = self.from else { return };
        let mut held = self.of.lock();
        if let Some(its) = held.get_mut(&source) {
            *its -= 1;
            if *its == 0 {
                held.remove(&source);
            }
        }
    }
}

/// A credential that can come back after a refusal, by what is no secret of it, and the organization
/// it was sent to: the same one is another elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Named {
    Key(AdminFingerprint, Name),
    /// Remembered only once the session's secret held.
    Session(SessionId, Name),
}

/// The refused credentials that are remembered for one address, each for its own
/// [`REFUSAL_WINDOW`] from its first refusal.
#[derive(Debug, Default)]
pub(super) struct Remembered(Vec<Refused>);

#[derive(Debug)]
struct Refused {
    what: Named,
    since: Instant,
    times: u32,
}

impl Refused {
    fn open(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) < REFUSAL_WINDOW
    }
}

impl Remembered {
    pub(super) fn holds(&self, now: Instant) -> bool {
        self.0.iter().any(|r| r.open(now))
    }

    /// Whether `what` had its [`MAX_ASKS`].
    pub(super) fn spent(&self, what: &Named, now: Instant) -> bool {
        let is_it = |r: &Refused| r.times >= MAX_ASKS && r.open(now) && r.what == *what;
        self.0.iter().any(is_it)
    }

    /// `what` is refused. Whether that counts against its address: only for a `guess`, the first
    /// time, and each time when there is no room to remember it.
    pub(super) fn refused(&mut self, what: Named, guess: bool, now: Instant) -> bool {
        self.0.retain(|r| r.open(now));
        if let Some(r) = self.0.iter_mut().find(|r| r.what == what) {
            r.times = r.times.saturating_add(1);
            return false;
        }
        if self.0.len() < MAX_REMEMBERED {
            self.0.push(Refused {
                what,
                since: now,
                times: 1,
            });
        }
        guess
    }
}

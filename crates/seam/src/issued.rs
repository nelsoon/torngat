//! The uids that the controller program gives for what the customers' API makes (#571): a node
//! names machines, ports and networks by their uids, so that program must not choose them. Kept in
//! memory only, by the handle of its caller ([`Issued`]); each is good for one create
//! ([`crate::customers_write`]).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::Instant;
use torngat_store::{LeadToken, Store, StoreError};
use uuid::Uuid;

use crate::bounds::{UID_KEPT, UIDS_A_SECOND, UIDS_UNSPENT, UIDS_WAITED_FOR};

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The uids given to one caller and not used yet, each with the time it was given.
#[derive(Debug)]
pub(crate) struct Issued {
    set: Mutex<Set>,
    /// Those who wait for a turn, in the order they came. Only the first of them takes one, once it is
    /// time: a caller that leaves before holds nobody back.
    line: tokio::sync::Mutex<()>,
    /// The places in the line.
    places: Semaphore,
}

impl Default for Issued {
    fn default() -> Self {
        Self {
            set: Mutex::default(),
            line: tokio::sync::Mutex::default(),
            places: Semaphore::new(UIDS_WAITED_FOR),
        }
    }
}

#[derive(Debug, Default)]
struct Set {
    /// The lead they were given in: another one's are not known.
    lead: Option<LeadToken>,
    unspent: HashMap<Uuid, Instant>,
    /// When the last [`UIDS_A_SECOND`] were given, the oldest first.
    turns: VecDeque<Instant>,
}

/// The uids that one write uses, taken out of the set before it is sent.
#[derive(Debug, Default)]
pub(crate) struct Spent {
    lead: Option<LeadToken>,
    uids: Vec<(Uuid, Instant)>,
}

impl Set {
    /// When the next uid may be given.
    fn turn(&self, now: Instant) -> Instant {
        let full = self.turns.len() >= UIDS_A_SECOND;
        let oldest = self.turns.front().filter(|_| full);
        oldest.map_or(now, |t| now.max(*t + Duration::from_secs(1)))
    }

    /// Notes that one is given `at`.
    fn book(&mut self, at: Instant) {
        if self.turns.len() >= UIDS_A_SECOND {
            self.turns.pop_front();
        }
        self.turns.push_back(at);
    }

    /// Forgets the uids of another lead and those kept too long.
    fn refresh(&mut self, lead: LeadToken, now: Instant) {
        if self.lead != Some(lead) {
            self.unspent.clear();
            self.lead = Some(lead);
        }
        self.unspent.retain(|_, at| now < *at + UID_KEPT);
    }

    /// `None` when as many as may be are unspent: none is dropped for it.
    fn issue(&mut self, lead: LeadToken, now: Instant) -> Option<Uuid> {
        self.refresh(lead, now);
        if self.unspent.len() >= UIDS_UNSPENT {
            return None;
        }
        let uid = Uuid::now_v7();
        self.unspent.insert(uid, now);
        Some(uid)
    }

    /// Takes all of `uids`, or none of them.
    fn spend(&mut self, lead: LeadToken, now: Instant, uids: &[Uuid]) -> Result<Spent, StoreError> {
        self.refresh(lead, now);
        let mut spent = Spent {
            lead: Some(lead),
            uids: Vec::new(),
        };
        for uid in uids {
            let Some(taken) = self.unspent.remove_entry(uid) else {
                self.give_back(spent);
                return Err(StoreError::UidNotIssued);
            };
            spent.uids.push(taken);
        }
        Ok(spent)
    }

    /// Those of another lead, and those there is no room for, stay spent.
    fn give_back(&mut self, spent: Spent) {
        if self.lead == spent.lead {
            let room = UIDS_UNSPENT.saturating_sub(self.unspent.len());
            self.unspent.extend(spent.uids.into_iter().take(room));
        }
    }
}

impl Issued {
    /// Waits for a turn ([`UIDS_A_SECOND`]) and takes it; `false`, at once, when too many wait.
    async fn turn(&self) -> bool {
        let set = || locked(&self.set);
        let _first = match self.line.try_lock() {
            Ok(first) => first,
            Err(_) => {
                let Ok(_place) = self.places.try_acquire() else {
                    return false;
                };
                self.line.lock().await
            }
        };
        let at = set().turn(Instant::now());
        tokio::time::sleep_until(at).await;
        set().book(Instant::now());
        true
    }

    /// A uid, once its turn has come.
    pub(crate) async fn issue(&self, store: &Store) -> Result<Uuid, StoreError> {
        let full = |why| {
            tracing::warn!(why, "no uid was given to the customers' API");
            StoreError::Unavailable
        };
        store.lead_token()?;
        if !self.turn().await {
            return Err(full("too many are asked for"));
        }
        let lead = store.lead_token()?;
        let uid = locked(&self.set).issue(lead, Instant::now());
        uid.ok_or_else(|| full("too many are not used yet"))
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn unspent(&self) -> usize {
        locked(&self.set).unspent.len()
    }

    /// Takes `uids`, all or none ([`StoreError::UidNotIssued`]), for a write about to be sent.
    pub(crate) fn spend(&self, store: &Store, uids: &[Uuid]) -> Result<Spent, StoreError> {
        if uids.is_empty() {
            return Ok(Spent::default());
        }
        locked(&self.set).spend(store.lead_token()?, Instant::now(), uids)
    }

    /// Gives back what a write used, by its answer: only when the store says that a condition failed, or
    /// the quota's check refused it, so that nothing was written.
    pub(crate) fn settle(&self, spent: Spent, answer: &Result<u64, StoreError>) {
        use StoreError::{
            ConditionFailed, PreconditionFailed, QuotaBusy, QuotaExceeded, QuotaUnreadable,
        };
        if let Err(
            ConditionFailed { .. }
            | PreconditionFailed { .. }
            | QuotaExceeded(_)
            | QuotaUnreadable { .. }
            | QuotaBusy,
        ) = answer
        {
            locked(&self.set).give_back(spent);
        }
    }
}

/// The uids a handle was given that its creates did not use: given out again first, so that creates
/// refused after they asked (a name that is taken) do not fill the controller program's set, which
/// every customer's creates share. One of a create whose answer was lost may be among them: the
/// controller program does not know it any more and refuses it. So only uids it issued are kept.
///
/// A new one is asked for only when none is here, so those given in the last half of [`UID_KEPT`] and
/// not used are never more than the creates that had one at one moment. One that is too old is dropped,
/// and the next create that finds none waits for a new one in the line.
#[derive(Debug, Clone, Default)]
pub(crate) struct Spares(Arc<Mutex<Vec<(Uuid, Instant)>>>);

impl Spares {
    /// One the controller program knows for a while yet.
    pub(crate) fn take(&self) -> Option<NewUid> {
        let mut spares = locked(&self.0);
        spares.retain(|(_, at)| at.elapsed() < UID_KEPT / 2);
        let (uid, at) = spares.pop()?;
        Some(self.new_uid(uid, at))
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn count(&self) -> usize {
        locked(&self.0).len()
    }

    pub(crate) fn new_uid(&self, uid: Uuid, at: Instant) -> NewUid {
        NewUid(Arc::new(Given {
            uid,
            at,
            used: AtomicBool::new(false),
            spares: self.clone(),
        }))
    }
}

/// A uid for one object that is about to be made ([`crate::Seam::new_uid`]). Unless
/// [`NewUid::used`] says that it was, the handle gives it out again once the last clone is dropped.
#[derive(Debug, Clone)]
pub struct NewUid(Arc<Given>);

#[derive(Debug)]
struct Given {
    uid: Uuid,
    at: Instant,
    used: AtomicBool,
    spares: Spares,
}

impl NewUid {
    pub fn uid(&self) -> Uuid {
        self.0.uid
    }

    /// An object was made with it, or it is not known any more.
    pub fn used(&self) {
        self.0.used.store(true, Ordering::Relaxed);
    }
}

impl Drop for Given {
    fn drop(&mut self) {
        if !*self.used.get_mut() {
            locked(&self.spares.0).push((self.uid, self.at));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use tokio::task::JoinSet;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// As many as may be unspent, and no more: one more is refused and none of them is dropped for it.
    /// Room comes back when one is spent, and when they are too old; a uid too old is not known.
    #[test]
    fn the_issued_set_is_bounded_and_never_evicts() {
        let (mut set, lead, start) = (Set::default(), LeadToken::from_parts(1, 1), Instant::now());
        let uids: Vec<Uuid> = (0..UIDS_UNSPENT)
            .map(|_| set.issue(lead, start).unwrap())
            .collect();
        assert_eq!(set.issue(lead, start), None);
        for uid in &uids {
            assert!(set.unspent.contains_key(uid));
        }
        let spent = set.spend(lead, start, &uids[..1]).unwrap();
        let late = start + UID_KEPT - SECOND;
        let last = set.issue(lead, late).unwrap();
        assert_eq!(set.issue(lead, late), None);
        // There is no room for the one given back: the set stays within its bound.
        set.give_back(spent);
        assert_eq!(set.unspent.len(), UIDS_UNSPENT);
        assert!(set.spend(lead, late, &uids[..1]).is_err());

        let after = start + UID_KEPT;
        assert!(set.spend(lead, after, &uids[1..2]).is_err());
        assert_eq!(set.unspent.len(), 1, "the later one");
        assert!(set.issue(lead, after).is_some());
        assert!(set.spend(lead, after, &[last]).is_ok());
    }

    /// Spent by the first write that says it; a write that says one unknown, or one twice, uses none.
    /// Of another lead, a later one of this replica too, none is known, and none is given back.
    #[test]
    fn a_uid_is_spent_once_and_in_its_own_lead() {
        let (mut set, now) = (Set::default(), Instant::now());
        let [first, second] = [1, 2].map(|term| LeadToken::from_parts(term, 1));
        let [a, b, c] = [(); 3].map(|()| set.issue(first, now).unwrap());
        for none in [vec![a, Uuid::now_v7()], vec![a, a]] {
            assert!(set.spend(first, now, &none).is_err());
        }
        let spent = set.spend(first, now, &[a, b]).unwrap();
        assert!(set.spend(first, now, &[a]).is_err());
        set.give_back(spent);
        let spent = set.spend(first, now, &[a]).unwrap();

        assert!(set.spend(second, now, &[c]).is_err());
        set.give_back(spent);
        assert!(set.unspent.is_empty());
    }

    /// After the store's word that a condition failed a uid is good again. After any other answer it is
    /// not: the write may have been made, or may still be.
    #[test]
    fn only_a_failed_condition_gives_a_uid_back() {
        let (issued, lead, now) = (
            Issued::default(),
            LeadToken::from_parts(1, 1),
            Instant::now(),
        );
        let uid = locked(&issued.set).issue(lead, now).unwrap();
        let refused = StoreError::ConditionFailed { failed: Vec::new() };
        for (answer, known) in [
            (Err(StoreError::PreconditionFailed { current: None }), true),
            (Err(refused), true),
            (Err(StoreError::Unavailable), false),
        ] {
            let spent = locked(&issued.set).spend(lead, now, &[uid]).unwrap();
            issued.settle(spent, &answer);
            assert_eq!(locked(&issued.set).unspent.contains_key(&uid), known);
        }
        let uid = locked(&issued.set).issue(lead, now).unwrap();
        let spent = locked(&issued.set).spend(lead, now, &[uid]).unwrap();
        issued.settle(spent, &Ok(1));
        assert!(locked(&issued.set).unspent.is_empty());
    }

    /// `n` callers that ask for a turn, in this order; each one's place in it and when its turn came,
    /// counted from `since`.
    fn asking(
        issued: &Arc<Issued>,
        since: Instant,
        n: usize,
    ) -> JoinSet<(usize, Option<Duration>)> {
        let ask = |i| {
            let issued = issued.clone();
            async move { (i, issued.turn().await.then(|| since.elapsed())) }
        };
        (0..n).map(ask).collect()
    }

    /// At most [`UIDS_A_SECOND`] in any second: those after them wait for their turn, in the order they
    /// came, and one more than may wait is refused at once.
    #[tokio::test(start_paused = true)]
    async fn uids_are_given_at_a_bounded_rate() {
        let (issued, start) = (Arc::new(Issued::default()), Instant::now());
        // The first in the line is not among those who wait for a place at its head.
        let most = UIDS_A_SECOND + 1 + UIDS_WAITED_FOR;
        for (i, at) in asking(&issued, start, most + 1).join_all().await {
            let then = SECOND * (i / UIDS_A_SECOND) as u32;
            assert_eq!(at, (i < most).then_some(then), "{i}");
        }
        let next = asking(&issued, start, 1).join_all().await;
        assert_eq!(next, [(0, Some(6 * SECOND))]);
    }

    /// Callers that leave while they wait take no turn: the one after them has the next.
    #[tokio::test(start_paused = true)]
    async fn those_who_leave_the_line_hold_nobody_back() {
        let (issued, start) = (Arc::new(Issued::default()), Instant::now());
        let first = asking(&issued, start, UIDS_A_SECOND).join_all().await;
        assert!(first.iter().all(|(_, at)| *at == Some(Duration::ZERO)));
        // As often as there are turns in a second, so that one taken each time by the first in line shows.
        for _ in 0..UIDS_A_SECOND {
            let mut waiting = asking(&issued, start, UIDS_WAITED_FOR);
            tokio::time::sleep(SECOND / 100).await;
            assert!(waiting.try_join_next().is_none());
            waiting.shutdown().await;
        }
        let next = asking(&issued, start, 1).join_all().await;
        assert_eq!(next, [(0, Some(SECOND))]);
    }
}

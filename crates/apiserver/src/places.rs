//! Places: how many requests this controller's API serves at once, in total and for one principal.
//! Authentication bounds what a caller that is not known can make the server hold
//! ([`crate::auth`]); this bounds what a caller that is known can.
//!
//! Every request served here takes one place, once its caller is authenticated and before it is
//! authorized or its body is read ([`crate::auth::gate`]), or is refused at once: nothing waits
//! for a place.
//! The version alone takes none ([`crate::routes::takes_a_place`]), nor does a request that is
//! refused `401`, sent to the leader or told that there is none. A place is a value ([`Held`])
//! that gives itself back when it is dropped, so every end of the request gives it back: an
//! answer or an error once it is sent ([`crate::sending`]), a panic, a client that went away; one
//! that vanished in its body is cut off after a time ([`crate::body_time`]). Work that goes on in a task of its own
//! after its client left keeps the place until that task ends ([`carry`]).
//!
//! The places are in three parts: [`LOOPBACK_RESERVE`] only the loopback listener can take, the
//! operator's way in; [`PLATFORM_RESERVE`] only callers that run the platform can take; the rest,
//! shared. The customers' side has neither such a listener nor such a caller (Q839), so its callers
//! have what is shared. A principal has at most
//! [`MAX_PER_PRINCIPAL`] from the network; on the loopback listener it has no bound of its own.
//!
//! Of the creates that have a place, at most [`UID_SHARE`] of one principal ask for a uid at once
//! ([`Places::wait_for_uid`], #571): all customers wait for one in the same line. Its further ones
//! wait for it with their places held, [`UID_WITHIN`] in all at most.
//!
//! Each program counts for itself, in memory: the two listeners of a side share one [`Places`]
//! through [`crate::AppState`], the operators' side has its own ([`Places::operators`]), nothing is
//! stored, a new leader starts at zero.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;
use torngat_iam::{PersonOwner, Principal, Subject};
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

use crate::{ApiError, Listener};

/// Requests served at once, both listeners together. Under the calls the handle on the store may
/// have in flight on one connection, so that the API alone does not fill them. This figure and
/// the ones below are a starting judgement, to be set by a load run.
pub const MAX_REQUESTS: u32 = 320;
/// Those of [`MAX_REQUESTS`] that only a request on the loopback listener can take.
pub const LOOPBACK_RESERVE: u32 = 32;
/// Those of [`MAX_REQUESTS`] that only a caller that runs the platform can take.
pub const PLATFORM_RESERVE: u32 = 32;
/// Those of [`PLATFORM_RESERVE`] that only administrator keys take, however many people sign in.
pub const KEY_RESERVE: u32 = 16;
/// Requests of one principal served at once, from the network.
pub const MAX_PER_PRINCIPAL: u32 = 128;
/// The operators' side's own (#571): its requests at once, both its listeners together, those of
/// them for its loopback listener alone, and those of one principal from the network. No customer
/// takes one. A place is not a fast answer: in one program both sides share its handle on the
/// store, with its 1,024 calls in flight and 4 full readings at once, so a customers' request that
/// reads much can hold up an operator's, on loopback too. Every one of its callers runs the
/// platform, so of the reserve for such callers it has only the administrator keys' part
/// ([`KEY_RESERVE`]). A starting judgement, as the others.
pub const OPERATORS_MAX_REQUESTS: u32 = 128;
pub const OPERATORS_LOOPBACK_RESERVE: u32 = 32;
pub const OPERATORS_MAX_PER_PRINCIPAL: u32 = 64;
/// Creates of one principal that ask for a uid at once, from both listeners of a side together: half
/// of what the line that all customers' creates wait in moves in a second
/// ([`torngat_seam::bounds::UIDS_A_SECOND`]), so one principal delays the others by about a second at
/// most. A starting judgement, as the others.
pub const UID_SHARE: usize = 25;
/// How long a create waits for a uid, for its principal's share and in the line together: a second
/// more than the last one of a full line waits for its turn.
pub const UID_WITHIN: Duration = Duration::from_secs(6);
/// How often what was held back is logged, at most ([`Places::log_every_minute`]).
pub const LOG_EVERY: Duration = Duration::from_secs(60);

/// The bounds in effect: the constants above, or a test's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    /// Which side's, for the log.
    side: &'static str,
    /// In all, both reserves included.
    total: u32,
    loopback_reserve: u32,
    platform_reserve: u32,
    /// Of the platform's reserve.
    key_reserve: u32,
    per_principal: u32,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            side: "customers",
            total: MAX_REQUESTS,
            loopback_reserve: LOOPBACK_RESERVE,
            platform_reserve: PLATFORM_RESERVE,
            key_reserve: KEY_RESERVE,
            per_principal: MAX_PER_PRINCIPAL,
        }
    }
}

impl Bounds {
    /// The operators' side's.
    fn operators() -> Self {
        Self {
            side: "operators",
            total: OPERATORS_MAX_REQUESTS,
            loopback_reserve: OPERATORS_LOOPBACK_RESERVE,
            platform_reserve: KEY_RESERVE,
            key_reserve: KEY_RESERVE,
            per_principal: OPERATORS_MAX_PER_PRINCIPAL,
        }
    }
}

/// Whose requests are counted together. Two accounts of one name are two, as are two keys, and as is
/// one identifier at two providers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Caller {
    Key(AdminFingerprint),
    /// A service account, whichever of its keys it came with. One that acts as an account of another
    /// organization is itself wherever it goes: it takes none of that account's, and has no more by going
    /// to many.
    Account(Uuid),
    /// A person, by the uid of their provider's record and their identifier there.
    User(Uuid, Subject),
}

impl From<&Principal> for Caller {
    fn from(principal: &Principal) -> Self {
        match principal {
            Principal::AdminKey { fingerprint, .. } | Principal::Support { fingerprint, .. } => {
                Self::Key(*fingerprint)
            }
            Principal::ServiceAccount { account, .. } => {
                let by = account.acting_for.as_ref();
                Self::Account(by.map_or(account.uid, |by| by.account_uid))
            }
            Principal::User(person) => Self::User(person.provider_uid, person.subject.clone()),
        }
    }
}

impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(fingerprint) => fingerprint.fmt(f),
            // A person's identifier is in the label, which this stands beside.
            Self::Account(uid) | Self::User(uid, _) => uid.fmt(f),
        }
    }
}

/// The part of the places one is taken from, and goes back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Loopback,
    Shared,
    Platform,
}

/// The places of one side of the API in a serving program, shared by its clones: the customers'
/// ([`Places::default`]) or the operators' ([`Places::operators`]).
#[derive(Debug, Clone)]
pub struct Places(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    bounds: Bounds,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    /// Free places of each part.
    loopback: u32,
    shared: u32,
    platform: u32,
    /// Requests from the network being served, per principal: none at zero, so never more entries
    /// than places.
    by_key: HashMap<Caller, u32>,
    /// The share of each principal whose creates wait for a uid: none that no create is in, and each
    /// create has a place, so never more entries than places.
    for_uid: HashMap<Caller, Share>,
    minute: Minute,
    /// The requests refused since the last line for want of a permission: not one line each.
    denied: Refused,
}

impl State {
    fn free(&mut self, part: Part) -> &mut u32 {
        match part {
            Part::Loopback => &mut self.loopback,
            Part::Shared => &mut self.shared,
            Part::Platform => &mut self.platform,
        }
    }

    fn in_flight(&self, bounds: &Bounds) -> u32 {
        bounds
            .total
            .saturating_sub(self.loopback + self.shared + self.platform)
    }
}

/// One principal's share of the line for uids.
#[derive(Debug)]
struct Share {
    turns: Arc<Semaphore>,
    /// The creates that have one of its turns or wait for one.
    creates: u32,
}

/// What happened since the last [`Summary`].
#[derive(Debug, Default)]
struct Minute {
    /// The most requests served at once, in all and of one principal from the network.
    peak: u32,
    peak_of_one: u32,
    /// Requests refused, by reason.
    busy: u64,
    over_own: u64,
    /// Creates whose wait for a uid came to its limit.
    no_uid: u64,
    refused: Refused,
}

/// Refusals, by principal.
#[derive(Debug, Default)]
struct Refused {
    in_all: u64,
    /// Those of each principal: at most as many principals as there are places, further ones are in
    /// the count above alone.
    of_each: HashMap<Caller, (String, u64)>,
}

impl Refused {
    /// One more refusal of `principal`.
    fn add(&mut self, bounds: &Bounds, principal: &Principal) {
        self.in_all += 1;
        let key = Caller::from(principal);
        if let Some((_, n)) = self.of_each.get_mut(&key) {
            *n += 1;
        } else if self.of_each.len() < bounds.total as usize {
            self.of_each.insert(key, (principal.name().to_string(), 1));
        }
    }

    /// The three principals refused most, the most first: label, who, refusals.
    fn most(self) -> Vec<(String, Caller, u64)> {
        let each = self.of_each.into_iter();
        let mut most: Vec<_> = each.map(|(key, (name, n))| (name, key, n)).collect();
        most.sort_by(|(_, a, n), (_, b, m)| m.cmp(n).then_with(|| a.cmp(b)));
        most.truncate(3);
        most
    }
}

/// [`Refused::most`] for the log.
fn in_words(most: &[(String, Caller, u64)]) -> String {
    let each = most
        .iter()
        .map(|(name, key, n)| format!("{name} ({key}): {n}"));
    each.collect::<Vec<_>>().join(", ")
}

/// What [`Places::log_every_minute`] logs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Summary {
    peak: u32,
    peak_of_one: u32,
    busy: u64,
    over_own: u64,
    no_uid: u64,
    /// The three principals refused most, the most first: label, who, refusals.
    most_refused: Vec<(String, Caller, u64)>,
}

/// Whether `principal` runs the platform, and so may take the places of [`PLATFORM_RESERVE`]
/// (the last [`KEY_RESERVE`] of them as an administrator key only).
fn runs_the_platform(principal: &Principal) -> bool {
    match principal {
        Principal::AdminKey { .. } => true,
        // The platform's own too, until it has any (#558). Support works in a customer's organization.
        Principal::ServiceAccount { .. } | Principal::Support { .. } => false,
        // Whatever they are granted: that is read after the place is taken.
        Principal::User(person) => person.owner == PersonOwner::Platform,
    }
}

impl Default for Places {
    fn default() -> Self {
        Self::with(Bounds::default())
    }
}

impl Places {
    /// The operators' side's, apart from the customers' (#571).
    pub fn operators() -> Self {
        Self::with(Bounds::operators())
    }

    fn with(bounds: Bounds) -> Self {
        let reserved = bounds.loopback_reserve + bounds.platform_reserve;
        Self(Arc::new(Inner {
            bounds,
            state: Mutex::new(State {
                loopback: bounds.loopback_reserve,
                shared: bounds.total.saturating_sub(reserved),
                platform: bounds.platform_reserve,
                by_key: HashMap::new(),
                for_uid: HashMap::new(),
                minute: Minute::default(),
                denied: Refused::default(),
            }),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a request of `principal`, authenticated, that came `from` this listener; or
    /// `429`, and nothing taken.
    pub(crate) fn take(&self, from: Listener, principal: &Principal) -> Result<Held, ApiError> {
        self.take_as(from, principal, runs_the_platform(principal))
    }

    /// [`Places::take`], for a caller that runs the platform or not. In one step under the lock:
    /// the principal's own bound first (from the network only), then the first part with a free
    /// place, the shared one before the reserve of the platform's callers, whose last places
    /// ([`KEY_RESERVE`]) only an administrator key takes.
    fn take_as(
        &self,
        from: Listener,
        principal: &Principal,
        platform: bool,
    ) -> Result<Held, ApiError> {
        let key = Caller::from(principal);
        let bounds = &self.0.bounds;
        let mut st = self.lock();
        let counted = from.is_limited().then_some(key);
        let own = counted
            .as_ref()
            .map_or(0, |k| st.by_key.get(k).copied().unwrap_or(0));
        if own >= bounds.per_principal {
            st.minute.over_own += 1;
            st.minute.refused.add(bounds, principal);
            return Err(ApiError::PrincipalInFlight);
        }
        let kept = match principal {
            Principal::AdminKey { .. } => 0,
            Principal::User(_) | Principal::ServiceAccount { .. } | Principal::Support { .. } => {
                bounds.key_reserve
            }
        };
        let mut parts = [
            (Part::Loopback, from == Listener::Loopback),
            (Part::Shared, true),
            (Part::Platform, platform && st.platform > kept),
        ]
        .into_iter();
        let Some((part, _)) = parts.find(|(part, may)| *may && *st.free(*part) > 0) else {
            st.minute.busy += 1;
            st.minute.refused.add(bounds, principal);
            return Err(ApiError::ApiBusy);
        };
        *st.free(part) -= 1;
        if let Some(k) = counted.clone() {
            st.by_key.insert(k, own + 1);
            st.minute.peak_of_one = st.minute.peak_of_one.max(own + 1);
        }
        st.minute.peak = st.minute.peak.max(st.in_flight(bounds));
        drop(st);
        Ok(Held {
            places: self.clone(),
            part,
            counted,
        })
    }

    /// What `asked`, which asks for a uid for a create of `principal`, answers. It is asked once the
    /// principal has fewer than [`UID_SHARE`] others that ask, in the order they came; `503`, as when
    /// no uid is given, when both waits together take more than [`UID_WITHIN`]. The request has its
    /// place, and holds nothing else that another one waits for.
    ///
    /// Once asked it is heard to its end, in a task of its own, also when the time is over (a create is
    /// itself in one, which only its client's leaving does not end): a uid that nobody waits for any
    /// more is then given to the next create ([`torngat_seam::NewUid`]), not lost. Until that end it
    /// keeps its turn in the share, and the request's place.
    pub(crate) async fn wait_for_uid<T: Send + 'static>(
        &self,
        principal: &Principal,
        asked: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, ApiError> {
        let share = self.share(principal);
        let answer = tokio::time::timeout(UID_WITHIN, async {
            let turn = share.turns.clone().acquire_owned().await;
            let ask = async move {
                let _until_answered = (turn, share);
                asked.await
            };
            tokio::spawn(carry(ask)).await
        });
        match answer.await {
            Ok(answer) => answer.map_err(|e| ApiError::Internal(e.to_string())),
            Err(_) => {
                let mut st = self.lock();
                st.minute.no_uid += 1;
                st.minute.refused.add(&self.0.bounds, principal);
                Err(ApiError::NoUid)
            }
        }
    }

    fn share(&self, principal: &Principal) -> InShare {
        let key = Caller::from(principal);
        let mut st = self.lock();
        let share = st.for_uid.entry(key.clone()).or_insert_with(|| Share {
            turns: Arc::new(Semaphore::new(UID_SHARE)),
            creates: 0,
        });
        share.creates += 1;
        InShare {
            places: self.clone(),
            key,
            turns: share.turns.clone(),
        }
    }

    /// The places taken: by requests being served, and by tasks that outlived theirs.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> u32 {
        self.lock().in_flight(&self.0.bounds)
    }

    /// What happened since the last call, if it is worth a line: a request was refused, or a peak
    /// passed half its bound. The next peaks start from what is in flight now.
    fn take_summary(&self) -> Option<Summary> {
        let bounds = &self.0.bounds;
        let last = {
            let mut st = self.lock();
            let from_now = Minute {
                peak: st.in_flight(bounds),
                peak_of_one: st.by_key.values().copied().max().unwrap_or(0),
                ..Minute::default()
            };
            std::mem::replace(&mut st.minute, from_now)
        };
        let worth = last.busy + last.over_own + last.no_uid > 0
            || last.peak > bounds.total / 2
            || last.peak_of_one > bounds.per_principal / 2;
        worth.then(|| Summary {
            peak: last.peak,
            peak_of_one: last.peak_of_one,
            busy: last.busy,
            over_own: last.over_own,
            no_uid: last.no_uid,
            most_refused: last.refused.most(),
        })
    }

    /// Counts a request of `principal` refused for want of a permission.
    pub(crate) fn denied(&self, principal: &Principal) {
        self.lock().denied.add(&self.0.bounds, principal);
    }

    /// The refusals counted since the last line of the log.
    #[cfg(test)]
    pub(crate) fn denied_so_far(&self) -> u64 {
        self.lock().denied.in_all
    }

    /// Logs, for as long as it is polled, one line for each [`LOG_EVERY`] in which something was
    /// held back or a peak passed half its bound, and one for each in which a request lacked a
    /// permission: never one per request.
    pub async fn log_every_minute(&self) {
        let mut tick = tokio::time::interval(LOG_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let denied = std::mem::take(&mut self.lock().denied);
            if denied.in_all > 0 {
                let (denied, most_denied) = (denied.in_all, in_words(&denied.most()));
                tracing::info!(
                    side = self.0.bounds.side,
                    denied,
                    most_denied,
                    "API requests without the permission"
                );
            }
            if let Some(s) = self.take_summary() {
                tracing::info!(
                    side = self.0.bounds.side,
                    peak = s.peak,
                    of = self.0.bounds.total,
                    peak_of_one_key = s.peak_of_one,
                    of_one_key = self.0.bounds.per_principal,
                    refused_busy = s.busy,
                    refused_one_key = s.over_own,
                    refused_no_uid = s.no_uid,
                    most_refused = in_words(&s.most_refused),
                    "API requests at once"
                );
            }
        }
    }
}

/// A place taken ([`Places::take`]), given back when it is dropped.
#[derive(Debug)]
#[must_use]
pub struct Held {
    places: Places,
    part: Part,
    /// The principal it is counted for, if it came from the network.
    counted: Option<Caller>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut st = self.places.lock();
        *st.free(self.part) += 1;
        if let Some(key) = &self.counted
            && let Some(n) = st.by_key.get_mut(key)
        {
            *n -= 1;
            if *n == 0 {
                st.by_key.remove(key);
            }
        }
    }
}

/// A create in its principal's [`Share`], until this is dropped: its ask for a uid was answered, or it
/// was cut before it asked.
#[derive(Debug)]
struct InShare {
    places: Places,
    key: Caller,
    turns: Arc<Semaphore>,
}

impl Drop for InShare {
    fn drop(&mut self) {
        let mut st = self.places.lock();
        if let Some(share) = st.for_uid.get_mut(&self.key) {
            share.creates -= 1;
            if share.creates == 0 {
                st.for_uid.remove(&self.key);
            }
        }
    }
}

tokio::task_local! {
    /// The place of the request this task serves.
    static HELD: Arc<Held>;
}

/// Runs `work`, a request's, holding its place `held` until it ends or is dropped; [`carry`] finds
/// it there.
pub(crate) async fn holding<T>(held: Option<Arc<Held>>, work: impl Future<Output = T>) -> T {
    match held {
        Some(held) => HELD.scope(held, work).await,
        None => work.await,
    }
}

/// `work` of the request this task serves, to be given to a task of its own: it holds the
/// request's place too, until it ends, also once the request's client has gone. The place is the
/// one of the task that calls this, not of the one that runs what it returns.
pub(crate) fn carry<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
    holding(HELD.try_with(Arc::clone).ok(), work)
}

#[cfg(test)]
pub(crate) mod tests;

//! The key sets held, per provider, and when each is fetched again.
//!
//! In memory, each program for itself. Nothing here waits for a fetch: a request takes the keys
//! held now, or is told that there are none yet, and a fetch runs in the background.
//!
//! - **First use** fetches. Then the first use after half an hour, and once more for a token that
//!   names a key not held, at most once a minute. Each reads the discovery document too: the keys
//!   may have moved.
//! - **An hour** after the last good fetch the keys are used only while a fetch begun before then
//!   still runs, or when one failed (or found all places taken) within the last hour; a day after
//!   it, never. So a provider that nobody used for hours is asked before its old keys are trusted.
//! - **A failed fetch** is tried again after a minute, doubling to 15. A token's unknown key asks
//!   nothing until then.
//! - **Another generation** of the record's keys, or `disabled`, throws the held keys away at once.
//!   What a fetch brings belongs to the generation its record had when it began.
//! - **Places:** at most 8 fetches at once, 1 per organization. An organization that held its place
//!   for over 15 seconds, longer than any fetch, gets none for 7 times as long, 15 minutes at most.
//!
//! Stated limits: a change of the record's `ca` alone fetches nothing (the API raises the generation
//! with it); each raise of the generation causes a fetch (the API lets a provider be fetched anew so
//! once a minute). A provider dropped to
//! make room for another loses its wait after a failure, and what a fetch running for it brings.
//! Ages are counted with [`Instant`], which may not count the time a machine is suspended.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use torngat_fetch::{Names, Reach};
use uuid::Uuid;

use crate::code::{Code, CodeError, IdToken};
use crate::fetch::{Failed, Fetcher, Target, unreachable};
use crate::keys::KeySet;
use crate::provider::{KeySource, Provider};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Youngest age at which held keys are fetched again.
const REFRESH: Duration = Duration::from_secs(30 * 60);
/// Longest wait after a failed fetch.
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
/// An organization is refused a place for this many times as long as it held one for too long.
const REFUSED_TIMES: u32 = 7;
/// Longest time that an organization is refused a place.
const LONGEST_REFUSED: Duration = Duration::from_secs(15 * 60);
/// Most providers held; past it, the one unused for longest is dropped.
const MAX_PROVIDERS: usize = 1024;
/// Most fetches at once.
const MAX_FETCHES: usize = 8;

/// A provider's record, for the fetch of its keys.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub provider: &'a Provider,
    /// The organization whose record it is.
    pub organization: Uuid,
    /// The one certificate trusted for its fetches (PEM). `None`: the system's.
    pub certificate: Option<&'a str>,
}

/// The key sets of organizations' providers.
#[derive(Clone, Debug)]
pub struct ProviderKeys(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    fetcher: Fetcher,
    places: Arc<Mutex<Places>>,
    held: Mutex<Held>,
}

/// By organization, so that neither more providers nor a new generation give it more.
#[derive(Debug, Default)]
struct Places {
    /// With a fetch, or with a name lookup that has not ended.
    taken: HashSet<Uuid>,
    /// Given no place before then. Those whose time is over go when another comes: at most as many
    /// stay as 8 places held for over 15 s each can refuse within 15 minutes.
    refused: HashMap<Uuid, tokio::time::Instant>,
}

/// Why a fetch gets no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoPlace {
    /// The organization's own doing: it has one, or held one for too long.
    Own,
    /// Others have them all.
    Full,
}

#[derive(Debug, Default)]
struct Held {
    providers: HashMap<Uuid, Entry>,
    /// The number of the last fetch begun.
    fetches: u64,
}

#[derive(Debug)]
struct Entry {
    source: KeySource,
    used: Instant,
    good: Option<Good>,
    /// The fetch running for it.
    running: Option<Running>,
    /// When a key not held last caused a fetch.
    asked: Option<Instant>,
    /// Failed fetches since the last good one.
    failures: u32,
    /// The last fetch that brought no keys, or found all places taken.
    missed: Option<Instant>,
    /// No fetch before it.
    wait_until: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    number: u64,
    began: Instant,
}

#[derive(Debug)]
struct Good {
    keys: Arc<KeySet>,
    /// When its fetch began.
    at: Instant,
    /// Fetched again from this age on.
    refresh: Duration,
}

/// An organization's fetch place, free again when the fetch and its name lookups have ended.
#[derive(Debug)]
struct Place {
    places: Arc<Mutex<Places>>,
    organization: Uuid,
    since: tokio::time::Instant,
    /// How long it may be held.
    fair: Duration,
}

impl Drop for Place {
    fn drop(&mut self) {
        let now = tokio::time::Instant::now();
        let held = now - self.since;
        let mut places = lock(&self.places);
        places.taken.remove(&self.organization);
        if held > self.fair {
            places.refused.retain(|_, until| *until > now);
            let refused = LONGEST_REFUSED.min(held.saturating_mul(REFUSED_TIMES));
            places.refused.insert(self.organization, now + refused);
        }
    }
}

/// Nothing here leaves a half-made change behind when it panics.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Default for ProviderKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderKeys {
    /// For organizations' providers: public addresses only, whatever the record says (Q635 c).
    /// Reads the system's certificate authorities.
    pub fn new() -> Self {
        Self::public(Names::System)
    }

    /// [`ProviderKeys::new`], with its one choice that a test cannot leave to the machine.
    fn public(names: Names) -> Self {
        Self::with(Fetcher::new(Reach::Public, names))
    }

    fn with(fetcher: Fetcher) -> Self {
        Self(Arc::new(Inner {
            fetcher,
            places: Arc::default(),
            held: Mutex::default(),
        }))
    }

    /// The keys to verify a token of this provider with, now. `None`: none are held that may be
    /// used, and a fetch runs if one may. In a Tokio runtime.
    pub fn keys(&self, record: Record<'_>, now: Instant) -> Option<Arc<KeySet>> {
        let mut held = lock(&self.0.held);
        let entry = held.entry(record.provider, now)?;
        if entry.good.as_ref().is_none_or(|good| good.due(now)) {
            self.begin(&mut held, record, now);
        }
        held.providers
            .get(&record.provider.key_source.provider)?
            .usable(now)
    }

    /// A token of this provider names a key that is not among [`ProviderKeys::keys`]: the provider
    /// may sign with a new one. Whether that key may still come: `true` while a fetch runs, or has
    /// to wait after a failure or for a place; `false` when the provider answered one that such a
    /// token caused less than a minute ago.
    pub fn unknown_key(&self, record: Record<'_>, now: Instant) -> bool {
        let mut held = lock(&self.0.held);
        let Some(entry) = held.entry(record.provider, now) else {
            return false;
        };
        if entry.asked.is_some_and(|at| since(at, now) < MINUTE) {
            return entry.running.is_some() || entry.failures > 0;
        }
        if self.begin(&mut held, record, now)
            && let Some(entry) = held.entry(record.provider, now)
        {
            entry.asked = Some(now);
        }
        true
    }

    /// The ID token that the provider gives for `code`, of a sign-in at its client with a secret. It is
    /// asked once, where the document that came with `keys` says, and the token is not checked here
    /// ([`Unverified`](crate::Unverified)). Whoever calls this bounds how many do so at once: a
    /// stranger can cause it. `held` is kept until this ends, and by a name lookup until its thread
    /// does, which may be later.
    pub async fn id_token(
        &self,
        record: Record<'_>,
        keys: &KeySet,
        code: &Code<'_>,
        held: impl Send + Sync + 'static,
    ) -> Result<IdToken, CodeError> {
        let provider = record.provider;
        // The endpoint is of the record that the keys were fetched for: its secret goes nowhere else.
        let ours = !provider.disabled && keys.source == provider.key_source;
        let endpoint = keys.token_endpoint.as_ref().filter(|_| ours);
        let endpoint = endpoint.ok_or(CodeError::NoEndpoint)?;
        let held = Arc::new(held);
        let fetcher = &self.0.fetcher;
        let given = fetcher.redeem(record.certificate, endpoint, code, held.clone());
        given.await.map_err(|Failed { error, why }| {
            let provider = provider.key_source.provider;
            tracing::info!(%provider, %error, why, "no ID token for a code");
            error
        })
    }

    /// Begins a fetch in the background, unless one runs, a failure is recent or no place is free.
    fn begin(&self, held: &mut Held, record: Record<'_>, now: Instant) -> bool {
        let source = record.provider.key_source;
        let Some(entry) = held.providers.get_mut(&source.provider) else {
            return false;
        };
        if entry.running.is_some() || entry.wait_until.is_some_and(|until| now < until) {
            return false;
        }
        let place = match self.0.place(record.organization) {
            Ok(place) => place,
            // Nobody asked the provider: this is no reason to trust its old keys for longer.
            Err(NoPlace::Own) => return false,
            // Refusing here would let others end this organization's sign-ins.
            Err(NoPlace::Full) => {
                entry.missed = Some(now);
                return false;
            }
        };
        held.fetches += 1;
        let running = Running {
            number: held.fetches,
            began: now,
        };
        entry.running = Some(running);
        let target = Target {
            source,
            issuer: record.provider.issuer.clone(),
            ca: record.certificate.map(str::to_owned),
        };
        held.forget_unused(now);
        let inner = self.0.clone();
        let fetch = async move { inner.fetcher.fetch(&target, &place).await };
        self.0.clone().follow(source, running, fetch);
        true
    }
}

impl Inner {
    fn place(&self, organization: Uuid) -> Result<Arc<Place>, NoPlace> {
        let now = tokio::time::Instant::now();
        let mut places = lock(&self.places);
        let refused = places.refused.get(&organization);
        if places.taken.contains(&organization) || refused.is_some_and(|until| now < *until) {
            return Err(NoPlace::Own);
        }
        if places.taken.len() >= MAX_FETCHES {
            return Err(NoPlace::Full);
        }
        places.taken.insert(organization);
        Ok(Arc::new(Place {
            places: self.places.clone(),
            organization,
            since: now,
            // A step more than a fetch may take: one cut off at its end is no lookup that is stuck.
            fair: self.fetcher.total + self.fetcher.step,
        }))
    }

    /// Runs `fetch` in the background and gives its end to the provider's entry, if that still waits
    /// for it.
    fn follow(
        self: Arc<Self>,
        source: KeySource,
        running: Running,
        fetch: impl Future<Output = Result<KeySet, Failed>> + Send + 'static,
    ) {
        tokio::spawn(async move {
            // A task of its own: one that panics is a failed fetch, not one that runs for ever.
            let result = tokio::spawn(fetch).await;
            let result = result.unwrap_or(Err(unreachable("the fetch itself broke")));
            if let Some(entry) = lock(&self.held).providers.get_mut(&source.provider)
                && entry.running == Some(running)
            {
                entry.end(result, running.began);
            }
        });
    }
}

impl Held {
    /// The provider's entry, for the generation of its record: a new one when the held one is of an
    /// older. `None`: the provider is disabled, and nothing of it is kept, or this record is older
    /// than the one that the held entry was made for.
    fn entry(&mut self, provider: &Provider, now: Instant) -> Option<&mut Entry> {
        let source = provider.key_source;
        if provider.disabled {
            self.providers.remove(&source.provider);
            return None;
        }
        match self.providers.get(&source.provider) {
            Some(entry) if source.generation < entry.source.generation => return None,
            Some(entry) if source.generation == entry.source.generation => {}
            known => {
                if known.is_none() {
                    self.make_room(now);
                }
                self.providers
                    .insert(source.provider, Entry::new(source, now));
            }
        }
        let entry = self.providers.get_mut(&source.provider)?;
        entry.used = now;
        Some(entry)
    }

    fn forget_unused(&mut self, now: Instant) {
        self.providers.retain(|_, e| since(e.used, now) < DAY);
    }

    fn make_room(&mut self, now: Instant) {
        if self.providers.len() < MAX_PROVIDERS {
            return;
        }
        self.forget_unused(now);
        if self.providers.len() >= MAX_PROVIDERS {
            let oldest = self.providers.iter().min_by_key(|(_, e)| e.used);
            if let Some(oldest) = oldest.map(|(uid, _)| *uid) {
                self.providers.remove(&oldest);
            }
        }
    }
}

impl Entry {
    fn new(source: KeySource, now: Instant) -> Self {
        Self {
            source,
            used: now,
            good: None,
            running: None,
            asked: None,
            failures: 0,
            missed: None,
            wait_until: None,
        }
    }

    /// The keys, by the rule of the module's head: for an hour, or up to a day while the fetches that
    /// should replace them do not end or bring nothing.
    fn usable(&self, now: Instant) -> Option<Arc<KeySet>> {
        let good = self.good.as_ref()?;
        let age = since(good.at, now);
        let missed = self.missed.is_some_and(|at| since(at, now) <= HOUR);
        let replacing = self
            .running
            .is_some_and(|fetch| since(good.at, fetch.began) < HOUR);
        (age <= HOUR || (age < DAY && (missed || replacing))).then(|| good.keys.clone())
    }

    /// The end of the fetch that began at `began`.
    fn end(&mut self, result: Result<KeySet, Failed>, began: Instant) {
        self.running = None;
        match result {
            Ok(keys) => {
                self.good = Some(Good {
                    keys: Arc::new(keys),
                    at: began,
                    refresh: refresh_age(),
                });
                self.failures = 0;
                self.missed = None;
                self.wait_until = None;
            }
            Err(Failed { error, why }) => {
                let provider = self.source.provider;
                tracing::info!(%provider, %error, why, "no keys fetched");
                self.wait_until = Some(began + wait(self.failures));
                self.failures = self.failures.saturating_add(1);
                self.missed = Some(began);
            }
        }
    }
}

impl Good {
    fn due(&self, now: Instant) -> bool {
        since(self.at, now) >= self.refresh
    }
}

/// How long after a failed fetch the next one may begin, `failures` having failed before it.
fn wait(failures: u32) -> Duration {
    LONGEST_WAIT.min(MINUTE * (1 << failures.min(4)))
}

/// From 30 to 36 minutes, so that programs started together do not all ask together.
fn refresh_age() -> Duration {
    let (random, _) = Uuid::new_v4().as_u64_pair();
    REFRESH + Duration::from_secs(random % 360)
}

fn since(then: Instant, now: Instant) -> Duration {
    now.saturating_duration_since(then)
}

#[cfg(any(test, feature = "test-util"))]
impl ProviderKeys {
    /// Tests only: names are what `names` says, and loopback is reached.
    pub fn for_tests(names: Names) -> Self {
        Self::with(Fetcher::new(Reach::Loopback, names))
    }

    /// Tests only: every name leads to `address`, for a program that a test starts.
    pub fn all_at(address: std::net::SocketAddr) -> Self {
        Self::for_tests(Names::Fake(Arc::new(move |_, _| Ok(vec![address]))))
    }

    /// Tests only: waits until no fetch runs.
    pub async fn settled(&self) {
        let running = || {
            let held = lock(&self.0.held);
            held.providers.values().any(|e| e.running.is_some())
        };
        while running() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

#[cfg(test)]
mod tests;

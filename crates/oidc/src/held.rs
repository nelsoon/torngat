//! The key sets held, per provider, and when each is fetched again.
//!
//! In memory, each program for itself. Nothing here waits for a fetch: a request takes the keys
//! held now, or is told that there are none yet, and a fetch runs in the background.
//!
//! - **First use** fetches. Then every hour at most while the provider is used, and once more for a
//!   token that names a key not held, at most once a minute.
//! - **A failed fetch** keeps the keys of the same generation, for a day after the last good one,
//!   and is tried again after a minute, doubling to 15. A token's unknown key asks nothing until then.
//! - **Another generation** of the record's keys, or `disabled`, throws the held keys away at once.
//!   What a fetch brings belongs to the generation its record had when it began.
//! - **Places:** at most 8 fetches at once, 1 per organization.
//!
//! Stated limits: a change of the record's `ca` alone fetches nothing; an administrator who raises
//! the generation again and again causes a fetch each time, one at a time.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use torngat_fetch::{Names, Reach};
use uuid::Uuid;

use crate::fetch::{FetchError, Fetched, Fetcher, Target};
use crate::keys::KeySet;
use crate::provider::{KeySource, Provider};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Longest wait after a failed fetch.
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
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
    pub ca: Option<&'a str>,
}

/// The key sets of organizations' providers.
#[derive(Clone, Debug)]
pub struct ProviderKeys(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    fetcher: Fetcher,
    /// The organizations with a fetch, or with a name lookup that has not ended.
    places: Arc<Mutex<HashSet<Uuid>>>,
    held: Mutex<Held>,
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
    /// Where the discovery document said the keys are, and when it was asked.
    jwks_uri: Option<(String, Instant)>,
    /// The fetch running for it.
    running: Option<u64>,
    /// When a key not held last caused a fetch.
    asked: Option<Instant>,
    /// Failed fetches since the last good one.
    failures: u32,
    /// The last fetch that brought no keys, or found no place.
    missed: Option<Instant>,
    /// No fetch before it.
    wait_until: Option<Instant>,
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
    places: Arc<Mutex<HashSet<Uuid>>>,
    organization: Uuid,
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.places).remove(&self.organization);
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
    /// may sign with a new one.
    pub fn unknown_key(&self, record: Record<'_>, now: Instant) {
        let mut held = lock(&self.0.held);
        let Some(entry) = held.entry(record.provider, now) else {
            return;
        };
        if entry.asked.is_some_and(|at| since(at, now) < MINUTE) {
            return;
        }
        if self.begin(&mut held, record, now)
            && let Some(entry) = held.entry(record.provider, now)
        {
            entry.asked = Some(now);
        }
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
        let Some(place) = self.0.place(record.organization) else {
            entry.missed = Some(now);
            return false;
        };
        held.fetches += 1;
        let number = held.fetches;
        entry.running = Some(number);
        let jwks_uri = entry.jwks_uri.clone();
        let jwks_uri = jwks_uri.filter(|(_, asked)| since(*asked, now) < DAY);
        let target = Target {
            source,
            issuer: record.provider.issuer.clone(),
            ca: record.ca.map(str::to_owned),
        };
        let inner = self.0.clone();
        tokio::spawn(async move {
            let asked = jwks_uri.as_ref().map_or(now, |(_, asked)| *asked);
            let known = jwks_uri.map(|(uri, _)| uri);
            let result = inner.fetcher.fetch(&target, known, &place).await;
            drop(place);
            if let Some(entry) = lock(&inner.held).providers.get_mut(&source.provider)
                && entry.running == Some(number)
            {
                entry.end(result, now, asked);
            }
        });
        true
    }
}

impl Inner {
    fn place(&self, organization: Uuid) -> Option<Arc<Place>> {
        let mut places = lock(&self.places);
        if places.len() >= MAX_FETCHES || !places.insert(organization) {
            return None;
        }
        Some(Arc::new(Place {
            places: self.places.clone(),
            organization,
        }))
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

    fn make_room(&mut self, now: Instant) {
        if self.providers.len() < MAX_PROVIDERS {
            return;
        }
        self.providers.retain(|_, e| since(e.used, now) < DAY);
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
            jwks_uri: None,
            running: None,
            asked: None,
            failures: 0,
            missed: None,
            wait_until: None,
        }
    }

    /// The keys, unless they are a day old. Past an hour only when a fetch that should have replaced
    /// them failed within the last hour: a provider nobody used for hours is asked before its old
    /// keys are trusted.
    fn usable(&self, now: Instant) -> Option<Arc<KeySet>> {
        let good = self.good.as_ref()?;
        let age = since(good.at, now);
        let failing = self.missed.is_some_and(|at| since(at, now) <= HOUR);
        (age <= HOUR || (failing && age < DAY)).then(|| good.keys.clone())
    }

    /// The end of the fetch that began at `began`; its discovery document was asked at `asked`.
    fn end(&mut self, result: Result<Fetched, FetchError>, began: Instant, asked: Instant) {
        self.running = None;
        match result {
            Ok(fetched) => {
                self.good = Some(Good {
                    keys: Arc::new(fetched.keys),
                    at: began,
                    refresh: refresh_age(),
                });
                self.jwks_uri = Some((fetched.jwks_uri, asked));
                self.failures = 0;
                self.missed = None;
                self.wait_until = None;
            }
            Err(error) => {
                tracing::info!(provider = %self.source.provider, %error, "no keys fetched");
                // The keys may have moved.
                self.jwks_uri = None;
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

/// From 54 to 60 minutes, so that programs started together do not all ask together.
fn refresh_age() -> Duration {
    let (random, _) = Uuid::new_v4().as_u64_pair();
    HOUR - Duration::from_secs(random % 360)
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

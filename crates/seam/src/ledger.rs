//! The ledger of the quotas (#145): what each organization and each project holds, summed in the
//! controller program's memory from the stored records. It counts; nothing is refused by it yet.
//!
//! **An entry changes by the watch alone**, in one task ([`Task`]), which reads all the time what this
//! replica applies, whoever leads. So an organization that was built stays right across a change of
//! lead, and a write whose answer was lost is counted if it was applied and not if it was not.
//!
//! **An answer is as new as the lead's confirmation before it** ([`Store::confirm_leader`]): the task
//! then takes in all that is queued, which holds every change up to it, and sums. A replica that does
//! not lead answers nothing and builds nothing.
//!
//! **An organization is built when it is first asked for**, from this replica's own copy, up to
//! [`BUILDS`] at once, so that one that is slow to read holds up no other. The task keeps what changes
//! in it from before the build's confirmation of the lead; the copy is read after it. The two may
//! overlap: a change at or below the revision of what was read is one that was read.
//!
//! **A watch that was cut** (it lagged, or a snapshot replaced this replica's state) drops everything
//! that was built and every build under way.

mod count;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use torngat_api::Name;
use torngat_store::{Event, Key, Prefix, Store, StoreError, Watch};

pub use count::QuotaUse;
use count::{Counts, Held};

/// The most organizations being built at once. One more waits.
const BUILDS: usize = 4;

/// The most changes kept for one organization while it is built: about 200 bytes each, a key and a few
/// numbers. Over it what was kept is dropped and the build not used; who still waits begins another.
const KEPT: usize = 32_768;

/// How many records a build reads at once.
const PAGE: usize = 128;

/// How long one build may take.
const BUILD_WITHIN: Duration = Duration::from_secs(120);

/// How long one question waits, less than its call's time ([`crate::bounds::CALL_WITHIN`]). A build goes
/// on without it.
const ANSWER_WITHIN: Duration = Duration::from_secs(15);

/// The questions queued for the task.
const ASKED: usize = 256;

/// Where the records that count are, each under `orgs/<org>`.
const KEYSPACES: [&str; 5] = ["compute", "storage", "images", "network", "tenancy"];

/// Of one organization, or of all.
fn prefixes(org: Option<&Name>) -> Result<Vec<Prefix>, StoreError> {
    let under = |keyspace| {
        let segs = ["orgs"].into_iter().chain(org.map(Name::as_str));
        Prefix::new(keyspace, segs).map_err(|e| StoreError::Refused(e.to_string()))
    };
    KEYSPACES.into_iter().map(under).collect()
}

/// What a test makes smaller, and where it holds a build.
#[derive(Clone)]
struct Limits {
    kept: usize,
    page: usize,
    answer_within: Duration,
    /// Called before each page of a build, on its thread.
    #[cfg(test)]
    before_page: Arc<dyn Fn(&Name) + Send + Sync>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            kept: KEPT,
            page: PAGE,
            answer_within: ANSWER_WITHIN,
            #[cfg(test)]
            before_page: Arc::new(|_| ()),
        }
    }
}

/// The ledger of one store, shared by the handles on it. It begins to watch when it is first asked.
pub(crate) struct Ledger {
    task: Mutex<Option<mpsc::Sender<Ask>>>,
    builds: Arc<Semaphore>,
    limits: Limits,
}

impl Default for Ledger {
    fn default() -> Self {
        Self::with(Limits::default())
    }
}

/// Of whom: an organization, or one of its projects.
#[derive(Debug, Clone)]
pub(crate) struct Of {
    pub(crate) org: Name,
    pub(crate) project: Option<Name>,
}

enum Ask {
    /// What `of` holds. `recount`: not by what is built now.
    Use {
        of: Of,
        recount: bool,
        answer: oneshot::Sender<Found>,
    },
    /// Build `org`, unless somebody else began to.
    Build {
        org: Name,
        place: OwnedSemaphorePermit,
        answer: oneshot::Sender<Found>,
    },
    /// The build of this number ended.
    Built {
        org: Name,
        build: u64,
        made: Result<Organization, StoreError>,
    },
}

enum Found {
    Use(QuotaUse),
    Building(watch::Receiver<Build>),
    NotBuilt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Build {
    Runs,
    /// Ask again.
    Ended,
    Failed,
}

impl Ledger {
    fn with(limits: Limits) -> Self {
        Self {
            task: Mutex::default(),
            builds: Arc::new(Semaphore::new(BUILDS)),
            limits,
        }
    }

    /// What `of` holds, as of now or later. `recount`: read again from the records.
    pub(crate) async fn used(
        &self,
        store: &Store,
        of: Of,
        recount: bool,
    ) -> Result<QuotaUse, StoreError> {
        let answer = self.ask(store, of, recount);
        tokio::time::timeout(self.limits.answer_within, answer)
            .await
            .unwrap_or(Err(StoreError::Unavailable))
    }

    async fn ask(&self, store: &Store, of: Of, mut recount: bool) -> Result<QuotaUse, StoreError> {
        loop {
            store.confirm_leader().await?;
            let task = self.task(store)?;
            let ask = |answer| Ask::Use {
                of: of.clone(),
                recount,
                answer,
            };
            let mut found = asked(&task, ask).await?;
            recount = false;
            if matches!(found, Found::NotBuilt) {
                let place = self.builds.clone().acquire_owned().await;
                let place = place.map_err(|_| StoreError::Unavailable)?;
                let org = of.org.clone();
                found = asked(&task, |answer| Ask::Build { org, place, answer }).await?;
            }
            match found {
                // Of a build that another one asked for and that ended since: the lead was confirmed
                // before this question all the same.
                Found::Use(used) => return Ok(used),
                Found::NotBuilt => {}
                Found::Building(mut build) => {
                    let ended = build.wait_for(|b| *b != Build::Runs).await;
                    if ended.is_ok_and(|b| *b == Build::Failed) {
                        return Err(StoreError::Unavailable);
                    }
                }
            }
        }
    }

    /// The task, begun if there is none or if it ended. It ends with the store and with this ledger.
    fn task(&self, store: &Store) -> Result<mpsc::Sender<Ask>, StoreError> {
        let mut task = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(asks) = task.as_ref().filter(|asks| !asks.is_closed()) {
            return Ok(asks.clone());
        }
        let watch = store.watch_any(prefixes(None)?);
        let (asks, asked) = mpsc::channel(ASKED);
        let own = Task {
            store: store.clone(),
            asks: asks.downgrade(),
            organizations: HashMap::new(),
            builds: 0,
            limits: self.limits.clone(),
        };
        tokio::spawn(own.run(watch, asked));
        *task = Some(asks.clone());
        Ok(asks)
    }
}

/// The task's answer to `ask`; [`StoreError::Unavailable`] if it ended.
async fn asked(
    task: &mpsc::Sender<Ask>,
    ask: impl FnOnce(oneshot::Sender<Found>) -> Ask,
) -> Result<Found, StoreError> {
    let (answer, answered) = oneshot::channel();
    let sent = task.send(ask(answer)).await;
    sent.map_err(|_| StoreError::Unavailable)?;
    answered.await.map_err(|_| StoreError::Unavailable)
}

/// What one record counts, as of `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    revision: u64,
    counts: Counts,
}

/// What a record is at `revision`; `counts`: none for one that is gone.
#[derive(Debug)]
struct Change {
    key: Key,
    project: Option<Name>,
    revision: u64,
    counts: Option<Counts>,
}

/// An organization's records and what they sum to, by project (`None`: what is in none of them).
#[derive(Debug, Default, PartialEq, Eq)]
struct Organization {
    entries: BTreeMap<Key, Entry>,
    projects: BTreeMap<Option<Name>, Held>,
}

impl Organization {
    /// Takes in a change, unless what is here is as new. What is gone leaves nothing: the changes of
    /// one key come in their order.
    fn take(&mut self, change: Change) {
        let Change {
            key,
            project,
            revision,
            counts,
        } = change;
        let old = self.entries.get(&key);
        if old.is_some_and(|old| old.revision >= revision) {
            return;
        }
        if let Some(Counts::Unreadable(_)) = counts
            && !old.is_some_and(|old| matches!(old.counts, Counts::Unreadable(_)))
        {
            tracing::error!(key = %key.as_str(), "a record cannot be read: a quota counts one, its size not known");
        }
        let held = self.projects.entry(project.clone()).or_default();
        if let Some(counts) = &counts {
            held.add(counts);
        }
        let old = match counts {
            Some(counts) => self.entries.insert(key, Entry { revision, counts }),
            None => self.entries.remove(&key),
        };
        if let Some(old) = old {
            held.take(&old.counts);
        }
        if held.is_empty() {
            self.projects.remove(&project);
        }
    }

    fn used(&self, project: Option<&Name>) -> QuotaUse {
        match project {
            None => count::sum(self.projects.values()),
            Some(_) => count::sum(self.projects.get(&project.cloned())),
        }
    }
}

enum State {
    Built(Organization),
    Building {
        build: u64,
        ends: watch::Sender<Build>,
        /// What changed since before the build's confirmation of the lead.
        kept: Vec<Change>,
    },
}

/// The one that reads the watch and holds what is built.
struct Task {
    store: Store,
    /// For the ends of the builds. Weak: the task ends with its ledger.
    asks: mpsc::WeakSender<Ask>,
    /// Those that are built or being built; a change of another one is not looked at.
    organizations: HashMap<Name, State>,
    /// The number of the last build.
    builds: u64,
    limits: Limits,
}

impl Task {
    async fn run(mut self, mut watch: Watch, mut asked: mpsc::Receiver<Ask>) {
        loop {
            tokio::select! {
                group = watch.next_group() => {
                    if self.changed(group).is_break() {
                        return;
                    }
                }
                ask = asked.recv() => {
                    let Some(ask) = ask else { return };
                    // All that the lead's confirmation before the question covers is queued.
                    while let Some(group) = watch.try_next_group() {
                        if self.changed(group).is_break() {
                            return;
                        }
                    }
                    self.answer(ask);
                }
            }
        }
    }

    /// Takes in one group of the watch. Breaks once there is nothing more to watch.
    fn changed(&mut self, group: Result<Vec<Event>, StoreError>) -> ControlFlow<()> {
        match group {
            Ok(group) => group.into_iter().for_each(|event| self.record(event)),
            Err(StoreError::WatchLagged) => {
                tracing::warn!("not every change was seen: what the quotas count is read again");
                for (_, state) in self.organizations.drain() {
                    if let State::Building { ends, .. } = state {
                        ends.send_replace(Build::Ended);
                    }
                }
            }
            // The store stops.
            Err(_) => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }

    fn record(&mut self, event: Event) {
        let Some((kind, org, project)) = count::place(&event.key) else {
            return;
        };
        let Some(state) = self.organizations.get_mut(&org) else {
            return;
        };
        let value = event.value.as_deref();
        let change = Change {
            counts: value.map(|v| count::counts(kind, &event.key, v)),
            key: event.key,
            project,
            revision: event.revision,
        };
        match state {
            State::Built(organization) => organization.take(change),
            State::Building { kept, .. } if kept.len() < self.limits.kept => kept.push(change),
            State::Building { ends, .. } => {
                tracing::warn!(%org, "too much changed while a quota's use was read: it is read again");
                ends.send_replace(Build::Ended);
                self.organizations.remove(&org);
            }
        }
    }

    fn answer(&mut self, ask: Ask) {
        match ask {
            Ask::Use {
                of,
                recount,
                answer,
            } => {
                if recount && matches!(self.organizations.get(&of.org), Some(State::Built(_))) {
                    self.organizations.remove(&of.org);
                }
                let _ = answer.send(self.found(&of));
            }
            Ask::Build { org, place, answer } => {
                if !self.organizations.contains_key(&org) {
                    self.build(org.clone(), place);
                }
                let _ = answer.send(self.found(&Of { org, project: None }));
            }
            Ask::Built { org, build, made } => self.built(org, build, made),
        }
    }

    fn found(&self, of: &Of) -> Found {
        match self.organizations.get(&of.org) {
            None => Found::NotBuilt,
            Some(State::Built(organization)) => Found::Use(organization.used(of.project.as_ref())),
            Some(State::Building { ends, .. }) => Found::Building(ends.subscribe()),
        }
    }

    /// Begins to build `org`, whose changes are kept from here on.
    fn build(&mut self, org: Name, place: OwnedSemaphorePermit) {
        self.builds += 1;
        let build = self.builds;
        let state = State::Building {
            build,
            ends: watch::Sender::new(Build::Runs),
            kept: Vec::new(),
        };
        self.organizations.insert(org.clone(), state);
        let (store, limits, asks) = (self.store.clone(), self.limits.clone(), self.asks.clone());
        tokio::spawn(async move {
            let made = read(&store, &org, limits).await;
            drop(place);
            if let Some(asks) = asks.upgrade() {
                let _ = asks.send(Ask::Built { org, build, made }).await;
            }
        });
    }

    fn built(&mut self, org: Name, number: u64, made: Result<Organization, StoreError>) {
        // Not one that was given up, for which another may have begun.
        let Some(State::Building { build, ends, kept }) = self.organizations.get_mut(&org) else {
            return;
        };
        if *build != number {
            return;
        }
        let (ends, kept) = (ends.clone(), std::mem::take(kept));
        match made {
            Ok(mut organization) => {
                kept.into_iter().for_each(|c| organization.take(c));
                self.organizations.insert(org, State::Built(organization));
                ends.send_replace(Build::Ended);
            }
            Err(e) => {
                tracing::error!(%org, error = %e, "what an organization holds could not be read for its quota");
                self.organizations.remove(&org);
                ends.send_replace(Build::Failed);
            }
        }
    }
}

/// Reads and counts all of `org`'s records from this replica's copy, once the copy holds everything up to
/// the lead's confirmation.
async fn read(store: &Store, org: &Name, limits: Limits) -> Result<Organization, StoreError> {
    let index = store.confirm_leader_index().await?;
    let (store, org) = (store.clone(), org.clone());
    let read = tokio::task::spawn_blocking(move || read_copy(&store, &org, index, &limits));
    // An error here: it panicked, or the program stops.
    read.await.unwrap_or(Err(StoreError::Unavailable))
}

/// Reads the copy; [`StoreError::Unavailable`] for one that does not hold everything up to `index`.
fn read_copy(
    store: &Store,
    org: &Name,
    index: u64,
    limits: &Limits,
) -> Result<Organization, StoreError> {
    let until = Instant::now() + BUILD_WITHIN;
    let mut organization = Organization::default();
    for prefix in prefixes(Some(org))? {
        let mut after: Option<Key> = None;
        loop {
            #[cfg(test)]
            (limits.before_page)(org);
            let page = store.local_list(&prefix, after.as_ref(), limits.page)?;
            if page.applied_index() < Some(index) || Instant::now() > until {
                return Err(StoreError::Unavailable);
            }
            let rows = page.into_stale_rows();
            let more = rows.len() == limits.page;
            after = rows.last().map(|(key, _)| key.clone());
            for (key, stored) in rows {
                if let Some((kind, _, project)) = count::place(&key) {
                    organization.take(Change {
                        counts: Some(count::counts(kind, &key, &stored.value)),
                        key,
                        project,
                        revision: stored.revision,
                    });
                }
            }
            if !more {
                break;
            }
        }
    }
    Ok(organization)
}

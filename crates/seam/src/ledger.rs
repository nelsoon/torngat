//! The ledger of the quotas (#145): what each organization and each project holds, summed in the
//! controller program's memory from the stored records.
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
//! overlap: a change at or below the revision of what was read is one that was read. It leaves the
//! memory when the organization itself is deleted.
//!
//! **A recount** is a build beside what is built, which goes on changing and answering until the new one
//! takes its place; if the two differ, the log says so.
//!
//! **A watch that was cut** (it lagged, or a snapshot replaced this replica's state) drops everything
//! that was built and every build under way. A change that does not fit the sums drops those of its
//! organization.

mod count;
mod places;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use torngat_api::Name;
use torngat_api::quota::QuotaLimits;
use torngat_store::{Event, Key, LeadToken, Prefix, Store, StoreError, Watch};

pub use count::QuotaUse;
use count::{Counts, Held, Kind};
pub(crate) use places::Adds;
use places::{Admitted, Ends, Places};

use crate::quotas;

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

/// The most questions of the customers' API at once.
pub(crate) const CUSTOMERS: usize = 8;

/// The questions queued for the task.
const ASKED: usize = 256;

/// Where the records that count are, and the limits: each keyspace, and what comes before the
/// organization's name.
const KEYSPACES: [(&str, &str); 7] = [
    ("compute", "orgs"),
    ("storage", "orgs"),
    ("images", "orgs"),
    ("network", "orgs"),
    ("tenancy", "orgs"),
    ("quotas", "orgs"),
    ("quotas", "projects"),
];

fn prefix(keyspace: &str, segments: &[&str]) -> Result<Prefix, StoreError> {
    let prefix = Prefix::new(keyspace, segments.iter().copied());
    prefix.map_err(|e| StoreError::Refused(e.to_string()))
}

/// What the task watches: the records that count, the limits, and the organizations' own.
fn watched() -> Result<Vec<Prefix>, StoreError> {
    let count = KEYSPACES.into_iter().map(|(k, first)| prefix(k, &[first]));
    let own = prefix("tenancy", &["organizations"]);
    count.chain([own, defaults()]).collect()
}

/// Of the limits' defaults: one key.
fn defaults() -> Result<Prefix, StoreError> {
    prefix("platform", &["settings", "quotas"])
}

#[cfg(any(test, feature = "test-util"))]
pub(crate) type BeforePage = Arc<dyn Fn(&Name) + Send + Sync>;

/// What a test makes smaller, and where it holds a build.
#[derive(Clone)]
struct Limits {
    builds: usize,
    kept: usize,
    page: usize,
    answer_within: Duration,
    /// Called before each page of a build, on its thread.
    #[cfg(any(test, feature = "test-util"))]
    before_page: BeforePage,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            builds: BUILDS,
            kept: KEPT,
            page: PAGE,
            answer_within: ANSWER_WITHIN,
            #[cfg(any(test, feature = "test-util"))]
            before_page: Arc::new(|_| ()),
        }
    }
}

/// The ledger of one store, shared by the handles on it. It begins to watch when it is first asked.
pub(crate) struct Ledger {
    task: Mutex<Option<mpsc::Sender<Ask>>>,
    /// Held by each question of the customers' API.
    customers: Semaphore,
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

/// What an organization or a project holds, and the limits of the organization, all as of one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quota {
    pub used: QuotaUse,
    /// Those of its own. Empty when they cannot be read.
    pub limits: QuotaLimits,
    /// What each is held to; one that is left out cannot be read.
    pub in_force: QuotaLimits,
}

/// How [`crate::Seam::quota_use`] asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaAsk {
    /// Waits for an organization that is not counted yet.
    Wait,
    /// Does not: that one's count is begun, and the answer is [`StoreError::Unavailable`].
    AtOnce,
    /// Reads all the records again, whatever was counted before, and waits for it.
    Recount,
}

enum Ask {
    /// What `of` holds. `recount`: by a build that ends after this.
    Use {
        of: Of,
        recount: bool,
        answer: oneshot::Sender<Found>,
    },
    /// A place for a write that adds `adds`, in the lead `lead`.
    Admit {
        lead: LeadToken,
        adds: Adds,
        answer: oneshot::Sender<Admitted>,
    },
    /// The build of this number has its place. `keeps` is answered once its organization's changes are
    /// kept, and dropped if it was given up.
    Begins {
        org: Name,
        number: u64,
        keeps: oneshot::Sender<()>,
    },
    /// The build of this number ended.
    Built {
        org: Name,
        number: u64,
        made: Result<Organization, StoreError>,
    },
}

enum Found {
    Quota(Box<Quota>),
    /// Closed while it is [`Goes::On`]: the build was given up. Ask again.
    Building(watch::Receiver<Goes>),
}

/// How a build goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Goes {
    On,
    Counted,
    Failed,
}

impl Ledger {
    /// One that calls `before_page` before each page of a count, on the thread that reads.
    #[cfg(feature = "test-util")]
    pub(crate) fn held(before_page: BeforePage) -> Self {
        Self::with(Limits {
            before_page,
            ..Limits::default()
        })
    }

    fn with(limits: Limits) -> Self {
        Self {
            task: Mutex::default(),
            customers: Semaphore::new(CUSTOMERS),
            limits,
        }
    }

    /// The quota of `of`, as of now or later.
    pub(crate) async fn quota(
        &self,
        store: &Store,
        of: Of,
        how: QuotaAsk,
    ) -> Result<Quota, StoreError> {
        let answer = self.ask(store, of, how);
        tokio::time::timeout(self.limits.answer_within, answer)
            .await
            .unwrap_or(Err(StoreError::Unavailable))
    }

    /// The same for the customers' API, which waits for no count and has [`CUSTOMERS`] questions at once.
    ///
    /// Only an organization whose record this replica has is counted for it, so that names made up neither
    /// stay here nor keep others from being counted. Of any other the answer is that it is not known now: it
    /// may have been made a moment ago.
    pub(crate) async fn customers_quota(&self, store: &Store, of: Of) -> Result<Quota, StoreError> {
        let one = self.customers.try_acquire();
        let _one = one.map_err(|_| StoreError::Unavailable)?;
        // One key.
        let own = prefix("tenancy", &["organizations", of.org.as_str()])?;
        let read = tokio::task::spawn_blocking({
            let store = store.clone();
            move || store.local_list(&own, None, 1)
        });
        // An error of the join: it panicked, or the program stops.
        let read = read.await.unwrap_or(Err(StoreError::Unavailable))?;
        if read.into_stale_rows().is_empty() {
            // Of the leader alone: another replica says that it does not lead.
            store.confirm_leader().await?;
            return Err(StoreError::Unavailable);
        }
        self.quota(store, of, QuotaAsk::AtOnce).await
    }

    async fn ask(&self, store: &Store, of: Of, how: QuotaAsk) -> Result<Quota, StoreError> {
        let mut recount = how == QuotaAsk::Recount;
        loop {
            store.confirm_leader().await?;
            let (answer, answered) = oneshot::channel();
            let ask = Ask::Use {
                of: of.clone(),
                recount,
                answer,
            };
            let sent = self.task(store)?.send(ask).await;
            sent.map_err(|_| StoreError::Unavailable)?;
            let mut build = match answered.await.map_err(|_| StoreError::Unavailable)? {
                Found::Quota(quota) => return Ok(*quota),
                Found::Building(_) if how == QuotaAsk::AtOnce => {
                    return Err(StoreError::Unavailable);
                }
                Found::Building(build) => build,
            };
            match build.wait_for(|goes| *goes != Goes::On).await.as_deref() {
                Ok(Goes::Failed) => return Err(StoreError::Unavailable),
                Ok(_) => recount = false,
                Err(_) => {}
            }
        }
    }

    /// The task, begun if there is none or if it ended. It ends with the store and with this ledger.
    fn task(&self, store: &Store) -> Result<mpsc::Sender<Ask>, StoreError> {
        let mut task = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(asks) = task.as_ref().filter(|asks| !asks.is_closed()) {
            return Ok(asks.clone());
        }
        let watch = store.watch_any(watched()?);
        let (asks, asked) = mpsc::channel(ASKED);
        let (ends, ended) = mpsc::unbounded_channel();
        let own = Task {
            write_places: Places::new(ends),
            store: store.clone(),
            asks: asks.downgrade(),
            organizations: HashMap::new(),
            builds: 0,
            places: Arc::new(Semaphore::new(self.limits.builds)),
            limits: self.limits.clone(),
        };
        tokio::spawn(own.run(watch, asked, ended));
        *task = Some(asks.clone());
        Ok(asks)
    }
}

/// What one record counts, as of `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    revision: u64,
    counts: Counts,
}

/// What a record is at `revision`; `counts`: none for one that is gone.
#[derive(Debug, Clone)]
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
    /// one key come in their order. `None` for a change that does not fit the sums: they are wrong, and
    /// must not be used any more.
    fn take(&mut self, change: Change) -> Option<()> {
        let Change {
            key,
            project,
            revision,
            counts,
        } = change;
        let old = self.entries.get(&key);
        if old.is_some_and(|old| old.revision >= revision) {
            return Some(());
        }
        if let Some(Counts::Unreadable(_)) = counts
            && !old.is_some_and(|old| matches!(old.counts, Counts::Unreadable(_)))
        {
            tracing::error!(key = %key.as_str(), "a record cannot be read: a quota counts one, its size not known");
        }
        let held = self.projects.entry(project.clone()).or_default();
        if let Some(counts) = &counts {
            held.add(counts)?;
        }
        let old = match counts {
            Some(counts) => self.entries.insert(key, Entry { revision, counts }),
            None => self.entries.remove(&key),
        };
        if let Some(old) = old {
            held.take(&old.counts)?;
        }
        if held.is_empty() {
            self.projects.remove(&project);
        }
        Some(())
    }

    /// The quota of `of`, whose organization this is.
    fn quota(&self, of: &Of) -> Quota {
        let own = self.set_at(quotas::org_key(&of.org)).flatten();
        Quota {
            used: self.used(of.project.as_ref()),
            limits: own.map(|set| set.limits).unwrap_or_default(),
            in_force: QuotaLimits::new(|name| self.organization_limit(&of.org, name)),
        }
    }

    fn used(&self, project: Option<&Name>) -> QuotaUse {
        match project {
            None => count::sum(self.projects.values()),
            Some(_) => count::sum(self.projects.get(&project.cloned())),
        }
    }
}

/// What the task has of an organization: at least one of the two.
#[derive(Default)]
struct Known {
    built: Option<Organization>,
    /// Beside `built`: a recount.
    build: Option<Building>,
}

/// A build under way. It is given up by dropping it, which closes `goes`: who waits asks again, and who
/// reads stops.
struct Building {
    number: u64,
    goes: watch::Sender<Goes>,
    /// What changed since before the build's confirmation of the lead. `None`: it waits for its place.
    kept: Option<Vec<Change>>,
}

/// The one that reads the watch and holds what is built.
struct Task {
    store: Store,
    /// For the ends of the builds. Weak: the task ends with its ledger.
    asks: mpsc::WeakSender<Ask>,
    /// Those that are built or being built; a change of another one is not looked at.
    organizations: HashMap<Name, Known>,
    /// The number of the last build.
    builds: u64,
    /// Held by each build that reads, until it has seen that it was given up.
    places: Arc<Semaphore>,
    /// Of the writes on their way.
    write_places: Places,
    limits: Limits,
}

impl Task {
    async fn run(
        mut self,
        mut watch: Watch,
        mut asked: mpsc::Receiver<Ask>,
        mut ended: mpsc::UnboundedReceiver<Ends>,
    ) {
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
                    if self.drain(&mut watch).is_break() {
                        return;
                    }
                    self.answer(ask);
                }
                Some(ends) = ended.recv() => {
                    // What the write changed was queued before its answer.
                    if self.drain(&mut watch).is_break() {
                        return;
                    }
                    self.write_places.end(ends, &self.store);
                }
            }
        }
    }

    /// Takes in all that is queued.
    fn drain(&mut self, watch: &mut Watch) -> ControlFlow<()> {
        while let Some(group) = watch.try_next_group() {
            self.changed(group)?;
        }
        ControlFlow::Continue(())
    }

    /// Takes in one group of the watch. Breaks once there is nothing more to watch.
    fn changed(&mut self, group: Result<Vec<Event>, StoreError>) -> ControlFlow<()> {
        match group {
            Ok(group) => group.into_iter().for_each(|event| self.record(event)),
            Err(StoreError::WatchLagged) => {
                tracing::warn!("not every change was seen: what the quotas count is read again");
                self.organizations.clear();
            }
            // The store stops.
            Err(_) => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }

    fn record(&mut self, event: Event) {
        if let Some(org) = count::organization(&event.key) {
            if event.value.is_none() {
                self.organizations.remove(&org);
            }
            return;
        }
        let value = event.value.as_deref();
        let change = |kind, project| Change {
            counts: value.map(|v| count::counts(kind, &event.key, v)),
            key: event.key.clone(),
            project,
            revision: event.revision,
        };
        if event.key.as_str() == quotas::DEFAULTS {
            // Each organization has its own copy of them, as its build read them.
            let change = change(Kind::Limits, None);
            let known: Vec<Name> = self.organizations.keys().cloned().collect();
            for org in known {
                self.change(org, change.clone());
            }
            return;
        }
        let Some((kind, org, project)) = count::place(&event.key) else {
            return;
        };
        if self.organizations.contains_key(&org) {
            self.change(org, change(kind, project));
        }
    }

    /// Takes in a change of `org`, in what is built and beside what is being built.
    fn change(&mut self, org: Name, change: Change) {
        let Some(known) = self.organizations.get_mut(&org) else {
            return;
        };
        if let Some(kept) = known.build.as_mut().and_then(|b| b.kept.as_mut()) {
            if kept.len() < self.limits.kept {
                kept.push(change.clone());
            } else {
                tracing::warn!(%org, "too much changed while a quota's use was read: it is read again");
                known.build = None;
            }
        }
        if let Some(built) = &mut known.built
            && built.take(change).is_none()
        {
            self.does_not_fit(&org);
        }
        self.leave_if_empty(&org);
    }

    /// Drops what is built of `org`: its sums are wrong.
    fn does_not_fit(&mut self, org: &Name) {
        tracing::error!(%org, "a change does not fit what a quota counted: it is counted again");
        if let Some(known) = self.organizations.get_mut(org) {
            known.built = None;
        }
    }

    /// Drops the entry of `org` once nothing is in it.
    fn leave_if_empty(&mut self, org: &Name) {
        let known = self.organizations.get(org);
        if known.is_some_and(|k| k.built.is_none() && k.build.is_none()) {
            self.organizations.remove(org);
        }
    }

    fn answer(&mut self, ask: Ask) {
        match ask {
            Ask::Use {
                of,
                recount,
                answer,
            } => {
                let _ = answer.send(self.found(of, recount));
            }
            Ask::Admit { lead, adds, answer } => {
                let _ = answer.send(self.admit(lead, adds));
            }
            Ask::Begins { org, number, keeps } => {
                if let Some(build) = self.build_of(&org, number) {
                    build.kept = Some(Vec::new());
                    let _ = keeps.send(());
                }
            }
            Ask::Built { org, number, made } => self.built(org, number, made),
        }
    }

    /// What `of` holds, or the build to wait for, begun if there is none.
    fn found(&mut self, of: Of, recount: bool) -> Found {
        let known = self.organizations.get(&of.org);
        match known.and_then(|k| k.built.as_ref()) {
            Some(built) if !recount => return Found::Quota(Box::new(built.quota(&of))),
            _ => {}
        }
        Found::Building(self.build_for(&of.org))
    }

    /// The build of `org` to wait for, begun if there is none.
    fn build_for(&mut self, org: &Name) -> watch::Receiver<Goes> {
        let known = self.organizations.get(org);
        match known.and_then(|k| k.build.as_ref()) {
            Some(build) => build.goes.subscribe(),
            None => self.build(org.clone()),
        }
    }

    /// Begins to build `org`, which reads once there is a place.
    fn build(&mut self, org: Name) -> watch::Receiver<Goes> {
        self.builds += 1;
        let number = self.builds;
        let (goes, going) = watch::channel(Goes::On);
        self.organizations.entry(org.clone()).or_default().build = Some(Building {
            number,
            goes,
            kept: None,
        });
        let (store, limits, asks) = (self.store.clone(), self.limits.clone(), self.asks.clone());
        let (places, given_up) = (self.places.clone(), going.clone());
        tokio::spawn(async move {
            let _place = places.acquire().await.ok()?;
            let (keeps, kept) = oneshot::channel();
            let begins = Ask::Begins {
                org: org.clone(),
                number,
                keeps,
            };
            asks.upgrade()?.send(begins).await.ok()?;
            kept.await.ok()?;
            let made = read(&store, &org, given_up, limits).await;
            let built = Ask::Built { org, number, made };
            asks.upgrade()?.send(built).await.ok()
        });
        going
    }

    /// The build of `org` under way, if it is the one of this number and not one that was given up.
    fn build_of(&mut self, org: &Name, number: u64) -> Option<&mut Building> {
        let build = self.organizations.get_mut(org)?.build.as_mut();
        build.filter(|b| b.number == number)
    }

    fn built(&mut self, org: Name, number: u64, made: Result<Organization, StoreError>) {
        if self.build_of(&org, number).is_none() {
            return;
        }
        let known = self.organizations.entry(org.clone()).or_default();
        let Some(Building { goes, kept, .. }) = known.build.take() else {
            return;
        };
        let made = made.and_then(|mut organization| {
            let mut kept = kept.into_iter().flatten();
            let fits = kept.try_for_each(|change| organization.take(change));
            fits.map(|()| organization).ok_or_else(does_not_fit)
        });
        match made {
            Ok(organization) => {
                if known.built.as_ref().is_some_and(|b| *b != organization) {
                    tracing::error!(%org, "what a quota counted was wrong: a count of all the records differs");
                }
                known.built = Some(organization);
                goes.send_replace(Goes::Counted);
            }
            Err(e) => {
                tracing::error!(%org, error = %e, "what an organization holds could not be read for its quota");
                goes.send_replace(Goes::Failed);
                self.leave_if_empty(&org);
            }
        }
    }
}

fn does_not_fit() -> StoreError {
    StoreError::Refused("its records do not add up".into())
}

/// Reads and counts all of `org`'s records from this replica's copy, once the copy holds everything up to
/// the lead's confirmation.
async fn read(
    store: &Store,
    org: &Name,
    given_up: watch::Receiver<Goes>,
    limits: Limits,
) -> Result<Organization, StoreError> {
    let index = store.confirm_leader_index().await?;
    let read = tokio::task::spawn_blocking({
        let (store, org) = (store.clone(), org.clone());
        move || read_copy(&store, &org, index, &given_up, &limits)
    });
    // An error of the join: it panicked, or the program stops.
    let made = read.await.unwrap_or(Err(StoreError::Unavailable))?;
    // The copy shows a change a moment before the watch has it. After this the watch has all that was
    // read, so a recount is compared with what is built as of the same changes.
    store.confirm_leader().await?;
    Ok(made)
}

/// Reads the copy; [`StoreError::Unavailable`] for one that does not hold everything up to `index`, and,
/// before the next page, once the build is given up.
fn read_copy(
    store: &Store,
    org: &Name,
    index: u64,
    given_up: &watch::Receiver<Goes>,
    limits: &Limits,
) -> Result<Organization, StoreError> {
    let until = Instant::now() + BUILD_WITHIN;
    let mut organization = Organization::default();
    let read = |prefix: &Prefix, after: Option<&Key>, most| {
        let page = store.local_list(prefix, after, most)?;
        if page.applied_index() < Some(index) || Instant::now() > until {
            return Err(StoreError::Unavailable);
        }
        Ok(page.into_stale_rows())
    };
    for (key, stored) in read(&defaults()?, None, 1)? {
        let change = Change {
            counts: Some(count::counts(Kind::Limits, &key, &stored.value)),
            key,
            project: None,
            revision: stored.revision,
        };
        organization.take(change).ok_or_else(does_not_fit)?;
    }
    for (keyspace, first) in KEYSPACES {
        let prefix = prefix(keyspace, &[first, org.as_str()])?;
        let mut after: Option<Key> = None;
        loop {
            #[cfg(any(test, feature = "test-util"))]
            (limits.before_page)(org);
            if given_up.has_changed().is_err() {
                return Err(StoreError::Unavailable);
            }
            let rows = read(&prefix, after.as_ref(), limits.page)?;
            let more = rows.len() == limits.page;
            after = rows.last().map(|(key, _)| key.clone());
            for (key, stored) in rows {
                if let Some((kind, _, project)) = count::place(&key) {
                    let change = Change {
                        counts: Some(count::counts(kind, &key, &stored.value)),
                        key,
                        project,
                        revision: stored.revision,
                    };
                    organization.take(change).ok_or_else(does_not_fit)?;
                }
            }
            if !more {
                break;
            }
        }
    }
    Ok(organization)
}

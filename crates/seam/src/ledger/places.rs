//! The check of a customer's write against the limits, and the places of the writes on their way (#145).
//!
//! **A write that adds holds a place** from before it is sent until the watch has shown what became of it.
//! Until then a key counts as the larger of what is stored and what is held for it, name by name. So what a
//! check sums is never less than what is stored or may yet be, and two writes never pass one limit
//! together. The check and the taking of the place are one message to the ledger's task.
//!
//! **The write is pinned to the lead that its place was taken in** ([`Store::transact_in`]): under another
//! it is refused. So the places of a lead are dropped once a write asks in a later one, whose confirmation
//! covers all that landed before.
//!
//! **A place whose write had no definite answer** stays until a barrier ([`Store::barrier`]) has answered:
//! by then the write was applied here, or never will be.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep};
use torngat_api::Name;
use torngat_api::quota::{QuotaLimit, QuotaName};
use torngat_store::{Key, KeyError, LeadToken, QuotaOver, Store, StoreError, Transaction};

use super::count::{self, Counts, Held, Kind, QuotaUse, Set};
use super::{Ask, Goes, Ledger, Organization, Task};
use crate::quotas;

/// How long a write waits for the places of others, which may leave without having written.
const OTHERS_WITHIN: Duration = Duration::from_secs(1);

/// How often it looks.
const LOOK_AGAIN: Duration = Duration::from_millis(50);

/// The pause before another barrier is asked, after one had no answer.
const BARRIER_AGAIN: Duration = Duration::from_secs(1);

/// How often the log says that the limits cannot be read, while writes are refused for it.
const SAID_AGAIN: Duration = Duration::from_secs(60);

/// A record as a write makes it.
#[derive(Debug, Clone)]
pub(crate) struct Put {
    pub(super) key: Key,
    pub(super) project: Option<Name>,
    pub(super) counts: Counts,
}

/// [`count::place`] of a record that a write can add with: limits count nothing.
fn counted(key: &Key) -> Option<(Kind, Name, Option<Name>)> {
    count::place(key).filter(|(kind, ..)| *kind != Kind::Limits)
}

/// What a write adds to: the records of one organization that it makes, or makes larger.
#[derive(Debug, Clone)]
pub(crate) struct Adds {
    pub(super) org: Name,
    pub(super) puts: Vec<Put>,
}

impl Adds {
    /// Whether a record at `key` is one that a quota counts.
    pub(crate) fn may_come_of(key: &Key) -> bool {
        counted(key).is_some()
    }

    /// Of the writes `puts`, each with what is stored at its key now, if anything. `None` when nothing
    /// is added; an error for a write that adds in two organizations.
    pub(crate) fn of<'a>(
        puts: impl IntoIterator<Item = (&'a Key, &'a [u8], Option<Vec<u8>>)>,
    ) -> Result<Option<Self>, StoreError> {
        let mut adds: Option<Self> = None;
        for (key, value, stored) in puts {
            let Some((kind, org, project)) = counted(key) else {
                continue;
            };
            let counts = count::counts(kind, key, value);
            let was = stored.map(|v| count::counts(kind, key, &v));
            if !counts.adds_to(was.as_ref()) {
                continue;
            }
            let adds = adds.get_or_insert_with(|| Self {
                org: org.clone(),
                puts: Vec::new(),
            });
            if adds.org != org {
                let why = "a write adds to what two organizations hold";
                return Err(StoreError::Refused(why.into()));
            }
            adds.puts.push(Put {
                key: key.clone(),
                project,
                counts,
            });
        }
        Ok(adds)
    }
}

/// A place taken, for one write.
#[derive(Debug)]
pub(crate) struct Place {
    number: u64,
    lead: LeadToken,
    /// The write was sent, and has no definite answer.
    lost: bool,
    ends: mpsc::UnboundedSender<Ends>,
}

impl Place {
    /// Sends the write that it was taken for. Dropped meanwhile, the place counts as one whose write had
    /// no answer.
    pub(crate) async fn send(mut self, store: &Store, txn: Transaction) -> Result<u64, StoreError> {
        self.lost = true;
        let answer = store.transact_in(&self.lead, txn).await;
        self.lost = answer.as_ref().is_err_and(is_unknown);
        answer
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = self.ends.send(Ends::Write {
            number: self.number,
            lost: self.lost,
        });
    }
}

/// Whether a write answered so may have landed, or land yet. All kinds by name: one that is added is
/// decided here.
fn is_unknown(e: &StoreError) -> bool {
    match e {
        StoreError::Unavailable
        | StoreError::Closed
        | StoreError::Raft(_)
        | StoreError::Io(_)
        | StoreError::WatchLagged => true,
        StoreError::ValueTooLarge
        | StoreError::PreconditionFailed { .. }
        | StoreError::ConditionFailed { .. }
        | StoreError::InvalidTransaction(_)
        | StoreError::TransactionTooLarge
        | StoreError::NotLeader { .. }
        | StoreError::Refused(_)
        | StoreError::SetTooLarge(_)
        | StoreError::UidNotIssued
        | StoreError::QuotaExceeded(_)
        | StoreError::QuotaUnreadable { .. }
        | StoreError::QuotaBusy => false,
    }
}

/// What ends places.
#[derive(Debug)]
pub(super) enum Ends {
    Write {
        number: u64,
        /// Its answer is not known.
        lost: bool,
    },
    /// The barrier for these was asked: whether it answered.
    Barrier { of: Vec<u64>, answered: bool },
}

/// A place as the task holds it.
#[derive(Debug)]
struct Taken {
    lead: LeadToken,
    adds: Adds,
    lost: bool,
}

/// The places. Not in what is counted: a watch that was cut, a build that was given up and a recount
/// leave them as they are.
#[derive(Debug)]
pub(super) struct Places {
    taken: BTreeMap<u64, Taken>,
    last: u64,
    /// A barrier is being asked.
    barrier: bool,
    ends: mpsc::UnboundedSender<Ends>,
    /// When the log said last that limits cannot be read.
    said: Option<Instant>,
}

/// The answer to a write that asks for a place.
pub(super) enum Admitted {
    Place(Place),
    /// With the places of others it would go over; without them it would not.
    Others,
    /// The organization is not counted yet: ask again once it is.
    Building(watch::Receiver<Goes>),
    Refused(StoreError),
}

impl Places {
    pub(super) fn new(ends: mpsc::UnboundedSender<Ends>) -> Self {
        Self {
            taken: BTreeMap::new(),
            last: 0,
            barrier: false,
            ends,
            said: None,
        }
    }

    fn take(&mut self, lead: LeadToken, adds: Adds) -> Place {
        self.last += 1;
        let (number, lost) = (self.last, false);
        self.taken.insert(number, Taken { lead, adds, lost });
        Place {
            number,
            lead,
            lost,
            ends: self.ends.clone(),
        }
    }

    /// What the places in `org` hold.
    fn puts<'a>(&'a self, org: &'a Name) -> impl Iterator<Item = &'a Put> + Clone {
        let of = self.taken.values().filter(move |t| t.adds.org == *org);
        of.flat_map(|t| &t.adds.puts)
    }

    /// Drops the places of the leads before `lead`. `false`: `lead` is itself one of before.
    fn enter(&mut self, lead: LeadToken) -> bool {
        let term = |lead: LeadToken| lead.parts().0;
        if self.taken.values().any(|t| term(t.lead) > term(lead)) {
            return false;
        }
        self.taken.retain(|_, t| t.lead == lead);
        true
    }

    /// Takes in an end. Everything that was applied before it has been taken in.
    pub(super) fn end(&mut self, ends: Ends, store: &Store) {
        match ends {
            Ends::Write {
                number,
                lost: false,
            } => drop(self.taken.remove(&number)),
            Ends::Write { number, lost: true } => {
                if let Some(taken) = self.taken.get_mut(&number) {
                    taken.lost = true;
                }
            }
            Ends::Barrier { of, answered } => {
                self.barrier = false;
                if !answered {
                    // It does not lead: the next write that asks here asks for the barrier too.
                    return;
                }
                self.taken.retain(|number, _| !of.contains(number));
            }
        }
        self.ask_barrier(store);
    }

    /// Asks one barrier for all the places whose writes had no answer, unless one is being asked.
    fn ask_barrier(&mut self, store: &Store) {
        let lost = self.taken.iter().filter(|(_, t)| t.lost);
        let of: Vec<u64> = lost.map(|(number, _)| *number).collect();
        if of.is_empty() || self.barrier {
            return;
        }
        self.barrier = true;
        let (store, ends) = (store.clone(), self.ends.clone());
        tokio::spawn(async move {
            let answered = loop {
                match store.barrier().await {
                    Ok(_) => break true,
                    Err(StoreError::NotLeader { .. } | StoreError::Closed) => break false,
                    Err(e) => {
                        tracing::warn!(error = %e, "a barrier for writes without an answer had none");
                        sleep(BARRIER_AGAIN).await;
                    }
                }
            };
            let _ = ends.send(Ends::Barrier { of, answered });
        });
    }

    /// Says in the log, not more than once in a while, that what is asked in `of` is refused.
    fn say_unreadable(&mut self, of: &str) {
        let now = Instant::now();
        if self.said.is_none_or(|at| now >= at + SAID_AGAIN) {
            self.said = Some(now);
            tracing::error!(%of, "the limits of a quota, or their defaults, cannot be read: what adds to it is refused");
        }
    }
}

/// Whose the limits of `project` are, or without one those of `org`, as [`QuotaOver`] says it: the layer,
/// and which one.
fn whose(org: &Name, project: Option<&Name>) -> (String, String) {
    match project {
        Some(project) => ("project".into(), format!("orgs/{org}/projects/{project}")),
        None => ("organization".into(), format!("orgs/{org}")),
    }
}

/// How a write that adds stands against the limits.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Fits,
    Others,
    /// All that it would pass, the project's first.
    Over(Vec<QuotaOver>),
    /// Whose limits cannot be read ([`whose`]).
    Unreadable {
        layer: String,
        of: String,
    },
}

impl Organization {
    /// What `project` holds, or without one all of it, with each of `puts` stored too, a key at the larger
    /// of what is stored and what is put. `None`: the sums are wrong.
    fn with<'a>(
        &self,
        project: Option<&Name>,
        puts: impl IntoIterator<Item = &'a Put>,
    ) -> Option<QuotaUse> {
        let is_in = |of: &Option<Name>| project.is_none() || of.as_ref() == project;
        type OfKeys<'a> = BTreeMap<&'a Key, Vec<Counts>>;
        let mut projects: BTreeMap<&Option<Name>, OfKeys<'a>> = BTreeMap::new();
        for put in puts.into_iter().filter(|put| is_in(&put.project)) {
            let keys = projects.entry(&put.project).or_default();
            let counts = keys.entry(&put.key).or_insert_with(|| {
                let stored = self.entries.get(&put.key);
                stored.map(|e| e.counts.clone()).into_iter().collect()
            });
            // Two objects of one name, the one before and the one after it: both, as either may be there.
            let mut same = counts.iter_mut();
            match same.find_map(|c| Some((c.larger(&put.counts)?, c))) {
                Some((larger, c)) => *c = larger,
                None => counts.push(put.counts.clone()),
            }
        }
        let mut changed: HashMap<&Option<Name>, Held> = HashMap::new();
        for (project, keys) in &projects {
            let counts = keys.values().flatten();
            let boots = counts.filter_map(Counts::boots);
            let held = self.projects.get(*project);
            let mut held = held.map_or_else(Held::default, |h| h.with_boots_of(boots));
            for (key, counts) in keys {
                if let Some(stored) = self.entries.get(*key) {
                    held.take(&stored.counts)?;
                }
                counts.iter().try_for_each(|c| held.add(c))?;
            }
            changed.insert(*project, held);
        }
        let others = self.projects.iter().filter(|(p, _)| is_in(p));
        let others = others.filter_map(|(p, held)| (!changed.contains_key(p)).then_some(held));
        Some(count::sum(others.chain(changed.values())))
    }

    /// The limits at `key`: `None` that are not there, `Some(None)` that cannot be read.
    pub(super) fn set_at(&self, key: Result<Key, KeyError>) -> Option<Option<&Set>> {
        let Ok(key) = key else { return Some(None) };
        Some(match &self.entries.get(&key)?.counts {
            Counts::Limits(set) => set.as_deref(),
            _ => None,
        })
    }

    /// What `name` of `org`, whose this is, is limited to; `None`: the record that decides it cannot be
    /// read.
    pub(super) fn organization_limit(&self, org: &Name, name: QuotaName) -> Option<QuotaLimit> {
        if quotas::is_the_platform_s(org) {
            return Some(QuotaLimit::UNLIMITED);
        }
        let keys = [quotas::org_key(org), quotas::defaults_key()];
        let limits = |key| self.set_at(key).map(|set| set.map(|s| &s.limits));
        quotas::limit(keys.map(limits), name)
    }

    /// The same of `project` alone: unlimited where nobody set any. Limits that name another uid are of a
    /// project that had the name before, and are none; while the project's own cannot be read, they hold.
    fn project_limit(&self, org: &Name, project: &Name, name: QuotaName) -> Option<QuotaLimit> {
        let Some(set) = self.set_at(quotas::project_key(org, project)) else {
            return Some(QuotaLimit::UNLIMITED);
        };
        let set = set?;
        let segments = ["orgs", org.as_str(), "projects", project.as_str()];
        let record = self.entries.get(&Key::new("tenancy", segments).ok()?);
        match record.map(|e| &e.counts) {
            Some(Counts::Project(uid @ Some(_))) if *uid != set.of => Some(QuotaLimit::UNLIMITED),
            _ => Some(set.limits.get(name).unwrap_or(QuotaLimit::UNLIMITED)),
        }
    }

    /// Whether `org`, whose this is, may have `own` beside what it holds and what `others` hold for writes
    /// on their way: by the limits of the project that it is in, and then by the organization's. `None`: the
    /// sums are wrong.
    pub(super) fn verdict<'a>(
        &self,
        org: &Name,
        own: &'a [Put],
        others: impl Iterator<Item = &'a Put> + Clone,
    ) -> Option<Verdict> {
        let projects: BTreeSet<&Name> = own.iter().filter_map(|p| p.project.as_ref()).collect();
        let (mut over, mut waits) = (Vec::new(), false);
        for project in projects.into_iter().map(Some).chain([None]) {
            let (stored, alone) = (self.with(project, [])?, self.with(project, own)?);
            let before = self.with(project, others.clone())?;
            let all = self.with(project, others.clone().chain(own))?;
            for name in QuotaName::ALL {
                let [stored, alone, before, all] =
                    [stored, alone, before, all].map(|u| u.get(name));
                if alone <= stored && all <= before {
                    continue;
                }
                let limit = match project {
                    Some(project) => self.project_limit(org, project, name),
                    None => self.organization_limit(org, name),
                };
                match limit {
                    None => {
                        let (layer, of) = whose(org, project);
                        return Some(Verdict::Unreadable { layer, of });
                    }
                    Some(QuotaLimit::At(limit)) if alone > limit && alone > stored => {
                        let (layer, of) = whose(org, project);
                        over.push(QuotaOver {
                            name: name.as_str().into(),
                            layer,
                            of,
                            limit,
                            asked: alone - stored,
                        });
                    }
                    Some(limit) => waits |= !limit.holds(all),
                }
            }
        }
        Some(match (over.is_empty(), waits) {
            (false, _) => Verdict::Over(over),
            (true, true) => Verdict::Others,
            (true, false) => Verdict::Fits,
        })
    }
}

impl Task {
    /// Checks what a write adds and takes its place, or says why not.
    pub(super) fn admit(&mut self, lead: LeadToken, adds: Adds) -> Admitted {
        if !self.write_places.enter(lead) {
            return Admitted::Refused(StoreError::Unavailable);
        }
        self.write_places.ask_barrier(&self.store);
        let known = self.organizations.get(&adds.org);
        let Some(built) = known.and_then(|k| k.built.as_ref()) else {
            return Admitted::Building(self.build_for(&adds.org));
        };
        let others = self.write_places.puts(&adds.org);
        match built.verdict(&adds.org, &adds.puts, others) {
            Some(Verdict::Fits) => Admitted::Place(self.write_places.take(lead, adds)),
            Some(Verdict::Others) => Admitted::Others,
            Some(Verdict::Over(over)) => Admitted::Refused(StoreError::QuotaExceeded(over)),
            Some(Verdict::Unreadable { layer, of }) => {
                self.write_places.say_unreadable(&of);
                Admitted::Refused(StoreError::QuotaUnreadable { layer, of })
            }
            None => {
                self.does_not_fit(&adds.org);
                Admitted::Building(self.build_for(&adds.org))
            }
        }
    }
}

impl Ledger {
    /// A place for a write that adds `adds`, or why it may not be sent. Nothing was written then.
    pub(crate) async fn admit(&self, store: &Store, adds: Adds) -> Result<Place, StoreError> {
        let place = self.place(store, adds);
        tokio::time::timeout(self.limits.answer_within, place)
            .await
            .unwrap_or(Err(StoreError::Unavailable))
    }

    async fn place(&self, store: &Store, adds: Adds) -> Result<Place, StoreError> {
        // Taken before and after: the confirmation is of this lead, so what the task has taken in holds
        // all that landed in the leads before.
        let lead = store.lead_token()?;
        store.confirm_leader().await?;
        if store.lead_token()? != lead {
            return Err(StoreError::Unavailable);
        }
        let mut others_until = None;
        loop {
            let (answer, answered) = oneshot::channel();
            let ask = Ask::Admit {
                lead,
                adds: adds.clone(),
                answer,
            };
            let sent = self.task(store)?.send(ask).await;
            sent.map_err(|_| StoreError::Unavailable)?;
            match answered.await.map_err(|_| StoreError::Unavailable)? {
                Admitted::Place(place) => return Ok(place),
                Admitted::Refused(e) => return Err(e),
                Admitted::Building(mut build) => {
                    let goes = build.wait_for(|goes| *goes != Goes::On).await;
                    if matches!(goes.as_deref(), Ok(Goes::Failed)) {
                        return Err(StoreError::Unavailable);
                    }
                }
                Admitted::Others => {
                    let now = Instant::now();
                    if now >= *others_until.get_or_insert(now + OTHERS_WITHIN) {
                        return Err(StoreError::QuotaBusy);
                    }
                    sleep(LOOK_AGAIN).await;
                }
            }
        }
    }
}

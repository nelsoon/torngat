//! The program that checks and runs customers' formulas (`formulas/`), as this API asks it: one of its
//! units for custom constraints (#561), another for the conditions of role bindings and deny rules (#559).
//!
//! Each takes few requests at once, of all organizations together ([`CONNECTIONS`]). So one
//! organization has at most [`PER_ORGANIZATION`] with it ([`Formulas::turn`],
//! [`Formulas::conditions`]): one whose formulas take long leaves places for the others.
//!
//! What a decision that needs the answers to conditions passes, in this order; another has the first
//! alone:
//! 1. One of the places of all users' reads ([`crate::load::SETS`]). It is given back when the next is
//!    there, so that none that waits for the program has one.
//! 2. A place to wait ([`Formulas::waits`]): [`WAITING`] for all organizations, [`WAITING_OF_ONE`] of
//!    them for one, and [`WAITING_OF_PROJECTS`] of those for decisions that conditions on its projects
//!    and folders are asked for. Nobody waits for it: with none free the program is not asked, and the
//!    condition has no answer. It is held as long as what was read is.
//! 3. For each request a turn of its organization, [`PER_ORGANIZATION`] and [`OF_PROJECTS`] of them,
//!    held until the program has answered.
//! 4. One of the [`CONNECTIONS`].
//!
//! 3 and 4 are waited for, until the decision's time is over ([`DECIDED_WITHIN`]): what has not been
//! sent by then is not.
//!
//! The check of a condition that is to be saved ([`Formulas::check_condition`]) passes 3, as one on a
//! project, and 4.

use std::collections::{BTreeMap, HashMap};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use torngat_api::Name;
use torngat_formula_client::{
    ANSWER_WITHIN, Answered, CONNECTIONS, CallError, CheckedCondition, Down, Evaluated,
    Formulas as Client,
};

use crate::ApiError;
use crate::conditions::Unanswered;

/// Requests of one organization at once with the unit for limits, and with that for conditions.
const PER_ORGANIZATION: usize = 2;
/// Those of them for conditions on its projects and folders, which whoever administers one can make
/// slow: one is left for the conditions of the organization itself.
const OF_PROJECTS: usize = 1;
const _: () = assert!(OF_PROJECTS < PER_ORGANIZATION && PER_ORGANIZATION < CONNECTIONS);

/// Decisions that wait for the program at once in one program, both listeners together. What each has
/// read counts for as long as it does: together they hold at most this many times
/// [`torngat_store::MAX_SET_BYTES`], as stored, beside those that read.
const WAITING: usize = 64;
/// Those of them of one organization.
pub(crate) const WAITING_OF_ONE: usize = 16;
/// Those of one organization that ask for conditions on its projects and folders: the rest is for those
/// that ask for its own alone, as with [`OF_PROJECTS`].
const WAITING_OF_PROJECTS: usize = 12;
const _: () = assert!(WAITING_OF_PROJECTS < WAITING_OF_ONE && WAITING_OF_ONE < WAITING);

/// How long the conditions of one decision may take in all: the turns, the connections and what is
/// asked again. The program gives a request 200 ms; the first run of the most that can be stored in one
/// takes about 160 ms on a workstation, the next about 15.
pub(crate) const DECIDED_WITHIN: Duration = Duration::from_millis(500);

/// The program, shared by the clones of a state; none for a side of the API that cannot reach it.
#[derive(Debug, Clone, Default)]
pub struct Formulas(Option<Arc<Program>>);

#[derive(Debug)]
struct Program {
    limits: Client,
    conditions: Client,
    of_limits: Turns,
    of_conditions: Turns,
    /// Taken before one [`Program::of_conditions`].
    of_projects: Turns,
    waiting: Arc<Semaphore>,
    /// Taken before one of [`Program::waiting`].
    waiting_of_one: Turns,
    /// Taken before one of [`Program::waiting_of_one`].
    waiting_of_projects: Turns,
    decided_within: Duration,
    /// How long a formula to be saved or tried waits for its turn.
    turn_within: Duration,
}

/// The turns of each organization that has one or waits for one.
#[derive(Debug, Default)]
struct Turns(Mutex<HashMap<Name, Arc<Semaphore>>>);

impl Turns {
    /// The `most` turns of `org`.
    fn all_of(&self, org: &Name, most: usize) -> Arc<Semaphore> {
        let mut turns = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // Whoever has a turn or waits for one holds the semaphore.
        turns.retain(|_, of| Arc::strong_count(of) > 1);
        let new = || Arc::new(Semaphore::new(most));
        turns.entry(org.clone()).or_insert_with(new).clone()
    }

    /// One of the `most` turns of `org`, once it is free.
    async fn of(&self, org: &Name, most: usize) -> Option<OwnedSemaphorePermit> {
        self.all_of(org, most).acquire_owned().await.ok()
    }
}

/// A turn with the unit for limits, given back when it is dropped.
#[derive(Debug)]
pub(crate) struct Turn<'a> {
    limits: &'a Client,
    _permit: OwnedSemaphorePermit,
}

impl Deref for Turn<'_> {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.limits
    }
}

/// What the formulas of conditions are asked about: the tags of a node and the time.
#[derive(Debug)]
pub(crate) struct AskedOf {
    pub(crate) tags: BTreeMap<Name, String>,
    pub(crate) time: OffsetDateTime,
}

impl Formulas {
    /// The programs that serve these sockets, for limits and for conditions. Nothing is asked yet.
    pub fn at(limits: PathBuf, conditions: PathBuf) -> Self {
        let clients = (Client::new(limits), Client::for_conditions(conditions));
        Self::new(clients.0, clients.1, DECIDED_WITHIN, ANSWER_WITHIN)
    }

    pub(crate) fn new(
        limits: Client,
        conditions: Client,
        decided_within: Duration,
        turn_within: Duration,
    ) -> Self {
        Self(Some(Arc::new(Program {
            limits,
            conditions,
            of_limits: Turns::default(),
            of_conditions: Turns::default(),
            of_projects: Turns::default(),
            waiting: Arc::new(Semaphore::new(WAITING)),
            waiting_of_one: Turns::default(),
            waiting_of_projects: Turns::default(),
            decided_within,
            turn_within,
        })))
    }

    /// How long the conditions of one decision may take ([`DECIDED_WITHIN`]).
    pub(crate) fn decided_within(&self) -> Duration {
        let program = self.0.as_ref();
        program.map_or(DECIDED_WITHIN, |p| p.decided_within)
    }

    /// A turn for `org`, waited for as long as for a place at the program. To be held by a task of its
    /// own ([`crate::handlers::in_own_task`]): the program works on for a caller that went away.
    pub(crate) async fn turn(&self, org: &Name) -> Result<Turn<'_>, ApiError> {
        let Some(program) = &self.0 else {
            return Err(ApiError::FailedPrecondition(format!(
                "orgs/{org} is the platform's own: it has no limits with a formula"
            )));
        };
        let turn = program.of_limits.of(org, PER_ORGANIZATION);
        match timeout(program.turn_within, turn).await {
            Ok(Some(permit)) => Ok(Turn {
                limits: &program.limits,
                _permit: permit,
            }),
            _ => Err(unanswered(org, CallError::Busy)),
        }
    }

    /// A place for a decision of `org` to wait for the program in, `on_project` when it can ask for
    /// conditions on one: to be held as long as what was read for it. Refused at once when none is free.
    pub(crate) fn waits(
        &self,
        org: &Name,
        on_project: bool,
    ) -> Result<Vec<OwnedSemaphorePermit>, Unanswered> {
        let program = self.0.as_ref().ok_or(CallError::Down(Down::NoSocket))?;
        let of_projects = &program.waiting_of_projects;
        let of_projects = on_project.then(|| of_projects.all_of(org, WAITING_OF_PROJECTS));
        let of_one = program.waiting_of_one.all_of(org, WAITING_OF_ONE);
        let places = [of_projects, Some(of_one), Some(program.waiting.clone())];
        let places = places.into_iter().flatten();
        let taken: Result<_, _> = places.map(Semaphore::try_acquire_owned).collect();
        taken.map_err(|_| Unanswered::TooMany)
    }

    /// The results of these formulas of `org`'s conditions, `on_project` when they are of role bindings
    /// on a project or a folder. It waits for a turn as long as its caller does, and sends nothing once it
    /// is `by`. The turn is held until the program has answered, also when nobody waits any more: the program is
    /// still at work on it.
    pub(crate) async fn conditions(
        &self,
        org: &Name,
        on_project: bool,
        formulas: Vec<String>,
        of: &Arc<AskedOf>,
        by: tokio::time::Instant,
    ) -> Result<Answered<Evaluated>, CallError> {
        let program = self.0.clone().ok_or(CallError::Down(Down::NoSocket))?;
        let of_project = match on_project {
            true => program.of_projects.of(org, OF_PROJECTS).await,
            false => None,
        };
        let turn = program.of_conditions.of(org, PER_ORGANIZATION).await;
        let of = of.clone();
        let asked = tokio::spawn(async move {
            let _turns = (turn, of_project);
            let formulas: Vec<_> = formulas.iter().map(String::as_str).collect();
            let conditions = &program.conditions;
            let asked = conditions.evaluate_conditions(&formulas, &of.tags, of.time, by);
            asked.await
        });
        asked.await.unwrap_or(Err(CallError::Lost))
    }

    /// Whether `formula` can be kept for a condition of `org`, and the tags that it names. It has one of
    /// the turns of a condition on a project, wherever it is to be: whoever saves many leaves a turn for
    /// the decisions on the organization's own. To be called in a task of its own, as [`Formulas::turn`].
    pub(crate) async fn check_condition(
        &self,
        org: &Name,
        formula: &str,
    ) -> Result<CheckedCondition, ApiError> {
        let Some(program) = &self.0 else {
            return Err(ApiError::FailedPrecondition(format!(
                "orgs/{org} is the platform's own: its role bindings and deny rules have no conditions"
            )));
        };
        let turns = async {
            let of_project = program.of_projects.of(org, OF_PROJECTS).await;
            (
                of_project,
                program.of_conditions.of(org, PER_ORGANIZATION).await,
            )
        };
        let Ok(_turns) = timeout(program.turn_within, turns).await else {
            return Err(unanswered(org, CallError::Busy));
        };
        let answer = program.conditions.check_conditions(&[formula]).await;
        let mut answer = answer.map_err(|why| unanswered(org, why))?;
        answer.results.pop().ok_or(ApiError::FormulasUnanswered)
    }
}

/// The answer to a request of `org` whose formulas the program did not answer for.
pub(crate) fn unanswered(org: &Name, why: CallError) -> ApiError {
    if log_due(org) {
        tracing::warn!(%org, error = %why, "a formula of an organization was not checked");
    }
    ApiError::FormulasUnanswered
}

/// How often what goes wrong with the formulas of one organization is logged.
const LOG_EVERY: Duration = Duration::from_secs(10);

/// Whether something that went wrong with the formulas of `org` is logged now: each of its requests
/// can meet the same.
pub(crate) fn log_due(org: &Name) -> bool {
    static LAST: Mutex<BTreeMap<Name, Instant>> = Mutex::new(BTreeMap::new());
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    last.retain(|_, at| at.elapsed() < LOG_EVERY);
    let due = !last.contains_key(org);
    if due {
        last.insert(org.clone(), Instant::now());
    }
    due
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A third request of one organization waits and is told to come again; another organization
    /// has its turn all the while. An organization that has none leaves nothing behind.
    #[tokio::test(start_paused = true)]
    async fn an_organization_has_two_of_the_program_s_places() {
        let name = |n: &str| Name::new(n).unwrap();
        let (acme, corp) = (name("acme"), name("corp"));
        let program = Formulas::at("nowhere".into(), "nowhere".into());
        let first = program.turn(&acme).await.unwrap();
        let second = program.turn(&acme).await.unwrap();
        let refused = program.turn(&acme).await.unwrap_err();
        assert!(matches!(refused, ApiError::FormulasUnanswered));
        let other = program.turn(&corp).await.unwrap();
        let turns = &program.0.as_ref().unwrap().of_limits.0;
        let count = || turns.lock().unwrap().len();
        assert_eq!(count(), 2);
        // One that waits gets the turn of one that ends.
        let (third, ()) = tokio::join!(program.turn(&acme), async { drop(first) });
        let third = third.unwrap();
        drop((second, other));
        drop(program.turn(&corp).await.unwrap());
        assert_eq!(count(), 2, "acme has one still");
        drop(third);
        drop(program.turn(&corp).await.unwrap());
        assert_eq!(count(), 1);
    }

    /// So many decisions wait for the program, of one organization and in all, and those that ask for
    /// conditions on its projects leave places for the others of it. The next is told so at once.
    #[test]
    fn so_many_decisions_wait_for_the_program() {
        let program = Formulas::at("nowhere".into(), "nowhere".into());
        let name = |n: usize| Name::new(format!("org-{n}")).unwrap();
        let waits = |n, on_project| program.waits(&name(n), on_project);
        let fill = |n, on_project| {
            let all = std::iter::from_fn(|| waits(n, on_project).ok());
            all.collect::<Vec<_>>()
        };
        let of_projects = fill(0, true);
        assert_eq!(of_projects.len(), WAITING_OF_PROJECTS);
        let own = fill(0, false);
        assert_eq!(of_projects.len() + own.len(), WAITING_OF_ONE);
        let others: Vec<_> = (1..WAITING / WAITING_OF_ONE)
            .map(|n| fill(n, false))
            .collect();
        assert!(others.iter().all(|of| of.len() == WAITING_OF_ONE));
        assert_eq!(waits(99, false).unwrap_err(), Unanswered::TooMany);
        drop(own);
        assert_eq!(fill(99, true).len(), WAITING_OF_ONE - WAITING_OF_PROJECTS);
        drop(of_projects);
        assert_eq!(fill(0, false).len(), WAITING_OF_ONE);
        let none = Formulas::default().waits(&name(0), false).unwrap_err();
        assert_eq!(none, CallError::Down(Down::NoSocket).into());
    }

    /// What goes wrong for each request of one organization is logged once in a while, and leaves
    /// another's to be logged too.
    #[test]
    fn a_failure_of_an_organization_s_formulas_is_logged_once() {
        let [one, two] = ["log-one", "log-two"].map(|n| Name::new(n).unwrap());
        assert_eq!(
            [&one, &one, &two, &two].map(log_due),
            [true, false, true, false]
        );
    }

    /// The operators' side cannot reach the program: that is said, and to come again does not help.
    #[tokio::test]
    async fn a_side_without_the_formula_program_says_so() {
        let system = Name::new("system").unwrap();
        let refused = Formulas::default().turn(&system).await.unwrap_err();
        assert!(matches!(refused, ApiError::FailedPrecondition(_)));
    }
}

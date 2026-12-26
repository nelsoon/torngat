//! The program that checks and runs customers' formulas (#561; `formulas/`), as this API asks it.
//!
//! It takes few requests at once, of all organizations together ([`CONNECTIONS`]). So one
//! organization has at most [`PER_ORGANIZATION`] with it ([`Formulas::turn`]): one whose formulas
//! take long leaves places for the others.

use std::collections::{BTreeMap, HashMap};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use torngat_api::Name;
use torngat_formula_client::{ANSWER_WITHIN, CONNECTIONS, CallError, Formulas as Client};

use crate::ApiError;

/// Requests of one organization with the program at once.
const PER_ORGANIZATION: usize = 2;
const _: () = assert!(PER_ORGANIZATION < CONNECTIONS);

/// The program, shared by the clones of a state; none for a side of the API that cannot reach it.
#[derive(Debug, Clone, Default)]
pub struct Formulas(Option<Arc<Program>>);

#[derive(Debug)]
struct Program {
    limits: Client,
    /// Of each organization that has a request with it or waits for its turn.
    turns: Mutex<HashMap<Name, Arc<Semaphore>>>,
}

/// A turn with the program, given back when it is dropped.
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

impl Formulas {
    /// The program that serves `socket`. Nothing is asked yet.
    pub fn at(socket: PathBuf) -> Self {
        Self::new(Client::new(socket))
    }

    pub(crate) fn new(limits: Client) -> Self {
        let turns = Mutex::default();
        Self(Some(Arc::new(Program { limits, turns })))
    }

    /// A turn for `org`, waited for as long as for a place at the program. To be held by a task of its
    /// own ([`crate::handlers::in_own_task`]): the program works on for a caller that went away.
    pub(crate) async fn turn(&self, org: &Name) -> Result<Turn<'_>, ApiError> {
        let Some(program) = &self.0 else {
            return Err(ApiError::FailedPrecondition(format!(
                "orgs/{org} is the platform's own: it has no limits with a formula"
            )));
        };
        let turns = {
            let mut turns = program.turns.lock().unwrap_or_else(PoisonError::into_inner);
            // Whoever has a turn or waits for one holds the semaphore.
            turns.retain(|_, of| Arc::strong_count(of) > 1);
            let new = || Arc::new(Semaphore::new(PER_ORGANIZATION));
            turns.entry(org.clone()).or_insert_with(new).clone()
        };
        match timeout(ANSWER_WITHIN, turns.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(Turn {
                limits: &program.limits,
                _permit: permit,
            }),
            _ => Err(unanswered(org, CallError::Busy)),
        }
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
        let program = Formulas::at("nowhere".into());
        let first = program.turn(&acme).await.unwrap();
        let second = program.turn(&acme).await.unwrap();
        let refused = program.turn(&acme).await.unwrap_err();
        assert!(matches!(refused, ApiError::FormulasUnanswered));
        let other = program.turn(&corp).await.unwrap();
        let count = || program.0.as_ref().unwrap().turns.lock().unwrap().len();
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

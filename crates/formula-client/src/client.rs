//! The API's side: a few connections, one request at a time on each.
//!
//! A connection belongs to the request that uses it, and goes back to the others only after a whole
//! and right answer. After anything else it is closed: a late answer is never taken for another
//! request's. A request that was sent is followed to its answer or its time limit also when its
//! caller has gone away, and holds its place until then: the program is still at work on it.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::value::to_raw_value;
use time::OffsetDateTime;
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use torngat_api::Name;
use torngat_api::custom_constraint::{ConstrainedKind, scan};

use crate::condition::Input;
use crate::frame::{MAX_FRAME, read_frame, write_frame};
use crate::message::{
    Answer, Checked, CheckedCondition, Evaluated, Hello, MAX_INPUT, Of, Op, PROTOCOL, Request, Run,
    View, decode,
};

/// Most connections, so most requests at once.
pub const CONNECTIONS: usize = 4;
/// The time that a request has, once its connection is there, to be sent and answered. To wait for a
/// place, and to connect, a call has as long again each.
pub const ANSWER_WITHIN: Duration = Duration::from_millis(250);

/// Why a call has no answer. None of its formulas passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// More formulas or a larger input than a request holds, a formula that the scan refuses, or one
    /// on a view that this client is not for: nothing was sent.
    #[error("a request that the formula program is not asked")]
    Unasked,
    /// Every connection was in use all along, or the call's own time was over: nothing was sent.
    #[error("the formula program is busy")]
    Busy,
    /// No formula was sent.
    #[error("the formula program cannot be asked: {0}")]
    Down(Down),
    /// It was asked, and gave no answer in time or a wrong one. One of the formulas may be why.
    #[error("the formula program gave no answer")]
    Lost,
}

/// Why the program cannot be asked: for the operator's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Down {
    #[error("nothing serves its socket")]
    NoSocket,
    #[error("no permission to its socket")]
    NoPermission,
    /// Another protocol, or without a view of this release.
    #[error("it is of another version")]
    OtherVersion,
    #[error("it does not answer")]
    Silent,
}

impl From<io::Error> for Down {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => Self::NoSocket,
            ErrorKind::PermissionDenied => Self::NoPermission,
            _ => Self::Silent,
        }
    }
}

/// A result for each formula, in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered<T> {
    /// The program that answered, as it names itself: to keep with what it checked, and for the
    /// operator. Never shown to a customer.
    pub implementation: String,
    pub results: Vec<T>,
}

#[derive(Debug)]
struct Connection {
    stream: UnixStream,
    implementation: String,
}

impl Connection {
    /// Whether it is still open with nothing to read. A program that was started again has closed
    /// it, which is no formula's fault.
    fn is_idle(&self) -> bool {
        matches!(self.stream.try_read(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock)
    }
}

type Idle = Arc<Mutex<Vec<Connection>>>;

/// The formula program, as the API asks it.
#[derive(Debug)]
pub struct Formulas {
    socket: PathBuf,
    /// All that its program must serve, and all that it is asked.
    views: Vec<View>,
    within: Duration,
    places: Arc<Semaphore>,
    idle: Idle,
    /// Of the last request.
    id: AtomicU64,
}

impl Formulas {
    /// The program that serves `socket`, for custom constraints. Nothing is asked yet.
    pub fn new(socket: PathBuf) -> Self {
        Self::on(socket, ConstrainedKind::ALL.map(View::Limit).into())
    }

    /// The program that serves `socket`, for conditions.
    pub fn for_conditions(socket: PathBuf) -> Self {
        Self::on(socket, vec![View::Condition])
    }

    fn on(socket: PathBuf, views: Vec<View>) -> Self {
        Self {
            socket,
            views,
            within: ANSWER_WITHIN,
            places: Arc::new(Semaphore::new(CONNECTIONS)),
            idle: Idle::default(),
            id: AtomicU64::new(0),
        }
    }

    /// Another time than [`ANSWER_WITHIN`]: for tests, which run on loaded machines.
    #[doc(hidden)]
    pub fn set_within(&mut self, within: Duration) {
        self.within = within;
    }

    /// Whether each formula can be kept for a limit on `kind`, and what it is like. Runs none.
    pub async fn check(
        &self,
        kind: ConstrainedKind,
        formulas: &[&str],
    ) -> Result<Answered<Checked>, CallError> {
        self.call(Op::Check, View::Limit(kind), formulas, None, None)
            .await
    }

    /// Runs each formula on `input`, which has the fields of the view of `kind`.
    pub async fn evaluate(
        &self,
        kind: ConstrainedKind,
        formulas: &[&str],
        input: &impl Serialize,
    ) -> Result<Answered<Evaluated>, CallError> {
        self.run(View::Limit(kind), formulas, input, true, None)
            .await
    }

    /// [`Self::evaluate`] for a formula that nothing has stored: the program does not keep it, so that
    /// whoever tries many puts none out that a limit is made of.
    pub async fn try_out(
        &self,
        kind: ConstrainedKind,
        formula: &str,
        input: &impl Serialize,
    ) -> Result<Answered<Evaluated>, CallError> {
        self.run(View::Limit(kind), &[formula], input, false, None)
            .await
    }

    /// Whether each formula can be kept for a condition, and the tags that it names. Runs none.
    /// At most [`MAX_CONDITIONS_CHECKED`](crate::MAX_CONDITIONS_CHECKED) of them.
    pub async fn check_conditions(
        &self,
        formulas: &[&str],
    ) -> Result<Answered<CheckedCondition>, CallError> {
        self.call(Op::Check, View::Condition, formulas, None, None)
            .await
    }

    /// Runs each formula for a node with `tags`, at `time`. A formula that asks for the value of a tag
    /// that is not there has no answer ([`Reason::MissingKey`](crate::Reason::MissingKey)). Nothing is
    /// sent once it is `by`, when nobody waits for the answer any more.
    pub async fn evaluate_conditions(
        &self,
        formulas: &[&str],
        tags: &BTreeMap<Name, String>,
        time: OffsetDateTime,
        by: Instant,
    ) -> Result<Answered<Evaluated>, CallError> {
        let input = Input::new(tags, time);
        self.run(View::Condition, formulas, &input, true, Some(by))
            .await
    }

    async fn run(
        &self,
        view: View,
        formulas: &[&str],
        input: &impl Serialize,
        keep: bool,
        by: Option<Instant>,
    ) -> Result<Answered<Evaluated>, CallError> {
        let input = &*to_raw_value(input).map_err(|_| CallError::Unasked)?;
        let run = Run { keep, input };
        self.call(Op::Evaluate, view, formulas, Some(run), by).await
    }

    async fn call<T: DeserializeOwned + Serialize + Of + Send + 'static>(
        &self,
        op: Op,
        view: View,
        formulas: &[&str],
        run: Option<Run<'_>>,
        by: Option<Instant>,
    ) -> Result<Answered<T>, CallError> {
        let fits = self.views.contains(&view)
            && (1..=view.max_formulas(op)).contains(&formulas.len())
            && run.is_none_or(|r| r.input.get().len() <= MAX_INPUT)
            && formulas.iter().all(|f| scan(f).is_ok());
        if !fits {
            return Err(CallError::Unasked);
        }
        let id = self.id.fetch_add(1, Ordering::Relaxed) + 1;
        let request = Request {
            id,
            op,
            env: view.name(),
            formulas,
            run,
        };
        let request = serde_json::to_vec(&request).map_err(|_| CallError::Unasked)?;
        // Conditions alone can be so many and so long.
        if request.len() > MAX_FRAME {
            return Err(CallError::Unasked);
        }

        let within = self.within;
        let left = || {
            by.map_or(within, |by| {
                within.min(by.saturating_duration_since(Instant::now()))
            })
        };
        let Ok(Ok(place)) = timeout(left(), self.places.clone().acquire_owned()).await else {
            return Err(CallError::Busy);
        };
        let connection = match self.kept() {
            Some(c) => c,
            None => timeout(left(), self.connect())
                .await
                .unwrap_or(Err(Down::Silent))
                .map_err(CallError::Down)?,
        };
        // Nothing was sent so far.
        if left().is_zero() {
            return Err(CallError::Busy);
        }
        let formulas: Vec<String> = formulas.iter().map(|&f| f.to_owned()).collect();
        let idle = self.idle.clone();
        // A task of its own, which goes on when this call is dropped.
        let asked = tokio::spawn(async move {
            let _place = place;
            let ask = ask(connection, &request, id, view, &formulas);
            let (connection, results) = timeout(within, ask).await.ok()??;
            let implementation = connection.implementation.clone();
            idle.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(connection);
            Some(Answered {
                implementation,
                results,
            })
        });
        asked.await.ok().flatten().ok_or(CallError::Lost)
    }

    /// A connection that can be used again. Those that cannot are closed.
    fn kept(&self) -> Option<Connection> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(Connection::is_idle);
        idle.pop()
    }

    async fn connect(&self) -> Result<Connection, Down> {
        let mut stream = UnixStream::connect(&self.socket).await?;
        let hello = Hello {
            protocol: PROTOCOL,
            views: self.views.iter().map(|v| v.name().to_owned()).collect(),
            implementation: concat!("torngat ", env!("CARGO_PKG_VERSION")).to_owned(),
        };
        let said = serde_json::to_vec(&hello).map_err(|_| Down::OtherVersion)?;
        write_frame(&mut stream, &said).await?;
        let program = read_frame(&mut stream).await?;
        match decode::<Hello>(&program) {
            Some(program) if program.serves_all(&hello.views) => Ok(Connection {
                stream,
                implementation: program.implementation,
            }),
            _ => Err(Down::OtherVersion),
        }
    }
}

/// Sends `request` and reads its answer: the connection, which can be used again, and a result for
/// each of `formulas`. `None` for anything else, which closes the connection.
async fn ask<T: DeserializeOwned + Serialize + Of>(
    mut connection: Connection,
    request: &[u8],
    id: u64,
    view: View,
    formulas: &[String],
) -> Option<(Connection, Vec<T>)> {
    write_frame(&mut connection.stream, request).await.ok()?;
    let answer: Answer<T> = decode(&read_frame(&mut connection.stream).await.ok()?)?;
    let results = answer.results;
    let right = answer.id == id
        && results.len() == formulas.len()
        && results
            .iter()
            .zip(formulas)
            .all(|(r, f)| r.can_be_of(f, view));
    right.then_some((connection, results))
}

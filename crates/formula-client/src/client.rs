//! The API's side: a few connections, one request at a time on each.
//!
//! A connection belongs to the request that uses it, and goes back to the others only after a whole
//! and right answer. After anything else it is closed: a late answer is never taken for another
//! request's. A request that was sent is followed to its answer or its time limit also when its
//! caller has gone away, and holds its place until then: the program is still at work on it.

use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::value::{RawValue, to_raw_value};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use torngat_api::custom_limit::{LimitedKind, scan};

use crate::frame::{read_frame, write_frame};
use crate::message::{
    Answer, Checked, Evaluated, Hello, MAX_FORMULAS, MAX_INPUT, Of, Op, PROTOCOL, Request, decode,
};

/// Most connections, so most requests at once.
pub const CONNECTIONS: usize = 4;
/// The time that a request has, once its connection is there, to be sent and answered. To wait for a
/// place, and to connect, a call has as long again each.
pub const ANSWER_WITHIN: Duration = Duration::from_millis(250);

/// Why a call has no answer. None of its formulas passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// More formulas or a larger input than a request holds, or a formula that the scan refuses:
    /// nothing was sent.
    #[error("a request that the formula program is not asked")]
    Unasked,
    /// Every connection was in use all along: nothing was sent.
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
    within: Duration,
    places: Arc<Semaphore>,
    idle: Idle,
    /// Of the last request.
    id: AtomicU64,
}

impl Formulas {
    /// The program that serves `socket`. Nothing is asked yet.
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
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
        kind: LimitedKind,
        formulas: &[&str],
    ) -> Result<Answered<Checked>, CallError> {
        self.call(Op::Check, kind, formulas, None).await
    }

    /// Runs each formula on `input`, which has the fields of the view of `kind`.
    pub async fn evaluate(
        &self,
        kind: LimitedKind,
        formulas: &[&str],
        input: &impl Serialize,
    ) -> Result<Answered<Evaluated>, CallError> {
        let input = to_raw_value(input).map_err(|_| CallError::Unasked)?;
        self.call(Op::Evaluate, kind, formulas, Some(&input)).await
    }

    async fn call<T: DeserializeOwned + Serialize + Of + Send + 'static>(
        &self,
        op: Op,
        kind: LimitedKind,
        formulas: &[&str],
        input: Option<&RawValue>,
    ) -> Result<Answered<T>, CallError> {
        let fits = (1..=MAX_FORMULAS).contains(&formulas.len())
            && input.is_none_or(|i| i.get().len() <= MAX_INPUT)
            && formulas.iter().all(|f| scan(f).is_ok());
        if !fits {
            return Err(CallError::Unasked);
        }
        let id = self.id.fetch_add(1, Ordering::Relaxed) + 1;
        let request = Request {
            id,
            op,
            env: kind.view(),
            formulas,
            input,
        };
        let request = serde_json::to_vec(&request).map_err(|_| CallError::Unasked)?;

        let within = self.within;
        let Ok(Ok(place)) = timeout(within, self.places.clone().acquire_owned()).await else {
            return Err(CallError::Busy);
        };
        let connection = match self.kept() {
            Some(c) => c,
            None => timeout(within, self.connect())
                .await
                .unwrap_or(Err(Down::Silent))
                .map_err(CallError::Down)?,
        };
        let formulas: Vec<String> = formulas.iter().map(|&f| f.to_owned()).collect();
        let idle = self.idle.clone();
        // A task of its own, which goes on when this call is dropped.
        let asked = tokio::spawn(async move {
            let _place = place;
            let ask = ask(connection, &request, id, kind, &formulas);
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
            views: LimitedKind::ALL.map(|k| k.view().to_owned()).into(),
            implementation: concat!("torngat ", env!("CARGO_PKG_VERSION")).to_owned(),
        };
        let hello = serde_json::to_vec(&hello).map_err(|_| Down::OtherVersion)?;
        write_frame(&mut stream, &hello).await?;
        let program = read_frame(&mut stream).await?;
        match decode::<Hello>(&program) {
            Some(program) if program.serves_all() => Ok(Connection {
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
    kind: LimitedKind,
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
            .all(|(r, f)| r.can_be_of(f, kind));
    right.then_some((connection, results))
}

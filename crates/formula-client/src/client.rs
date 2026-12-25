//! The API's side: a few connections, one request at a time on each.
//!
//! A connection belongs to the call that uses it, and goes back to the others only after a whole
//! and right answer. After anything else, and when the call is dropped, it is closed: a late answer
//! is never taken for another request's.

use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::value::{RawValue, to_raw_value};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use torngat_api::custom_limit::scan;

use crate::frame::{read_frame, write_frame};
use crate::message::{
    Answer, Checked, Evaluated, Hello, MAX_FORMULAS, MAX_INPUT, Of, Op, PROTOCOL, Request, decode,
};

/// Most connections, so most requests at once.
pub const CONNECTIONS: usize = 4;
/// The time a call has once it has its place: to connect if it must, to send and to be answered. It
/// may wait as long for the place.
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
    /// It does not run, or it is not one that this release can ask: no formula was sent.
    #[error("the formula program cannot be asked")]
    Down,
    /// It was asked, and gave no answer in time or a wrong one. One of the formulas may be why.
    #[error("the formula program gave no answer")]
    Lost,
}

/// A result for each formula, in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered<T> {
    /// The program that answered, as it names itself.
    pub implementation: String,
    pub results: Vec<T>,
}

#[derive(Debug)]
struct Connection {
    stream: UnixStream,
    implementation: String,
    /// Of the last request.
    id: u64,
}

impl Connection {
    /// Whether it is still open with nothing to read. A program that was started again has closed
    /// it, which is no formula's fault.
    fn is_idle(&self) -> bool {
        matches!(self.stream.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }
}

/// The formula program, as the API asks it.
#[derive(Debug)]
pub struct Formulas {
    socket: PathBuf,
    /// The views it must know.
    views: Vec<String>,
    places: Semaphore,
    idle: Mutex<Vec<Connection>>,
}

impl Formulas {
    /// The program that serves `socket`, if it knows all of `views`. Nothing is asked yet.
    pub fn new(socket: PathBuf, views: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            socket,
            views: views.into_iter().map(Into::into).collect(),
            places: Semaphore::new(CONNECTIONS),
            idle: Mutex::default(),
        }
    }

    /// Whether each formula can be kept for the view `env`, and what it is like. Runs none.
    pub async fn check(
        &self,
        env: &str,
        formulas: &[&str],
    ) -> Result<Answered<Checked>, CallError> {
        self.call(Op::Check, env, formulas, None).await
    }

    /// Runs each formula on `input`, which has the fields of the view `env`.
    pub async fn evaluate(
        &self,
        env: &str,
        formulas: &[&str],
        input: &impl Serialize,
    ) -> Result<Answered<Evaluated>, CallError> {
        let input = to_raw_value(input).map_err(|_| CallError::Unasked)?;
        self.call(Op::Evaluate, env, formulas, Some(&input)).await
    }

    async fn call<T: DeserializeOwned + Serialize + Of>(
        &self,
        op: Op,
        env: &str,
        formulas: &[&str],
        input: Option<&RawValue>,
    ) -> Result<Answered<T>, CallError> {
        let fits = (1..=MAX_FORMULAS).contains(&formulas.len())
            && input.is_none_or(|i| i.get().len() <= MAX_INPUT)
            && formulas.iter().all(|f| scan(f).is_ok());
        if !fits {
            return Err(CallError::Unasked);
        }
        let Ok(Ok(_place)) = timeout(ANSWER_WITHIN, self.places.acquire()).await else {
            return Err(CallError::Busy);
        };
        let mut asked = false;
        let call = async {
            let mut c = match self.kept() {
                Some(c) => c,
                None => self.connect().await.ok_or(CallError::Down)?,
            };
            c.id += 1;
            let request = Request {
                id: c.id,
                op,
                env,
                formulas,
                input,
            };
            let request = serde_json::to_vec(&request).map_err(|_| CallError::Unasked)?;
            asked = true;
            let answer: Answer<T> = exchange(&mut c.stream, &request)
                .await
                .ok_or(CallError::Lost)?;
            let results = answer.results;
            let right = answer.id == c.id
                && results.len() == formulas.len()
                && results.iter().zip(formulas).all(|(r, f)| r.can_be_of(f));
            if !right {
                return Err(CallError::Lost);
            }
            let implementation = c.implementation.clone();
            self.keep(c);
            Ok(Answered {
                implementation,
                results,
            })
        };
        match timeout(ANSWER_WITHIN, call).await {
            Ok(answer) => answer,
            Err(_) if asked => Err(CallError::Lost),
            Err(_) => Err(CallError::Down),
        }
    }

    fn keep(&self, c: Connection) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.push(c);
    }

    /// A connection that can be used again. Those that cannot are closed.
    fn kept(&self) -> Option<Connection> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(Connection::is_idle);
        idle.pop()
    }

    async fn connect(&self) -> Option<Connection> {
        let mut stream = UnixStream::connect(&self.socket).await.ok()?;
        let hello = Hello {
            protocol: PROTOCOL,
            views: self.views.clone(),
            implementation: concat!("torngat ", env!("CARGO_PKG_VERSION")).to_owned(),
        };
        let hello = serde_json::to_vec(&hello).ok()?;
        let program: Hello = exchange(&mut stream, &hello).await?;
        program.serves(&self.views).then_some(Connection {
            stream,
            implementation: program.implementation,
            id: 0,
        })
    }
}

/// Sends `body` and reads the answer to it.
async fn exchange<T: DeserializeOwned + Serialize>(
    stream: &mut UnixStream,
    body: &[u8],
) -> Option<T> {
    write_frame(stream, body).await.ok()?;
    decode(&read_frame(stream).await.ok()?)
}

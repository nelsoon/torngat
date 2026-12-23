//! An instance's serial console: the end of its log (console output), and interactive sessions
//! over a WebSocket, through its node.
//!
//! What the guest wrote, as it wrote it: bytes that a terminal may take as control sequences.
//! Console output is served as `application/octet-stream`, never as a page; sessions send it as
//! binary messages.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use torngat_api::Name;
use uuid::Uuid;

use crate::answer::Stream;
use crate::handlers::load_instance;
use crate::{ApiError, AppState};

/// What is sent when the request does not say.
pub const DEFAULT_BYTES: u32 = 64 << 10;
/// The most that is sent: what a node keeps of a console log (`torngat_agent::console::KEEP`).
pub const MAX_BYTES: u32 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ConsoleError {
    /// Not now (the node is not connected, busy or slow): may work on a retry.
    #[error("the instance's node cannot be reached")]
    Unreachable,
    /// Another session types on the console.
    #[error("another session types on this console")]
    Taken,
    #[error("too many sessions on this console")]
    Full,
    /// The instance has no interactive console (started by an older version).
    #[error("the instance has no interactive console")]
    NoConsole,
    #[error("{0}")]
    Failed(String),
}

/// An open session: typed input goes in, what the guest writes comes out. Dropping it closes it.
#[derive(Debug)]
pub struct Session {
    pub input: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub output: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

type Boxed<T> = Pin<Box<dyn Future<Output = Result<T, ConsoleError>> + Send>>;
type Read = dyn Fn(ConsoleNode, Uuid, u32) -> Boxed<Vec<u8>> + Send + Sync;
type Open = dyn Fn(ConsoleNode, Uuid, bool) -> Boxed<Session> + Send + Sync;

/// The node a console is asked of: its id says which node's link is asked (#181: never another
/// node of the same name); its name is for messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleNode {
    pub name: Name,
    pub uid: Uuid,
}

/// Reaches instances' consoles on their nodes: reads the end of a console log
/// `(node, instance uid, max bytes)`, and opens a session `(node, instance uid, may type)`. The
/// node is asked by its id ([`ConsoleNode`]).
#[derive(Clone)]
pub struct Consoles {
    read: Arc<Read>,
    open: Arc<Open>,
    within: Within,
    /// For tests: told why each session ended ([`Consoles::with_ended`]).
    ended: Option<Arc<Ended>>,
}

type Ended = dyn Fn(&'static str) + Send + Sync;

/// How long a session's close frame and one send to its client may take.
#[derive(Clone, Copy)]
struct Within {
    close: Duration,
    send: Duration,
}

impl std::fmt::Debug for Consoles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Consoles")
    }
}

impl Consoles {
    pub fn new<R, O>(
        read: impl Fn(ConsoleNode, Uuid, u32) -> R + Send + Sync + 'static,
        open: impl Fn(ConsoleNode, Uuid, bool) -> O + Send + Sync + 'static,
    ) -> Self
    where
        R: Future<Output = Result<Vec<u8>, ConsoleError>> + Send + 'static,
        O: Future<Output = Result<Session, ConsoleError>> + Send + 'static,
    {
        Self {
            read: Arc::new(move |n, u, b| Box::pin(read(n, u, b))),
            open: Arc::new(move |n, u, w| Box::pin(open(n, u, w))),
            within: Within {
                close: CLOSE_WITHIN,
                send: SEND_WITHIN,
            },
            ended: None,
        }
    }

    /// For tests: how long a session's close frame may take to go ([`CLOSE_WITHIN`] by default).
    #[doc(hidden)]
    #[must_use]
    pub fn with_close_within(mut self, close_within: Duration) -> Self {
        self.within.close = close_within;
        self
    }

    /// For tests: how long one send to the client may take ([`SEND_WITHIN`] by default).
    #[doc(hidden)]
    #[must_use]
    pub fn with_send_within(mut self, send_within: Duration) -> Self {
        self.within.send = send_within;
        self
    }

    /// For tests: `ended` is told why each session ended, once its socket is closed (what the
    /// session's log line says).
    #[doc(hidden)]
    #[must_use]
    pub fn with_ended(mut self, ended: impl Fn(&'static str) + Send + Sync + 'static) -> Self {
        self.ended = Some(Arc::new(ended));
        self
    }
}

fn api_error(e: ConsoleError) -> ApiError {
    match e {
        ConsoleError::Unreachable => ApiError::Unavailable,
        ConsoleError::Taken => ApiError::Aborted(
            "another session types on this console: use mode=watch, or retry later".into(),
        ),
        ConsoleError::Full => {
            ApiError::Aborted("too many sessions on this console: retry later".into())
        }
        ConsoleError::NoConsole => ApiError::FailedPrecondition(
            "the instance has no interactive console: stop and start it".into(),
        ),
        ConsoleError::Failed(e) => ApiError::Internal(e),
    }
}

/// The node an instance is on (its name and id), and the instance's uid: only while the node
/// record of that name holds the instance's `node_uid` (#181). The node's link is then asked by
/// that id, so that a console is never asked of another node of the name.
async fn placed(
    st: &AppState,
    org: &str,
    project: &str,
    instance: &str,
) -> Result<(ConsoleNode, Uuid), ApiError> {
    let inst = load_instance(st, org, project, instance).await?;
    let node = inst.status.node.ok_or_else(|| {
        ApiError::FailedPrecondition("the instance is not on a node yet: no console".into())
    })?;
    let current = crate::handlers::node_uid(st, &node).await?;
    let Some(uid) = inst.status.node_uid.filter(|u| Some(*u) == current) else {
        return Err(ApiError::FailedPrecondition(
            "the instance is on no node (its node no longer exists, or it has no node id): no \
             console"
                .into(),
        ));
    };
    Ok((ConsoleNode { name: node, uid }, inst.metadata.uid))
}

#[derive(Debug, Deserialize)]
pub struct OutputQuery {
    bytes: Option<u32>,
}

pub async fn get_console_output(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<OutputQuery>, QueryRejection>,
) -> Result<Stream, ApiError> {
    let Query(q) = q.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let bytes = q.bytes.unwrap_or(DEFAULT_BYTES);
    if !(1..=MAX_BYTES).contains(&bytes) {
        return Err(ApiError::InvalidArgument(format!(
            "bytes must be from 1 to {MAX_BYTES}"
        )));
    }
    let (node, uid) = placed(&st, &org, &project, &instance).await?;
    let out = (st.consoles.read)(node, uid, bytes)
        .await
        .map_err(api_error)?;
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    Ok(Stream((headers, out).into_response()))
}

/// A session closes after this long without a message from its client (pings count).
const IDLE: Duration = Duration::from_secs(30 * 60);
/// Typed input passed on per second, at most (a paste waits).
const INPUT_RATE: usize = 16 << 10;
/// Largest message from a client: what a node takes at once.
const MAX_MESSAGE: usize = 4096;

#[derive(Debug, Deserialize, Default, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// May type: one session at a time.
    #[default]
    Interactive,
    /// Only sees the output.
    Watch,
}

#[derive(Debug, Deserialize)]
pub struct SessionQuery {
    #[serde(default)]
    mode: Mode,
}

/// `GET .../instances/{name}/console`, upgraded to a WebSocket: binary (or text) messages from
/// the client are typed on the console, binary messages to it are what the guest writes.
pub async fn console_session(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<SessionQuery>, QueryRejection>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Stream, ApiError> {
    let Query(q) = q.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let ws = ws.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let (node, uid) = placed(&st, &org, &project, &instance).await?;
    // Opened before the upgrade: refusals are plain HTTP errors.
    let session = (st.consoles.open)(node.clone(), uid, q.mode == Mode::Interactive)
        .await
        .map_err(api_error)?;
    let what = format!("orgs/{org}/projects/{project}/instances/{instance}");
    tracing::info!(instance = %what, node = %node.name, mode = ?q.mode, "console session opened");
    let upgraded = ws
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .write_buffer_size(WRITE_BUFFER)
        .max_write_buffer_size(MAX_WRITE_BUFFER)
        .on_upgrade(move |socket| async move {
            let started = tokio::time::Instant::now();
            let since = started.into_std();
            let (end, typed, shown) = relay(socket, session, q.mode, st.consoles.within, || {
                leads(&st, since)
            })
            .await;
            // What was typed is never logged: only how much.
            tracing::info!(
                instance = %what, mode = ?q.mode, seconds = started.elapsed().as_secs(),
                bytes_in = typed, bytes_out = shown, end, "console session closed"
            );
            if let Some(ended) = &st.consoles.ended {
                ended(end);
            }
        });
    Ok(Stream(upgraded))
}

/// How often a session looks whether its controller still leads.
pub const LEADS_EVERY: Duration = Duration::from_millis(500);

/// Why a session ends when the node closed its side.
const BY_THE_NODE: &str = "closed by the node";

/// Why a session ends when the client closed it, or its connection is gone.
const BY_THE_CLIENT: &str = "closed by the client";

/// Why a session ends when the client does not read: a send did not go within `send_within`, or
/// could not be queued because the write buffer is full ([`MAX_WRITE_BUFFER`]).
const NOT_READING: &str = "client not reading";

/// Why a session ends when its controller no longer leads, sent with close code 1012 (service
/// restart).
pub const NO_LONGER_LEADS: &str = "this controller no longer leads: open the session again";

/// How long a session whose node closed it is given to see that this controller no longer leads
/// (the node ends its sessions with its controller session, which can be before the check does),
/// and so is closed with code 1012 and not 1000. Within the 2 s the tests allow after a change.
const NODE_CLOSE_SETTLE: Duration = Duration::from_secs(1);

/// How often a session closed by its node looks again whether this controller still leads.
const NODE_CLOSE_LOOK: Duration = Duration::from_millis(50);

/// Whether this controller still leads, for a session opened at `since`: its replica takes itself
/// for the leader (no longer: the session ends at the next check), and it has not lost the lead
/// ([`torngat_members::leader::Current::lost_since`]). Until a confirmation started at or after
/// the opening is recorded (one that succeeded, or one answered definitely "not the leader"), no
/// loss (one recorded before the opening, or after it from a confirmation that started before it)
/// counts before the grace from the opening; once one is recorded, a loss counts at once, so a
/// definite answer to a confirmation started at or after the opening ends the session at the next
/// look. So a session ends at most the grace and one look after the later of its last
/// confirmation and its opening. From what the API already holds: no store read.
fn leads(st: &AppState, since: std::time::Instant) -> bool {
    st.leader.leading() == torngat_members::leader::Leading::Me && !st.current.lost_since(since)
}

/// What a session's socket collects before it writes (tungstenite's default is 128 KiB): four
/// pieces of the largest size. Sends flush, so output is not held back by it.
const WRITE_BUFFER: usize = 4 * MAX_MESSAGE;

/// What a session's write buffer may hold when the client does not read (#262). The pong owed to
/// a ping of such a client is queued there, and tungstenite has no other limit (the default is
/// none): the bound is what keeps the memory of a client that pings and never reads. 128 KiB is 32
/// pieces of the largest size ([`MAX_MESSAGE`]) in all, the flush size [`WRITE_BUFFER`] (16 KiB)
/// included: tungstenite wants the bound above the flush size, and the relay sends one piece at a
/// time, so what fills it is the pongs of a client that is behind. Past it a pong waits (a later
/// ping replaces it) and the next send of the guest's output cannot be queued: the session ends at
/// once ([`NOT_READING`]), or within [`SEND_WITHIN`] (30 s) if the piece was queued before the
/// buffer filled. A session's buffer holds about 128 KiB, up to twice that reserved; 8 sessions
/// per console, 1024 connections.
const MAX_WRITE_BUFFER: usize = 32 * MAX_MESSAGE;

/// How long the close frame may take to go: a client that does not read does not hold the
/// session's end.
const CLOSE_WITHIN: Duration = Duration::from_secs(1);

/// How long one send of the guest's output to the client may take (#262): a client that sends
/// pings but never reads does not keep the session, its task and its socket.
const SEND_WITHIN: Duration = Duration::from_secs(30);

/// Input allowed per second.
struct Budget {
    since: tokio::time::Instant,
    left: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            left: INPUT_RATE,
        }
    }

    /// Waits until `n` bytes may go.
    async fn take(&mut self, n: usize) {
        if self.since.elapsed() >= Duration::from_secs(1) {
            *self = Self::new();
        }
        if self.left < n {
            tokio::time::sleep_until(self.since + Duration::from_secs(1)).await;
            *self = Self::new();
        }
        self.left = self.left.saturating_sub(n);
    }
}

/// Passes messages each way on its own until either end closes, the client is idle or does not read
/// a send within `send_within` ([`SEND_WITHIN`] by default), or `leads` says no more (looked at
/// every [`LEADS_EVERY`]), then drops the session (the node's side closes) and closes the socket
/// with why, within [`CLOSE_WITHIN`]; returns why and the bytes typed and shown. A session that
/// ends because this controller no longer leads, or whose node closed it and this controller no
/// longer leads within [`NODE_CLOSE_SETTLE`] (the node ends its sessions with its controller
/// session, as at a leader change), is closed with code 1012 and [`NO_LONGER_LEADS`]: the client
/// opens it again, at the new leader.
async fn relay(
    socket: WebSocket,
    session: Session,
    mode: Mode,
    Within {
        close: close_within,
        send: send_within,
    }: Within,
    leads: impl Fn() -> bool,
) -> (&'static str, usize, usize) {
    let (mut sink, mut stream) = socket.split();
    let Session { input, mut output } = session;
    let (mut typed, mut shown) = (0, 0);
    let from_client = async {
        let mut budget = Budget::new();
        loop {
            let m = match tokio::time::timeout(IDLE, stream.next()).await {
                Err(_) => return "idle",
                Ok(Some(Ok(m))) => m,
                Ok(_) => return BY_THE_CLIENT,
            };
            let data: Vec<u8> = match m {
                Message::Binary(b) => b.into(),
                Message::Text(t) => t.as_str().as_bytes().to_vec(),
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => return BY_THE_CLIENT,
            };
            if mode == Mode::Watch || data.is_empty() {
                continue;
            }
            budget.take(data.len()).await;
            typed += data.len();
            if input.send(data).await.is_err() {
                return BY_THE_NODE;
            }
        }
    };
    let to_client = async {
        while let Some(data) = output.recv().await {
            shown += data.len();
            let sent = tokio::time::timeout(send_within, sink.send(Message::Binary(data.into())));
            match sent.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return send_failed(&e),
                Err(_) => return NOT_READING,
            }
        }
        BY_THE_NODE
    };
    let lost = async {
        let mut tick = tokio::time::interval(LEADS_EVERY);
        loop {
            tick.tick().await;
            if !leads() {
                return NO_LONGER_LEADS;
            }
        }
    };
    let end = tokio::select! {
        e = from_client => e,
        e = to_client => e,
        e = lost => e,
    };
    let (end, code) = match end {
        BY_THE_NODE if !lost_within(&leads, NODE_CLOSE_SETTLE).await => (end, close_code::NORMAL),
        BY_THE_NODE | NO_LONGER_LEADS => (NO_LONGER_LEADS, close_code::RESTART),
        _ => (end, close_code::NORMAL),
    };
    // The node's side is released first, whatever the client does with the close.
    drop((input, output));
    let close = Message::Close(Some(CloseFrame {
        code,
        reason: end.into(),
    }));
    let _ = tokio::time::timeout(close_within, sink.send(close)).await;
    (end, typed, shown)
}

/// Whether `leads` says no within `within`: a session whose node closed it, at a leader change,
/// may see it before this controller does.
async fn lost_within(leads: &impl Fn() -> bool, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    while leads() {
        if tokio::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(NODE_CLOSE_LOOK).await;
    }
    true
}

/// Why a session ends when a send to the client failed: [`NOT_READING`] when the write buffer is
/// full, else the connection is gone. axum passes tungstenite's error on; the `tungstenite`
/// dependency is the version axum's own `tokio-tungstenite` uses, so the error can be told apart.
fn send_failed(e: &axum::Error) -> &'static str {
    use std::error::Error as _;
    match e.source().and_then(|e| e.downcast_ref()) {
        Some(tungstenite::Error::WriteBufferFull(_)) => NOT_READING,
        _ => BY_THE_CLIENT,
    }
}

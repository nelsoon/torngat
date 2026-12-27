//! An instance's serial console: the end of its log (console output), and interactive sessions
//! over a WebSocket, through its node.
//!
//! What the guest wrote, as it wrote it: bytes that a terminal may take as control sequences.
//! Console output is served as `application/octet-stream`, never as a page; sessions send it as
//! binary messages.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::rejection::QueryRejection;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{Extension, Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use torngat_api::{Name, Scope};
use torngat_seam::channel::consoles::{Client, Cut, Held, InstancePath, Refused};
use uuid::Uuid;

use crate::answer::{Stream, Upgrade};
use crate::auth::{Authorized, due};
use crate::crud::jitter;
use crate::handlers::{load_instance, name, resource_path};
use crate::shares::{CONSOLES_OF_ONE, OUTPUTS_OF_ONE, Place, Share, Shares};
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
    #[error("too many console sessions")]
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

/// Reaches instances' consoles on their nodes, one of two ways: the program that holds the links to
/// the nodes finds the node itself ([`Consoles::new`]); the customers' program asks that one, and
/// reads nothing of a node ([`Consoles::by_channel`], #571).
#[derive(Clone)]
pub struct Consoles {
    way: Way,
    within: Within,
    /// For tests: told why each session ended ([`Consoles::with_ended`]).
    ended: Option<Arc<Ended>>,
}

type Ended = dyn Fn(&'static str) + Send + Sync;

#[derive(Clone)]
enum Way {
    /// Reads the end of a console log `(node, instance uid, max bytes)`, and opens a session
    /// `(node, instance uid, may type)`. The node is asked by its id ([`ConsoleNode`]).
    Nodes { read: Arc<Read>, open: Arc<Open> },
    /// Names the instance to the node-facing program, which finds its node. All customers share what it
    /// serves at once, each organization its share of the sessions and of the outputs.
    Channel {
        client: Arc<Client>,
        sessions: Shares,
        outputs: Shares,
    },
}

/// A session that was opened.
struct Opened {
    session: Session,
    /// Its node's name, where it was found here.
    node: Option<Name>,
    /// Whether the node-facing program was lost under it: never, where there is none between.
    cut: Cut,
    /// Its place in its organization's share, until it ended.
    share: Option<Share>,
}

/// The organization, the project and the instance in a request's path.
type Names = (String, String, String);

/// The times of a session: how long it stays open without a message from its client ([`IDLE`]), how
/// long its close frame and one send to its client may take, how often its
/// caller is checked again ([`CHECK_EVERY`]), also after a check without an answer ([`CHECK_AGAIN`]),
/// and how long it stays open without one ([`UNCHECKED_AT_MOST`]).
#[derive(Clone, Copy)]
struct Within {
    idle: Duration,
    close: Duration,
    send: Duration,
    check: Duration,
    again: Duration,
    unchecked: Duration,
}

impl std::fmt::Debug for Consoles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Consoles")
    }
}

impl Consoles {
    /// The consoles of the nodes this program reaches: the node is found in the records, on the
    /// request's own handle.
    pub fn new<R, O>(
        read: impl Fn(ConsoleNode, Uuid, u32) -> R + Send + Sync + 'static,
        open: impl Fn(ConsoleNode, Uuid, bool) -> O + Send + Sync + 'static,
    ) -> Self
    where
        R: Future<Output = Result<Vec<u8>, ConsoleError>> + Send + 'static,
        O: Future<Output = Result<Session, ConsoleError>> + Send + 'static,
    {
        Self::of(Way::Nodes {
            read: Arc::new(move |n, u, b| Box::pin(read(n, u, b))),
            open: Arc::new(move |n, u, w| Box::pin(open(n, u, w))),
        })
    }

    /// The consoles that the node-facing program serves on the local channel. It is told the
    /// instance's names and id; no record of a node is read here.
    pub fn by_channel(client: Client) -> Self {
        Self::of(Way::Channel {
            client: Arc::new(client),
            sessions: Shares::new(Place::Console, CONSOLES_OF_ONE),
            outputs: Shares::new(Place::ConsoleOutput, OUTPUTS_OF_ONE),
        })
    }

    fn of(way: Way) -> Self {
        Self {
            way,
            within: Within {
                idle: IDLE,
                close: CLOSE_WITHIN,
                send: SEND_WITHIN,
                check: CHECK_EVERY,
                again: CHECK_AGAIN,
                unchecked: UNCHECKED_AT_MOST,
            },
            ended: None,
        }
    }

    /// Whether they are asked for on the local channel.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn are_by_channel(&self) -> bool {
        matches!(self.way, Way::Channel { .. })
    }

    /// The end of the console log of the instance `at`, at most `bytes`.
    async fn output(&self, st: &AppState, at: &Names, bytes: u32) -> Result<Vec<u8>, ApiError> {
        match &self.way {
            Way::Nodes { read, .. } => {
                let (node, uid) = placed(st, at).await?;
                read(node, uid, bytes).await.map_err(api_error)
            }
            Way::Channel {
                client, outputs, ..
            } => {
                let of = named(st, at).await?;
                let _share = outputs.take(&of.org)?;
                let output = client.output(&of, bytes).await;
                output.map_err(|r| channel_error(r, of))
            }
        }
    }

    /// A session on the instance `at`.
    async fn open(&self, st: &AppState, at: &Names, may_type: bool) -> Result<Opened, ApiError> {
        match &self.way {
            Way::Nodes { open, .. } => {
                let (node, uid) = placed(st, at).await?;
                let name = node.name.clone();
                let session = open(node, uid, may_type).await.map_err(api_error)?;
                Ok(Opened {
                    session,
                    node: Some(name),
                    cut: Cut::default(),
                    share: None,
                })
            }
            Way::Channel {
                client, sessions, ..
            } => {
                let of = named(st, at).await?;
                let share = sessions.take(&of.org)?;
                let held = client.open(&of, may_type).await;
                let Held { input, output, cut } = held.map_err(|r| channel_error(r, of))?;
                Ok(Opened {
                    session: Session { input, output },
                    node: None,
                    cut,
                    share: Some(share),
                })
            }
        }
    }

    /// For tests: how long a session stays open without a message from its client ([`IDLE`] by
    /// default).
    #[cfg(test)]
    pub(crate) fn with_idle(mut self, idle: Duration) -> Self {
        self.within.idle = idle;
        self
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

    /// For tests: how often a session's caller is checked again ([`CHECK_EVERY`] by default), also
    /// after a check without an answer ([`CHECK_AGAIN`]), and how long one stays open without one
    /// ([`UNCHECKED_AT_MOST`]).
    #[cfg(test)]
    pub(crate) fn with_checks(
        mut self,
        check: Duration,
        again: Duration,
        unchecked: Duration,
    ) -> Self {
        self.within = Within {
            check,
            again,
            unchecked,
            ..self.within
        };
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
            ApiError::Aborted("too many console sessions are open: retry later".into())
        }
        ConsoleError::NoConsole => ApiError::FailedPrecondition(
            "the instance has no interactive console: stop and start it".into(),
        ),
        ConsoleError::Failed(e) => ApiError::Internal(e),
    }
}

/// What a client is told of a refusal on the channel to a console of `of`: what it is told where the
/// node is found here, and nothing of the platform's programs.
fn channel_error(r: Refused, of: InstancePath) -> ApiError {
    match r {
        Refused::Unreachable => api_error(ConsoleError::Unreachable),
        Refused::Busy => {
            static LAST: Mutex<Option<Instant>> = Mutex::new(None);
            if due(&LAST) {
                tracing::warn!("no place on the local channel for one more console");
            }
            ApiError::Unavailable
        }
        Refused::Taken => api_error(ConsoleError::Taken),
        Refused::Full => api_error(ConsoleError::Full),
        Refused::NoConsole => api_error(ConsoleError::NoConsole),
        // Deleted, or made again under its names, since its record was read here.
        Refused::NotFound => {
            let (org, project) = (of.org, of.project);
            let scope = Scope::Project { org, project };
            ApiError::NotFound(resource_path(&scope, "instances", &of.instance))
        }
        Refused::NotPlaced => not_placed(),
        Refused::NoNode => on_no_node(),
        Refused::Failed => api_error(ConsoleError::Failed(r.to_string())),
    }
}

fn not_placed() -> ApiError {
    ApiError::FailedPrecondition("the instance is not on a node yet: no console".into())
}

fn on_no_node() -> ApiError {
    ApiError::FailedPrecondition(
        "the instance is on no node (its node no longer exists, or it has no node id): no \
         console"
            .into(),
    )
}

/// The instance `at` as the channel is asked for it: by the names of the request, which its caller
/// was let in on, never by those its record says of itself, and by its id.
async fn named(st: &AppState, at: &Names) -> Result<InstancePath, ApiError> {
    let (org, project, instance) = at;
    let inst = load_instance(st, org, project, instance).await?;
    Ok(InstancePath {
        org: name("organization", org)?,
        project: name("project", project)?,
        instance: name("instance", instance)?,
        uid: Some(inst.metadata.uid),
    })
}

/// The node an instance is on (its name and id), and the instance's uid: only while the node
/// record of that name holds the instance's `node_uid` (#181). The node's link is then asked by
/// that id, so that a console is never asked of another node of the name.
async fn placed(st: &AppState, at: &Names) -> Result<(ConsoleNode, Uuid), ApiError> {
    let (org, project, instance) = at;
    let inst = load_instance(st, org, project, instance).await?;
    let node = inst.status.node.ok_or_else(not_placed)?;
    let current = crate::handlers::node_uid(st, &node).await?;
    let Some(uid) = inst.status.node_uid.filter(|u| Some(*u) == current) else {
        return Err(on_no_node());
    };
    Ok((ConsoleNode { name: node, uid }, inst.metadata.uid))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct OutputQuery {
    bytes: Option<u32>,
}

pub async fn get_console_output(
    State(st): State<AppState>,
    Path(at): Path<Names>,
    q: Result<Query<OutputQuery>, QueryRejection>,
) -> Result<Stream, ApiError> {
    let Query(q) = q.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let bytes = q.bytes.unwrap_or(DEFAULT_BYTES);
    if !(1..=MAX_BYTES).contains(&bytes) {
        return Err(ApiError::InvalidArgument(format!(
            "bytes must be from 1 to {MAX_BYTES}"
        )));
    }
    let out = st.consoles.output(&st, &at, bytes).await?;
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
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "describe", schemars(inline))]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// May type: one session at a time.
    #[default]
    Interactive,
    /// Only sees the output.
    Watch,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct SessionQuery {
    #[serde(default)]
    mode: Mode,
}

/// `GET .../instances/{name}/console`, upgraded to a WebSocket: binary (or text) messages from
/// the client are typed on the console, binary messages to it are what the guest writes.
pub async fn console_session(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(at): Path<Names>,
    q: Result<Query<SessionQuery>, QueryRejection>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Upgrade, ApiError> {
    let let_in = tokio::time::Instant::now();
    let Query(q) = q.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let ws = ws.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    // Opened before the upgrade: refusals are plain HTTP errors.
    let may_type = q.mode == Mode::Interactive;
    let Opened {
        session,
        node,
        cut,
        share,
    } = st.consoles.open(&st, &at, may_type).await?;
    let (org, project, instance) = at;
    let what = format!("orgs/{org}/projects/{project}/instances/{instance}");
    let node = node.as_ref().map(tracing::field::display);
    tracing::info!(instance = %what, node, mode = ?q.mode, "console session opened");
    let told = st.consoles.ended.clone();
    // What was typed is never logged: only how much.
    let closed = move |since: tokio::time::Instant,
                       (end, typed, shown): (&'static str, usize, usize)| {
        tracing::info!(
            instance = %what, mode = ?q.mode, seconds = since.elapsed().as_secs(),
            bytes_in = typed, bytes_out = shown, end, "console session closed"
        );
        if let Some(told) = &told {
            told(end);
        }
    };
    let never_begun = closed.clone();
    let upgraded = ws
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .write_buffer_size(WRITE_BUFFER)
        .max_write_buffer_size(MAX_WRITE_BUFFER)
        .on_failed_upgrade(move |_| never_begun(let_in, (NOT_BEGUN, 0, 0)))
        .on_upgrade(move |socket| async move {
            let started = tokio::time::Instant::now();
            let since = started.into_std();
            let within = st.consoles.within;
            let refused = refused(&by, let_in, within);
            let leads = || leads(&st, since);
            let (end, typed, shown) =
                relay(socket, session, cut, q.mode, within, leads, refused).await;
            drop(share);
            // What was typed is never logged: only how much.
            tracing::info!(
                instance = %what, mode = ?q.mode, seconds = started.elapsed().as_secs(),
                bytes_in = typed, bytes_out = shown, end, "console session closed"
            );
            if let Some(ended) = &st.consoles.ended {
                ended(end);
            }
        });
    Ok(Upgrade(upgraded))
}

/// How often a session looks whether its controller still leads.
pub const LEADS_EVERY: Duration = Duration::from_millis(500);

/// How often, at least, a session's caller is checked again as at its opening: their credential, then
/// the permission. Each wait is up to a quarter shorter, by chance, so that sessions opened together
/// are not all checked together.
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// The same after a check that had no answer, each wait up to half shorter: 5 to 10 s, and
/// [`CHECK_EVERY`] again once there is an answer. Of 64 sessions whose store fails at once that is
/// about 9 checks a second, 13 at most, in place of one, until they end or it answers.
const CHECK_AGAIN: Duration = Duration::from_secs(10);

/// How long a session stays open from its caller's last good check on, while nobody can tell whether
/// they still may use the console: the store does not answer, or there is no place free for the read.
/// That is for a controller that still leads and has it confirmed: any other ends its sessions much
/// sooner ([`leads`]). Long enough for a few more checks after the first without an answer, and no
/// longer, as somebody whose access was taken away can type until then.
const UNCHECKED_AT_MOST: Duration = Duration::from_secs(2 * 60);

/// Why a session ends when what it was opened with is no good any more, sent with close code 1008
/// (policy), as [`NOT_ALLOWED`].
pub(crate) const SIGNED_OUT: &str =
    "your session or your key has ended, or your key was removed or disabled: sign in again";

/// Why a session ends when its caller may not use the console any more, or when that cannot be decided
/// and waiting would not help.
pub(crate) const NOT_ALLOWED: &str = "you may no longer use this console: open it again to see why";

/// Why a session ends after [`UNCHECKED_AT_MOST`], sent with close code 1013 (try again later).
pub(crate) const NOT_CHECKED: &str =
    "whether you may still use this console could not be checked: open it again later";

/// Why a session ends when the node closed its side.
const BY_THE_NODE: &str = "closed by the node";

/// Why a session ends when what is between the API and the node ended under it (the node-facing
/// program: [`Cut`]), sent with close code 1012 (service restart): neither the node nor its guest did.
pub(crate) const CUT_OFF: &str = "the console was cut off: open the session again";

/// Why a session ends when the client closed it, or its connection is gone.
const BY_THE_CLIENT: &str = "closed by the client";

/// Why a session ends that never began: its client did not take the answer that opens it, or left.
pub(crate) const NOT_BEGUN: &str = "never begun: the client did not take the answer";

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

/// `longest`, or by chance up to the part `less` of it shorter.
fn up_to(longest: Duration, less: f64) -> Duration {
    longest.mul_f64(1.0 - less * (jitter() as f64 / u64::MAX as f64))
}

/// Ends when the caller `by`, let in at `let_in`, may not use the console any more, with why: at the end
/// of what they signed in with, or at the first check that does not let them on. A check that the store
/// does not answer is soon made again (`within.again`), until `within.unchecked` after the last good one
/// began; one that has no answer for another reason lets nobody on.
async fn refused(by: &Authorized, let_in: tokio::time::Instant, within: Within) -> &'static str {
    let checks = async {
        let regular = || up_to(within.check, 0.25);
        let (mut held, mut wait) = (let_in, regular());
        loop {
            let check = async {
                tokio::time::sleep(wait).await;
                (tokio::time::Instant::now(), by.still().await)
            };
            match tokio::time::timeout_at(held + within.unchecked, check).await {
                Ok((began, Ok(()))) => (held, wait) = (began, regular()),
                Ok((_, Err(e))) if e.is_unanswered() => wait = up_to(within.again, 0.5),
                Ok((
                    _,
                    Err(
                        ApiError::Unauthenticated
                        | ApiError::SessionEnded
                        | ApiError::AccountDisabled
                        | ApiError::KeyExpired,
                    ),
                )) => {
                    return SIGNED_OUT;
                }
                Ok((_, Err(_))) => return NOT_ALLOWED,
                Err(_) => return NOT_CHECKED,
            }
        }
    };
    tokio::select! {
        why = checks => why,
        () = by.signed_in_until() => SIGNED_OUT,
    }
}

/// Passes messages each way on its own until either end closes, the client is idle or does not read
/// a send within `send_within` ([`SEND_WITHIN`] by default), `leads` says no more (looked at
/// every [`LEADS_EVERY`]), or `refused` ends ([`refused`]), then drops the session (the node's side
/// closes) and closes the socket with why, within [`CLOSE_WITHIN`]; returns why and the bytes typed
/// and shown. A session that ends because this controller no longer leads, or whose node closed it
/// and this controller no longer leads within [`NODE_CLOSE_SETTLE`] (the node ends its sessions with
/// its controller session, as at a leader change), is closed with code 1012 and
/// [`NO_LONGER_LEADS`]: the client opens it again, at the new leader. So is one that was `cut`, with
/// [`CUT_OFF`]. A client that closed is answered with its own code, within [`CLOSE_WITHIN`] too.
async fn relay(
    socket: WebSocket,
    session: Session,
    cut: Cut,
    mode: Mode,
    Within {
        idle,
        close: close_within,
        send: send_within,
        ..
    }: Within,
    leads: impl Fn() -> bool,
    refused: impl Future<Output = &'static str>,
) -> (&'static str, usize, usize) {
    let (mut sink, mut stream) = socket.split();
    let Session { input, mut output } = session;
    let (mut typed, mut shown) = (0, 0);
    let from_client = async {
        let mut budget = Budget::new();
        loop {
            let m = match tokio::time::timeout(idle, stream.next()).await {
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
        e = refused => e,
    };
    let (end, code) = match end {
        BY_THE_NODE if cut.is_cut() => (CUT_OFF, close_code::RESTART),
        BY_THE_NODE if !lost_within(&leads, NODE_CLOSE_SETTLE).await => (end, close_code::NORMAL),
        BY_THE_NODE | NO_LONGER_LEADS => (NO_LONGER_LEADS, close_code::RESTART),
        SIGNED_OUT | NOT_ALLOWED => (end, close_code::POLICY),
        NOT_CHECKED => (end, close_code::AGAIN),
        _ => (end, close_code::NORMAL),
    };
    // The node's side is released first, whatever the client does with the close.
    drop((input, output));
    let close = Message::Close(Some(CloseFrame {
        code,
        reason: end.into(),
    }));
    let closing = async {
        // Refused once the client closed: the answer to its close, with its own code, was made as that
        // was read, and goes with a flush.
        if sink.send(close).await.is_err() && end == BY_THE_CLIENT {
            let _ = sink.flush().await;
        }
    };
    let _ = tokio::time::timeout(close_within, closing).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The times that `docs/SECURITY-NOTES.md` and the user guide state.
    #[test]
    fn the_times_of_a_session_are_pinned() {
        let consoles = Consoles::new(
            |_, _, _| async { Err(ConsoleError::Unreachable) },
            |_, _, _| async { Err(ConsoleError::Unreachable) },
        );
        let Within {
            idle,
            close,
            send,
            check,
            again,
            unchecked,
        } = consoles.within;
        let times = [close, send, check, again, unchecked].map(|t| t.as_millis());
        assert_eq!(times, [1_000, 30_000, 60_000, 10_000, 120_000]);
        assert_eq!(idle.as_secs(), 30 * 60);
    }

    /// Each wait is of its range, and they are spread over it.
    #[test]
    fn the_waits_between_checks_are_spread() {
        for (longest, less, shortest) in [(CHECK_EVERY, 0.25, 45.0), (CHECK_AGAIN, 0.5, 5.0)] {
            let waits = [(); 1000].map(|()| up_to(longest, less).as_secs_f64());
            let longest = longest.as_secs_f64();
            assert!(waits.iter().all(|w| (shortest..=longest).contains(w)));
            let middle = f64::midpoint(shortest, longest);
            assert!(waits.iter().any(|w| *w < middle));
            assert!(waits.iter().any(|w| *w > middle));
        }
    }
}

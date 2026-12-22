//! The liveness stream's client: the scheduling program's side, its table of the nodes heard.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tonic::transport::Endpoint;
use torngat_proto::heard::{
    HEARD_PROTOCOL, HEARD_PROTOCOL_HEADER, HEARD_RELEASE_HEADER, REPLACED, v1,
};
use uuid::Uuid;

use super::{Ended, Fault, MAX_TABLE, STATE_EVERY, TIMING, Timing, instant, to_wire};
use crate::SchedulerStatusHandle;
use crate::server::RELEASE;
use crate::wire::Wire;

/// The flow-control window the client gives the server, per call and per connection: what the
/// server can have sent that the scheduling program has not read, beyond one message and the
/// transport's own buffers. A full batch is larger: it is paced by it.
const WINDOW: u32 = 64 << 10;

/// Where the serving program serves the liveness stream, and the user it must run as.
#[derive(Debug, Clone)]
pub struct Config {
    pub path: PathBuf,
    /// The serving program's user, which the socket's server must be.
    pub server_uid: u32,
}

/// What the client heard.
#[derive(Debug, Default)]
struct Seen {
    /// The opening of the call open, on this process's clock; `None` while it cannot tell.
    opened: Option<Instant>,
    /// The last opening, also of a call that ended: the next one is later.
    last: Option<Instant>,
    /// When the last message of the call open was taken, on the real clock.
    taken: Option<Instant>,
    heard: HashMap<Uuid, Instant>,
    /// The openings so far.
    openings: u64,
}

impl Seen {
    /// It cannot tell: no opening, no node heard.
    fn blind(&mut self) {
        self.opened = None;
        self.heard.clear();
    }
}

#[derive(Debug)]
struct Shared {
    seen: Mutex<Seen>,
    ended: tokio::sync::watch::Sender<Option<Ended>>,
    /// [`Timing::stale_after`].
    stale_after: Duration,
}

impl Shared {
    /// What it heard, made blind first if the call's last message is stale: a program that was
    /// not run for a while cannot tell before its reader breaks the call.
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.opened.is_some() && seen.taken.is_none_or(|t| t.elapsed() > self.stale_after) {
            seen.blind();
        }
        seen
    }

    /// A call's table is whole: it is the table, opened at `at` (later than the last opening).
    /// Logged each time: at each, the scheduler's hold and the minute before a node is offline
    /// start again.
    fn open(&self, table: HashMap<Uuid, Instant>, at: Instant) {
        let mut seen = self.seen();
        let at = match seen.last {
            Some(l) if at <= l => l + Duration::from_nanos(1),
            _ => at,
        };
        *seen = Seen {
            opened: Some(at),
            last: Some(at),
            taken: Some(Instant::now()),
            heard: table,
            openings: seen.openings + 1,
        };
        tracing::info!(
            openings = seen.openings,
            nodes = seen.heard.len(),
            "the liveness stream opened: placements and offline marks count from now"
        );
    }

    /// A batch of the call open, merged; `false` if it can no longer tell (the call is stale) or
    /// the table would hold more than [`MAX_TABLE`] nodes: the call ends.
    fn merge(&self, nodes: Vec<(Uuid, Instant)>) -> bool {
        let mut seen = self.seen();
        if seen.opened.is_none() || !merge(&mut seen.heard, nodes) {
            return false;
        }
        seen.taken = Some(Instant::now());
        true
    }

    /// No call is open: it cannot tell.
    fn blind(&self) {
        self.seen().blind();
    }
}

/// `nodes` merged into `table`: each node's later time; `false` once it holds more than
/// [`MAX_TABLE`] nodes.
fn merge(table: &mut HashMap<Uuid, Instant>, nodes: Vec<(Uuid, Instant)>) -> bool {
    for (id, at) in nodes {
        let t = table.entry(id).or_insert(at);
        *t = (*t).max(at);
    }
    let held = table.len() <= MAX_TABLE;
    if !held {
        tracing::warn!(
            "the liveness stream sent more nodes than the client holds: it is called again"
        );
    }
    held
}

/// Aborts a task when dropped: the client's, when the last [`Listener`] is dropped; a call's
/// sending of states, when the call ends.
#[derive(Debug)]
struct Task(tokio::task::AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The scheduling program's client of the liveness stream: when each node was last heard, and
/// since when that is known without a break. Cheap to clone: clones share one table and one task,
/// which ends when the last is dropped.
#[derive(Debug, Clone)]
pub struct Listener {
    shared: Arc<Shared>,
    _task: Arc<Task>,
}

impl Listener {
    /// Starts the client of the socket `config.path`, whose server must run as
    /// `config.server_uid`: it calls, and calls again after each break, until a fault or a newer
    /// call ends it ([`Listener::ended`]), or its task panics (`Fault::Panicked`). It sends the
    /// state of `state` after each `opened` and at each change. Must be called within a tokio runtime.
    pub fn start(config: Config, state: SchedulerStatusHandle) -> Self {
        Self::start_with(config, state, TIMING, Arc::new(Instant::now))
    }

    /// The same, with `timing` in place of [`TIMING`] and `clock` for its openings (tests: a
    /// controlled clock; never for its checks of a message's age, which read the real one).
    #[cfg(any(test, feature = "test-util"))]
    pub fn start_with_clock(
        config: Config,
        state: SchedulerStatusHandle,
        timing: Timing,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self::start_with(config, state, timing, clock)
    }

    fn start_with(
        config: Config,
        state: SchedulerStatusHandle,
        timing: Timing,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        let shared = Arc::new(Shared {
            seen: Mutex::default(),
            ended: tokio::sync::watch::Sender::new(None),
            stale_after: timing.stale_after,
        });
        let task = tokio::spawn(run(shared.clone(), config, state, timing, clock));
        let abort = task.abort_handle();
        let watched = shared.clone();
        // A panic ends it for good, as a fault; an abort (the last listener dropped) ends nothing
        // anyone waits on.
        tokio::spawn(async move {
            if task.await.is_err_and(|e| e.is_panic()) {
                watched.blind();
                watched
                    .ended
                    .send_replace(Some(Ended::Fault(Fault::Panicked)));
            }
        });
        Self {
            shared,
            _task: Arc::new(Task(abort)),
        }
    }

    /// Since when it has listened without a break: the opening of the call open; `None` while it
    /// cannot tell (no call, one before its `opened`, or one whose last message is older than
    /// [`Timing::stale_after`]). Never earlier than an opening it gave
    /// before.
    pub fn since(&self) -> Option<Instant> {
        self.shared.seen().opened
    }

    /// When the node of id `node` was last heard, if it was and the client can tell.
    pub fn last_heard(&self, node: Uuid) -> Option<Instant> {
        let seen = self.shared.seen();
        seen.opened.and(seen.heard.get(&node).copied())
    }

    /// Why it stopped for good, once it did.
    pub async fn ended(&self) -> Ended {
        let mut ended = self.shared.ended.subscribe();
        match ended.wait_for(Option::is_some).await {
            Ok(e) => e.clone().unwrap_or(Ended::Replaced),
            // The sender is the shared state's, held here.
            Err(_) => Ended::Replaced,
        }
    }
}

/// How one call ended.
enum Done {
    /// Broken (a status, a lost connection, a stale or a malformed message): called again, after
    /// a back-off that starts again if it had opened.
    Broken { opened: bool },
    /// For good.
    Ended(Ended),
}

/// The client's loop: a call, and another after each break, until one ends it for good.
async fn run(
    shared: Arc<Shared>,
    config: Config,
    state: SchedulerStatusHandle,
    timing: Timing,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
) {
    let (least, most) = timing.backoff;
    let mut backoff = least;
    loop {
        let done = call(&shared, &config, &state, timing, &*clock).await;
        shared.blind();
        match done {
            Done::Ended(e) => {
                tracing::warn!(ended = ?e, "the liveness stream ended for good");
                shared.ended.send_replace(Some(e));
                return;
            }
            Done::Broken { opened } => {
                if opened {
                    backoff = least;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(most);
            }
        }
    }
}

/// What a status in place of a message means.
fn ended_by(status: &Status, opened: bool) -> Done {
    match status.code() {
        tonic::Code::FailedPrecondition => {
            Done::Ended(Ended::Fault(Fault::Version(status.message().to_owned())))
        }
        tonic::Code::Aborted if status.message() == REPLACED => Done::Ended(Ended::Replaced),
        _ => Done::Broken { opened },
    }
}

/// Sends the scheduler's state of `state` at each `opened` (`resend`) and at each change, at most
/// one each [`STATE_EVERY`], the changes between coalesced; nothing before the first `opened`.
async fn states(state: SchedulerStatusHandle, up: mpsc::Sender<v1::Says>, resend: Arc<Notify>) {
    let mut changes = state.changes();
    resend.notified().await;
    loop {
        let now = changes.borrow_and_update().clone();
        if let Some(state) = to_wire(now.as_ref()) {
            let said = v1::Says {
                message: Some(v1::says::Message::State(state)),
            };
            if up.send(said).await.is_err() {
                return;
            }
        }
        tokio::time::sleep(STATE_EVERY).await;
        tokio::select! {
            changed = changes.changed() => if changed.is_err() { return },
            () = resend.notified() => {}
        }
    }
}

/// Adds the protocol number and the release to the call.
#[derive(Clone, Copy)]
struct Naming;

impl tonic::service::Interceptor for Naming {
    fn call(&mut self, mut request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        let metadata = request.metadata_mut();
        metadata.insert(
            HEARD_PROTOCOL_HEADER,
            tonic::metadata::MetadataValue::from(HEARD_PROTOCOL),
        );
        metadata.insert(
            HEARD_RELEASE_HEADER,
            tonic::metadata::MetadataValue::from_static(RELEASE),
        );
        Ok(request)
    }
}

/// One call: connects (the server checked to be `config.server_uid`), opens the call, takes the
/// opening whole, then each batch, until the call breaks or ends.
async fn call(
    shared: &Shared,
    config: &Config,
    state: &SchedulerStatusHandle,
    timing: Timing,
    clock: &(dyn Fn() -> Instant + Send + Sync),
) -> Done {
    let broken = Done::Broken { opened: false };
    let (path, server_uid) = (config.path.clone(), config.server_uid);
    let wrong = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_wrong = wrong.clone();
    let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let path = path.clone();
        let wrong = seen_wrong.clone();
        async move {
            let stream = UnixStream::connect(&path).await?;
            if stream.peer_cred()?.uid() != server_uid {
                wrong.store(true, std::sync::atomic::Ordering::Release);
                return Err(std::io::Error::other(Fault::WrongServer));
            }
            Ok::<_, std::io::Error>(TokioIo::new(stream))
        }
    });
    // The URI is not used: the connector dials the socket.
    let channel = match Endpoint::from_static("http://heard.invalid")
        .http2_keep_alive_interval(torngat_proto::http2::KEEPALIVE_INTERVAL)
        .keep_alive_timeout(torngat_proto::http2::KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(WINDOW)
        .initial_connection_window_size(WINDOW)
        .connect_with_connector(connector)
        .await
    {
        Ok(c) => c,
        Err(_) if wrong.load(std::sync::atomic::Ordering::Acquire) => {
            return Done::Ended(Ended::Fault(Fault::WrongServer));
        }
        Err(_) => return broken,
    };
    let mut client = v1::heard_client::HeardClient::with_interceptor(channel, Naming);
    let (up, rx) = mpsc::channel(1);
    let resend = Arc::new(Notify::new());
    let _sending = Task(tokio::spawn(states(state.clone(), up, resend.clone())).abort_handle());
    let mut down = match client.listen(ReceiverStream::new(rx)).await {
        Ok(r) => r.into_inner(),
        Err(s) => return ended_by(&s, false),
    };
    let mut table: HashMap<Uuid, Instant> = HashMap::new();
    let mut first = true;
    let mut opened = false;
    loop {
        let message = match tokio::time::timeout(timing.stale_after, down.message()).await {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) => return Done::Broken { opened },
            Ok(Err(s)) => return ended_by(&s, opened),
            Err(_) => {
                tracing::warn!("the liveness stream said nothing in time: it is called again");
                return Done::Broken { opened };
            }
        };
        use v1::hears::Message;
        match (message.message, first, opened) {
            (Some(Message::Opening(_)), true, _) => {}
            (Some(Message::Nodes(n)), false, _) => {
                let Some(nodes) = fresh(n, timing) else {
                    return Done::Broken { opened };
                };
                let merged = if opened {
                    shared.merge(nodes)
                } else {
                    merge(&mut table, nodes)
                };
                if !merged {
                    return Done::Broken { opened };
                }
            }
            (Some(Message::Opened(_)), false, false) => {
                shared.open(std::mem::take(&mut table), clock());
                opened = true;
                resend.notify_one();
            }
            _ => {
                tracing::warn!(
                    "the liveness stream said what this version cannot read, or out \
                    of order: it is called again"
                );
                return Done::Broken { opened };
            }
        }
        first = false;
    }
}

/// The nodes of the batch `n`, as instants of this process; `None` for a batch sent more than
/// [`Timing::stale_after`] ago, one sent or with a node heard more than [`Timing::ahead`] ahead
/// of this process's clock (a time `merge` keeps would stick), or one that does not convert (a
/// node id that is not 16 bytes, a stamp that is not an instant).
fn fresh(n: v1::Nodes, timing: Timing) -> Option<Vec<(Uuid, Instant)>> {
    let now = Instant::now();
    let ahead = |at: Instant| {
        let ahead = at > now + timing.ahead;
        if ahead {
            tracing::warn!("the liveness stream sent a time from the future: it is called again");
        }
        ahead
    };
    let sent = instant(n.sent)?;
    if ahead(sent) {
        return None;
    }
    if now.saturating_duration_since(sent) > timing.stale_after {
        tracing::warn!("the liveness stream sent a stale batch: it is called again");
        return None;
    }
    n.nodes
        .into_iter()
        .map(|node| {
            let heard = instant(node.heard).filter(|h| !ahead(*h))?;
            Some((Uuid::from_wire(node.id).ok()?, heard))
        })
        .collect()
}

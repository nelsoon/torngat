//! The liveness stream's server: the serving program's side (`Heard.Listen`).

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use torngat_proto::heard::{
    HEARD_PROTOCOL, HEARD_PROTOCOL_HEADER, HEARD_RELEASE_HEADER, MAX_NODES, REPLACED, v1,
};
use torngat_proto::http2::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, MAX_HEADER_LIST_BYTES, MAX_LOCAL_ERROR_RESETS,
    MAX_PENDING_ACCEPT_RESETS,
};
use uuid::Uuid;

use super::{MAX_STATES_A_SECOND, TIMING, Table, Timing, checked, stamp};
use crate::SchedulerStatusHandle;
use crate::server::{RELEASE, Socket};

/// The least time between two warnings of states that failed their checks, and of calls ended for
/// heartbeats that may be missed.
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The serving program's side of the liveness stream: its table, and where the scheduler's state
/// is shown.
pub struct Server {
    table: Arc<dyn Table>,
    shown: SchedulerStatusHandle,
    timing: Timing,
    /// The release the call must name: [`RELEASE`].
    release: &'static str,
    /// The number of the last call: a newer one replaces the older.
    calls: tokio::sync::watch::Sender<u64>,
    stopping: tokio::sync::watch::Sender<bool>,
    /// When states that failed their checks were last warned of.
    warned: Mutex<Option<Instant>>,
    /// When a call ended at a gap was last warned of.
    warned_gap: Mutex<Option<Instant>>,
}

/// Whether to warn again, at most every [`WARN_EVERY`], of what `last` says when it was last warned
/// of.
fn warns(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|w| w.elapsed() >= WARN_EVERY);
    if due {
        *last = Some(Instant::now());
    }
    due
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

/// Checks the protocol number and the release a call names, before its body is decoded.
#[derive(Clone, Copy)]
struct Gate {
    release: &'static str,
}

impl tonic::service::Interceptor for Gate {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let header = |name| request.metadata().get(name).and_then(|v| v.to_str().ok());
        if header(HEARD_PROTOCOL_HEADER) != Some(HEARD_PROTOCOL.to_string().as_str())
            || header(HEARD_RELEASE_HEADER) != Some(self.release)
        {
            return Err(Status::failed_precondition(format!(
                "this liveness server speaks protocol {HEARD_PROTOCOL} of release {} only",
                self.release
            )));
        }
        Ok(request)
    }
}

impl Server {
    /// A server of `table`, showing the scheduler's state its call says in `shown`.
    pub fn new(table: Arc<dyn Table>, shown: SchedulerStatusHandle) -> Self {
        Self {
            table,
            shown,
            timing: TIMING,
            release: RELEASE,
            calls: tokio::sync::watch::Sender::new(0),
            stopping: tokio::sync::watch::Sender::new(false),
            warned: Mutex::new(None),
            warned_gap: Mutex::new(None),
        }
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// The same, naming `release` in place of [`RELEASE`] (tests).
    #[cfg(test)]
    pub(super) fn with_release(mut self, release: &'static str) -> Self {
        self.release = release;
        self
    }

    /// Serves `socket` (bound with [`Socket::bind_named`] and [`super::SOCKET_NAME`] for the
    /// scheduling program's user) until `stop` completes: then its call ends, every connection is
    /// cut, and its socket's file is removed (if it is still this server's).
    pub async fn serve(
        self,
        socket: Socket,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), tonic::transport::Error> {
        let bound = socket.bound();
        let shared = Arc::new(self);
        let stopping = shared.clone();
        let gate = Gate {
            release: shared.release,
        };
        let mut stopped = shared.stopping.subscribe();
        let service = v1::heard_server::HeardServer::with_interceptor(Listens(shared), gate);
        let cuts = Cuts::default();
        let incoming = socket.admit(cuts.clone().keep());
        let serve = tonic::transport::Server::builder()
            .http2_max_header_list_size(MAX_HEADER_LIST_BYTES)
            .http2_max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESETS))
            .http2_max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESETS))
            .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .max_concurrent_streams(4)
            .add_service(service)
            .serve_with_incoming_shutdown(ReceiverStream::new(incoming), async move {
                stop.await;
                stopping.stopping.send_replace(true);
            });
        tokio::pin!(serve);
        // Its call ends at once once stopped; a connection still open after a second is cut.
        let ended = tokio::select! {
            r = &mut serve => Some(r),
            _ = stopped.wait_for(|s| *s) => None,
        };
        let served = match ended {
            Some(r) => r,
            None => match tokio::time::timeout(std::time::Duration::from_secs(1), &mut serve).await
            {
                Ok(r) => r,
                Err(_) => {
                    cuts.cut_all();
                    serve.await
                }
            },
        };
        cuts.cut_all();
        bound.remove();
        served
    }

    /// A new call, in place of the one open: its number. Nothing is shown until it says a state:
    /// the state shown was the replaced call's.
    fn attach(&self) -> u64 {
        let mut call = 0;
        self.calls.send_modify(|c| {
            *c += 1;
            call = *c;
            // Under the calls' lock, as `show` reads it.
            self.shown.set(None);
        });
        call
    }

    /// Shows `status` if `call` is still the call open.
    fn show(&self, call: u64, status: Option<torngat_api::node::SchedulerStatus>) {
        // Read under the calls' lock: a newer call cannot attach meanwhile.
        let calls = self.calls.borrow();
        if *calls == call {
            self.shown.set(status);
        }
    }

    /// Warns of a state that failed its checks, at most once a minute.
    fn warn(&self, why: super::Unchecked) {
        if warns(&self.warned) {
            tracing::warn!(error = %why, "the scheduling program said a state that fails its checks: not shown");
        }
    }
}

/// The `Heard` service.
struct Listens(Arc<Server>);

/// A second handle on each connection's socket, to cut those still open when the server stops.
#[derive(Clone, Default)]
struct Cuts(Arc<Mutex<Vec<std::sync::Weak<std::os::unix::net::UnixStream>>>>);

impl Cuts {
    /// What the accept loop keeps of a connection admitted: its stream, and a handle on it held
    /// as long as the connection, listed here.
    fn keep(
        self,
    ) -> impl FnMut(
        tokio::net::UnixStream,
    )
        -> std::io::Result<(tokio::net::UnixStream, Arc<std::os::unix::net::UnixStream>)>
    + Send
    + 'static {
        move |stream| {
            let stream = stream.into_std()?;
            let handle = Arc::new(stream.try_clone()?);
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            all.retain(|c| c.strong_count() > 0);
            all.extend([Arc::downgrade(&handle)]);
            Ok((tokio::net::UnixStream::from_std(stream)?, handle))
        }
    }

    /// Cuts every connection still open.
    fn cut_all(&self) {
        let all = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        for c in all.iter().filter_map(std::sync::Weak::upgrade) {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The batch of `nodes` (at most [`MAX_NODES`]), stamped now.
fn batch(nodes: &[(Uuid, Instant)]) -> v1::Hears {
    v1::Hears {
        message: Some(v1::hears::Message::Nodes(v1::Nodes {
            sent: stamp(Instant::now()),
            nodes: nodes
                .iter()
                .map(|(id, at)| v1::Node {
                    id: id.as_bytes().to_vec(),
                    heard: stamp(*at),
                })
                .collect(),
        })),
    }
}

/// Why the table's side of a call ended.
enum Down {
    /// The transport did not take a message in time.
    NotTaken,
    /// The call is gone.
    Gone,
    /// The table cannot tell since when it listens, or tells another time than at the opening.
    Gap,
}

/// `Ok` while `table` has listened since `opened` without a break ([`Table::since`]).
fn unbroken(table: &dyn Table, opened: Instant) -> Result<(), Down> {
    (table.since() == Some(opened))
        .then_some(())
        .ok_or(Down::Gap)
}

/// Sends `message`, if the transport takes it within `within`.
async fn send(
    tx: &mpsc::Sender<Result<v1::Hears, Status>>,
    message: v1::Hears,
    within: std::time::Duration,
) -> Result<(), Down> {
    match tokio::time::timeout(within, tx.send(Ok(message))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(Down::Gone),
        Err(_) => Err(Down::NotTaken),
    }
}

/// Sends `nodes` in batches of at most [`MAX_NODES`]; one empty batch if there are none.
async fn send_nodes(
    tx: &mpsc::Sender<Result<v1::Hears, Status>>,
    nodes: &[(Uuid, Instant)],
    within: std::time::Duration,
) -> Result<(), Down> {
    if nodes.is_empty() {
        return send(tx, batch(&[]), within).await;
    }
    for chunk in nodes.chunks(MAX_NODES) {
        send(tx, batch(chunk), within).await?;
    }
    Ok(())
}

/// The table's side of a call: `opening`, the whole table, `opened`, then a batch every
/// [`Timing::batch_every`], each built once the last one was taken. The table is asked since when
/// it listens before it is read for the opening, and again after each reading and before
/// `opened`: a gap ends the call before anything read after it is sent as heard without one.
async fn down(
    tx: mpsc::Sender<Result<v1::Hears, Status>>,
    table: Arc<dyn Table>,
    timing: Timing,
) -> Down {
    let marker = |m| v1::Hears { message: Some(m) };
    let within = timing.take_within;
    let sent = async {
        use v1::hears::Message;
        let since = table.since().ok_or(Down::Gap)?;
        send(&tx, marker(Message::Opening(v1::Unit {})), within).await?;
        let (all, mut mark) = table.heard_after(0);
        send_nodes(&tx, &all, within).await?;
        unbroken(&*table, since)?;
        send(&tx, marker(Message::Opened(v1::Unit {})), within).await?;
        let mut every = tokio::time::interval(timing.batch_every);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        every.tick().await;
        loop {
            every.tick().await;
            let (heard, after) = table.heard_after(mark);
            mark = after;
            unbroken(&*table, since)?;
            send_nodes(&tx, &heard, within).await?;
        }
    };
    match sent.await {
        Ok(()) => Down::Gone,
        Err(d) => d,
    }
}

impl Server {
    /// The scheduling program's side of call `call`: each state, checked and shown; it ends the
    /// call when it ends or fails, or with `RESOURCE_EXHAUSTED` past [`MAX_STATES_A_SECOND`].
    async fn up(&self, call: u64, mut says: Streaming<v1::Says>) -> Option<Status> {
        let mut last: VecDeque<Instant> = VecDeque::with_capacity(MAX_STATES_A_SECOND);
        loop {
            let said = match says.message().await {
                Ok(Some(s)) => s,
                Ok(None) => return None,
                Err(s) => return Some(s),
            };
            let now = Instant::now();
            if last.len() == MAX_STATES_A_SECOND {
                if last
                    .front()
                    .is_some_and(|t| now.duration_since(*t) < std::time::Duration::from_secs(1))
                {
                    tracing::warn!(
                        "the scheduling program said more than {MAX_STATES_A_SECOND} states a \
                         second: its liveness stream is ended"
                    );
                    return Some(Status::resource_exhausted(format!(
                        "more than {MAX_STATES_A_SECOND} states a second"
                    )));
                }
                last.pop_front();
            }
            last.push_back(now);
            let Some(v1::says::Message::State(state)) = said.message else {
                return Some(Status::invalid_argument("a message left unset"));
            };
            match checked(state, time::OffsetDateTime::now_utc()) {
                Ok(status) => self.show(call, status),
                Err(why) => self.warn(why),
            }
        }
    }
}

#[tonic::async_trait]
impl v1::heard_server::Heard for Listens {
    type ListenStream = ReceiverStream<Result<v1::Hears, Status>>;

    /// One call, in place of the one open: its head is answered at once and a task holds it until
    /// it ends (the table's side or the scheduling program's ends it, a newer call replaces it,
    /// `ABORTED`, or the server stops). Nothing is shown once it ended, unless a newer call
    /// replaced it.
    async fn listen(
        &self,
        r: Request<Streaming<v1::Says>>,
    ) -> Result<Response<Self::ListenStream>, Status> {
        let server = self.0.clone();
        let call = server.attach();
        let says = r.into_inner();
        let (tx, rx) = mpsc::channel(1);
        let mut calls = server.calls.subscribe();
        let mut stopping = server.stopping.subscribe();
        tokio::spawn(async move {
            let ended = tx.clone();
            let status = tokio::select! {
                d = down(tx, server.table.clone(), server.timing) => match d {
                    Down::NotTaken => {
                        tracing::warn!("the scheduling program took no message of its liveness \
                            stream in time: the stream is ended");
                        None
                    }
                    Down::Gone => None,
                    Down::Gap => {
                        if warns(&server.warned_gap) {
                            tracing::warn!("heartbeats may be missed: the scheduling program gets \
                                no liveness stream until none is (said at most once a minute)");
                        }
                        Some(Status::unavailable("heartbeats may be missed: call again"))
                    }
                },
                s = server.up(call, says) => s,
                _ = calls.wait_for(|c| *c != call) => Some(Status::aborted(REPLACED)),
                _ = stopping.wait_for(|s| *s) => None,
            };
            server.show(call, None);
            // Sent, so that a replaced client knows it was (and does not call again), if its
            // reader takes it in time.
            if let Some(s) = status {
                let _ = tokio::time::timeout(server.timing.take_within, ended.send(Err(s))).await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

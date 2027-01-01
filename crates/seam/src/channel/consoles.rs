//! Consoles across the channel: the node-facing program's server ([`Server`]) over what reaches
//! the nodes ([`Consoles`]), and an API program's client ([`Client`]).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use torngat_api::Name;
use torngat_proto::console::{CHUNK, MAX_OUTPUT, v1};
use uuid::Uuid;
use v1::consoles_client::ConsolesClient;
use v1::consoles_server::ConsolesServer;

use super::{Config, Connection, NAMES, connection, on_nodes, stopping, taken};
use crate::InstancesByNode;
use crate::local::{self, warns};
use crate::server::{RELEASE, Socket};
use crate::wire::Wire;

/// Sessions at once on the socket, over all its connections; one more is refused.
pub const MAX_SESSIONS: usize = 64;

/// Outputs at once on the socket; one more is refused.
pub const MAX_OUTPUTS: usize = 16;

/// Calls at once on a connection: the sessions and outputs served, those of [`on_nodes`], and room to
/// refuse one more.
const CALLS: u32 = 96;

/// The flow-control window of a call each way: four pieces, given back by halves.
const WINDOW: u32 = 4 * CHUNK as u32;

/// Pieces queued for one call in this process, each way.
const QUEUE: usize = 4;

/// The times of consoles across the channel (judgement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// A session's first message comes within this.
    pub open_within: Duration,
    /// The node-facing side answers within this: more than a node has for its own answer (10 s).
    /// The client waits 5 s more.
    pub answer_within: Duration,
    /// A piece, or a whole output, is taken within this, by the other program or by the node:
    /// twice what the API's program gives its own client (30 s), since a window is given back
    /// by halves.
    pub take_within: Duration,
}

/// The times in a running program.
pub const TIMING: Timing = Timing {
    open_within: Duration::from_secs(5),
    answer_within: Duration::from_secs(15),
    take_within: Duration::from_secs(60),
};

/// What the client waits for an answer beyond [`Timing::answer_within`]; and what a session has,
/// once a side ended it, to give on what was said before.
const MARGIN: Duration = Duration::from_secs(5);

/// How long the end of a session waits to be told apart from the server's own stop: the program that
/// stops ends its nodes' sessions too, at times first.
const STOP_SETTLE: Duration = Duration::from_millis(200);

/// The instance a console is asked of, as a client named it: never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct InstancePath {
    pub org: Name,
    pub project: Name,
    pub instance: Name,
    /// The instance it must be, if the caller knows (it authorized one): another of the same
    /// name, made since, is [`Refused::NotFound`].
    pub uid: Option<Uuid>,
}

impl fmt::Debug for InstancePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstancePath(<not shown>)")
    }
}

impl InstancePath {
    pub(super) fn to_wire(&self) -> v1::Instance {
        v1::Instance {
            org: self.org.to_string(),
            project: self.project.to_string(),
            name: self.instance.to_string(),
            uid: self.uid.map(|u| u.as_bytes().to_vec()),
        }
    }

    fn from_wire(i: Option<v1::Instance>) -> Result<Self, Status> {
        let name = |n| Name::new(n).map_err(|_| Status::invalid_argument("not a name"));
        let i = i.ok_or_else(|| Status::invalid_argument("no instance"))?;
        let uid = i.uid.map(Uuid::from_wire).transpose();
        Ok(Self {
            org: name(i.org)?,
            project: name(i.project)?,
            instance: name(i.name)?,
            uid: uid.map_err(|_| Status::invalid_argument("not an instance's id"))?,
        })
    }
}

/// Why there is no console, or no output of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Also when the node-facing program is not there: may work later.
    #[error("the instance's node cannot be reached")]
    Unreachable,
    #[error("too many consoles at once")]
    Busy,
    #[error("another session types on this console")]
    Taken,
    #[error("too many sessions on this console")]
    Full,
    #[error("the instance has no interactive console")]
    NoConsole,
    #[error("no such instance")]
    NotFound,
    #[error("the instance is not on a node yet")]
    NotPlaced,
    #[error("the instance is on no node: its node no longer exists, or it has no node id")]
    NoNode,
    #[error("the console could not be reached")]
    Failed,
}

impl From<Refused> for v1::Refusal {
    fn from(r: Refused) -> Self {
        match r {
            Refused::Unreachable => Self::Unreachable,
            Refused::Busy => Self::Busy,
            Refused::Taken => Self::Taken,
            Refused::Full => Self::Full,
            Refused::NoConsole => Self::NoConsole,
            Refused::NotFound => Self::NotFound,
            Refused::NotPlaced => Self::NotPlaced,
            Refused::NoNode => Self::NoNode,
            Refused::Failed => Self::Failed,
        }
    }
}

/// The refusal numbered `r`; one this version does not know is [`Refused::Failed`].
fn refused(r: i32) -> Refused {
    use v1::Refusal as R;
    match R::try_from(r).unwrap_or(R::Unspecified) {
        R::Unreachable => Refused::Unreachable,
        R::Busy => Refused::Busy,
        R::Taken => Refused::Taken,
        R::Full => Refused::Full,
        R::NoConsole => Refused::NoConsole,
        R::NotFound => Refused::NotFound,
        R::NotPlaced => Refused::NotPlaced,
        R::NoNode => Refused::NoNode,
        R::Failed | R::Unspecified => Refused::Failed,
    }
}

/// An open session: typed input goes in, what the guest writes comes out, in pieces of at most
/// [`CHUNK`]. It ends when either half is closed; dropping it closes both.
#[derive(Debug)]
pub struct Session {
    pub input: mpsc::Sender<Vec<u8>>,
    pub output: mpsc::Receiver<Vec<u8>>,
    pub cut: Cut,
}

/// Whether a session was cut off: something between its holder and its node stopped, is gone or
/// broke, and neither the node nor its guest ended it. Known once a half of the session is closed.
/// The default is the opposite of [`Cut::unless_the_node_ends_it`]: not cut off, until it is said.
#[derive(Debug, Clone, Default)]
pub struct Cut(Arc<AtomicBool>);

impl Cut {
    /// Of a session that is cut off however it ends, unless its node says that it ended
    /// ([`Cut::ended_by_the_node`]).
    pub fn unless_the_node_ends_it() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    /// The node said that the session ended: before a half of it is closed.
    pub fn ended_by_the_node(&self) {
        self.0.store(false, Ordering::Release);
    }

    pub fn is_cut(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// An answer of [`Consoles`].
pub type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Refused>> + Send + 'a>>;

/// What reaches an instance's console on its node: what the server serves. It is told what a
/// client named and nothing else: which node holds the instance it finds out itself.
pub trait Consoles: Send + Sync + 'static {
    /// The end of the console log, at most `max_bytes`.
    fn output(&self, of: InstancePath, max_bytes: u32) -> Answer<'_, Vec<u8>>;

    /// A session; `may_type`: one that types.
    fn open(&self, of: InstancePath, may_type: bool) -> Answer<'_, Session>;
}

/// The node-facing program's side.
pub struct Server {
    consoles: Arc<dyn Consoles>,
    timing: Timing,
    sessions: Arc<Semaphore>,
    outputs: Arc<Semaphore>,
    stopping: watch::Sender<bool>,
    /// What the socket's other service tells ([`on_nodes`]); `None`: it is not served there.
    on_nodes: Option<InstancesByNode>,
    /// The release a call must name: [`RELEASE`].
    release: &'static str,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    pub fn new(consoles: Arc<dyn Consoles>) -> Self {
        Self {
            consoles,
            timing: TIMING,
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            outputs: Arc::new(Semaphore::new(MAX_OUTPUTS)),
            stopping: watch::Sender::new(false),
            on_nodes: None,
            release: RELEASE,
        }
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// The same, which also tells the instances on a node ([`on_nodes`]): for the operators' program.
    #[must_use]
    pub fn with_on_nodes(mut self, on_nodes: InstancesByNode) -> Self {
        self.on_nodes = Some(on_nodes);
        self
    }

    /// The same, naming `release` in place of [`RELEASE`] (tests).
    #[cfg(test)]
    pub(super) fn with_release(mut self, release: &'static str) -> Self {
        self.release = release;
        self
    }

    /// Serves `socket` (bound with [`Socket::bind_named`] and [`super::CONSOLE_SOCKET`] for the
    /// API program's user) until `stop` completes: then every session ends at once, the
    /// connections within a second, and the socket's file is removed.
    pub async fn serve(
        self,
        socket: Socket,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), tonic::transport::Error> {
        let stopping = self.stopping.clone();
        let gate = local::Gate {
            names: NAMES,
            release: self.release,
        };
        let nodes = self.on_nodes.clone().map(|on| on_nodes::service(on, gate));
        let service = ConsolesServer::with_interceptor(Serves(Arc::new(self)), gate);
        let router = local::builder(CALLS)
            .initial_stream_window_size(WINDOW)
            .initial_connection_window_size(WINDOW * CALLS)
            .add_service(service)
            .add_optional_service(nodes);
        local::serve(socket, router, stopping, stop).await
    }

    /// `answer`, if it comes in time.
    async fn answered<T>(&self, answer: Answer<'_, T>) -> Result<T, Refused> {
        tokio::time::timeout(self.timing.answer_within, answer)
            .await
            .unwrap_or(Err(Refused::Unreachable))
    }

    /// Answers one output, whole or not at all: a client that got fewer bytes than were said
    /// knows it. At most [`MAX_OUTPUTS`] at once, each until its client took it or its time is
    /// over.
    async fn output(&self, of: InstancePath, max: u32, tx: &Parts) {
        let part = |p| Ok(v1::OutputPart { part: Some(p) });
        use v1::output_part::Part;
        let place = self.outputs.try_acquire();
        let answer = match &place {
            Ok(_) => self.answered(self.consoles.output(of, max)).await,
            Err(_) => Err(Refused::Busy),
        };
        // More than was asked is no answer.
        let answer = answer.and_then(|data| match u32::try_from(data.len()) {
            Ok(n) if n <= max => Ok((data, n)),
            _ => Err(Refused::Failed),
        });
        let sent = async {
            let first = match &answer {
                Ok((_, n)) => Part::Size(*n),
                Err(r) => Part::Refused(v1::Refusal::from(*r).into()),
            };
            tx.send(part(first)).await?;
            for piece in answer.iter().flat_map(|(data, _)| data.chunks(CHUNK)) {
                tx.send(part(Part::Data(piece.to_vec()))).await?;
            }
            Ok::<_, mpsc::error::SendError<_>>(())
        };
        let _ = tokio::time::timeout(self.timing.take_within, sent).await;
    }

    /// Holds one session: what `typed` says goes to the node, what the node shows to `tx`, each
    /// way on its own, until a side ends or does not take a piece in time.
    async fn session(&self, mut typed: Streaming<v1::Typed>, tx: &Pieces) -> Result<(), Status> {
        use v1::shown::Message as Down;
        use v1::typed::Message as Up;
        let shown = |m| Ok(v1::Shown { message: Some(m) });
        let within = self.timing.take_within;
        let refuse = async |r: Refused| {
            taken(
                tx,
                shown(Down::Refused(v1::Refusal::from(r).into())),
                within,
            )
            .await;
            Ok(())
        };
        let Ok(_place) = self.sessions.try_acquire() else {
            return refuse(Refused::Busy).await;
        };
        let first = tokio::time::timeout(self.timing.open_within, typed.message())
            .await
            .map_err(|_| Status::deadline_exceeded("no instance named in time"))??;
        let Some(Up::Open(open)) = first.and_then(|t| t.message) else {
            return Err(Status::invalid_argument("the first message names none"));
        };
        let of = InstancePath::from_wire(open.instance)?;
        let opened = self.answered(self.consoles.open(of, open.may_type)).await;
        let Session {
            input,
            mut output,
            cut,
        } = match opened {
            Ok(s) => s,
            Err(r) => return refuse(r).await,
        };
        // A clean end of the call is the node's own.
        let by_the_node = || {
            if cut.is_cut() {
                return Err(Status::unavailable("the console was cut off"));
            }
            Ok(())
        };
        if !taken(tx, shown(Down::Opened(v1::Unit {})), within).await {
            return Ok(());
        }
        let up = async {
            while let Some(t) = typed.message().await? {
                match t.message {
                    Some(Up::Data(d)) if open.may_type => {
                        match input.send_timeout(d, within).await {
                            Ok(()) => {}
                            // The node ended it: what it showed before is still given.
                            Err(SendTimeoutError::Closed(_)) => {
                                tokio::time::sleep(MARGIN).await;
                                return by_the_node();
                            }
                            Err(SendTimeoutError::Timeout(_)) => break,
                        }
                    }
                    _ => return Err(Status::invalid_argument("not typed input")),
                }
            }
            Ok(())
        };
        let down = async {
            while let Some(d) = output.recv().await {
                if !taken(tx, shown(Down::Data(d)), within).await {
                    return Ok(());
                }
            }
            by_the_node()
        };
        tokio::select! {
            ended = up => ended,
            ended = down => ended,
        }
    }
}

type Parts = mpsc::Sender<Result<v1::OutputPart, Status>>;
type Pieces = mpsc::Sender<Result<v1::Shown, Status>>;

/// The `Consoles` service: each call answers at once with a stream that a task fills.
struct Serves(Arc<Server>);

#[tonic::async_trait]
impl v1::consoles_server::Consoles for Serves {
    type OutputStream = ReceiverStream<Result<v1::OutputPart, Status>>;
    type SessionStream = ReceiverStream<Result<v1::Shown, Status>>;

    async fn output(
        &self,
        r: Request<v1::OutputRequest>,
    ) -> Result<Response<Self::OutputStream>, Status> {
        let q = r.into_inner();
        let of = InstancePath::from_wire(q.instance)?;
        if !(1..=MAX_OUTPUT).contains(&q.max_bytes) {
            return Err(Status::invalid_argument("not a number of bytes to read"));
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let server = self.0.clone();
        tokio::spawn(async move {
            let mut stop = server.stopping.subscribe();
            tokio::select! {
                () = server.output(of, q.max_bytes, &tx) => {}
                () = tx.closed() => {}
                _ = stop.wait_for(|s| *s) => {}
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn session(
        &self,
        r: Request<Streaming<v1::Typed>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        let typed = r.into_inner();
        let (tx, rx) = mpsc::channel(QUEUE);
        let server = self.0.clone();
        tokio::spawn(async move {
            let mut stop = server.stopping.subscribe();
            let mut ended = tokio::select! {
                e = server.session(typed, &tx) => e,
                () = tx.closed() => Ok(()),
                _ = stop.wait_for(|s| *s) => Err(stopping()),
            };
            if ended.is_ok() {
                let stops = tokio::time::timeout(STOP_SETTLE, stop.wait_for(|s| *s));
                if matches!(stops.await, Ok(Ok(_))) {
                    ended = Err(stopping());
                }
            }
            // Behind what was shown before; without it the end would be the node's. So a client that is
            // behind has as long as for a piece, and once the server stops, when its connection is cut
            // soon, no longer than MARGIN.
            if let Err(e) = ended {
                let stopped = async {
                    let _ = stop.wait_for(|s| *s).await;
                    tokio::time::sleep(MARGIN).await;
                };
                tokio::select! {
                    _ = taken(&tx, Err(e), server.timing.take_within) => {}
                    () = stopped => {}
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// The API program's side. Cheap to clone: clones share one connection.
#[derive(Debug, Clone)]
pub struct Client {
    client: ConsolesClient<Connection>,
    connection: Connection,
    timing: Timing,
    /// When it was last warned that a console could not be asked for.
    warned: Arc<Mutex<Option<Instant>>>,
}

impl Client {
    /// A client of the server of `config`, connected at its first call and again after a break.
    /// Must be called within a tokio runtime.
    pub fn new(config: &Config) -> Self {
        let connection = connection(config, WINDOW, CALLS).0;
        Self {
            client: ConsolesClient::new(connection.clone()),
            connection,
            timing: TIMING,
            warned: Arc::default(),
        }
    }

    /// The one connection of this client, for what else its socket serves.
    pub(super) fn connection(&self) -> Connection {
        self.connection.clone()
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// `call`, if it is answered in time; a status in place of an answer is
    /// [`Refused::Unreachable`]: the server is not there, stops, or is of another release.
    async fn asked<T>(&self, call: impl Future<Output = Result<T, Status>>) -> Result<T, Refused> {
        let within = self.timing.answer_within + MARGIN;
        match tokio::time::timeout(within, call).await {
            Ok(Ok(t)) => Ok(t),
            Ok(Err(s)) => {
                if warns(&self.warned) {
                    tracing::warn!(code = ?s.code(), "a console could not be asked for");
                }
                Err(Refused::Unreachable)
            }
            Err(_) => Err(Refused::Unreachable),
        }
    }

    /// The end of the console log of the instance `of`: at most `max_bytes`.
    pub async fn output(&self, of: &InstancePath, max_bytes: u32) -> Result<Vec<u8>, Refused> {
        use v1::output_part::Part;
        let request = v1::OutputRequest {
            instance: Some(of.to_wire()),
            max_bytes,
        };
        let mut client = self.client.clone();
        self.asked(async {
            let mut parts = client.output(request).await?.into_inner();
            let size = match parts.message().await?.and_then(|p| p.part) {
                Some(Part::Size(n)) if n <= max_bytes => usize::try_from(n).unwrap_or(0),
                Some(Part::Refused(r)) => return Ok(Err(refused(r))),
                _ => return Ok(Err(Refused::Failed)),
            };
            let mut data = Vec::with_capacity(size);
            while let Some(p) = parts.message().await? {
                match p.part {
                    Some(Part::Data(d)) if data.len() + d.len() <= size => data.extend(d),
                    _ => return Ok(Err(Refused::Failed)),
                }
            }
            Ok((data.len() == size).then_some(data).ok_or(Refused::Failed))
        })
        .await?
    }

    /// Opens a session on the instance `of`; `may_type`: one that types. It ends when the caller
    /// drops it or a half of it (what was typed before is given on, then the node's side closes)
    /// and when the node, or the node-facing program, ends it (its halves close, once what was
    /// shown before is read; [`Session::cut`] says whether it was cut off).
    pub async fn open(&self, of: &InstancePath, may_type: bool) -> Result<Session, Refused> {
        use v1::shown::Message as Down;
        use v1::typed::Message as Up;
        let typed = |m| v1::Typed { message: Some(m) };
        let (up, rx) = mpsc::channel(QUEUE);
        // The queue is empty: it is taken.
        let _ = up.try_send(typed(Up::Open(v1::Open {
            instance: Some(of.to_wire()),
            may_type,
        })));
        let mut client = self.client.clone();
        let (mut down, first) = self
            .asked(async {
                let mut down = client.session(ReceiverStream::new(rx)).await?.into_inner();
                let first = down.message().await?;
                Ok((down, first))
            })
            .await?;
        match first.and_then(|s| s.message) {
            Some(Down::Opened(_)) => {}
            Some(Down::Refused(r)) => return Err(refused(r)),
            _ => return Err(Refused::Failed),
        }
        let (input, mut input_rx) = mpsc::channel(QUEUE);
        let (output_tx, output) = mpsc::channel(QUEUE);
        let within = self.timing.take_within;
        let cut = Cut::default();
        let says = cut.clone();
        tokio::spawn(async move {
            // What was typed, then the end of the input, on which the server ends the call.
            let typing = async {
                let mut listened = true;
                loop {
                    let d = tokio::select! {
                        d = input_rx.recv() => d,
                        () = output_tx.closed(), if listened => {
                            listened = false;
                            input_rx.close();
                            continue;
                        }
                    };
                    let Some(d) = d else { break };
                    match up.send_timeout(typed(Up::Data(d)), within).await {
                        Ok(()) => {}
                        // The server ended it: what it showed before is still given.
                        Err(SendTimeoutError::Closed(_)) => break,
                        Err(SendTimeoutError::Timeout(_)) => return,
                    }
                }
                drop(up);
                tokio::time::sleep(within).await;
            };
            let showing = async {
                loop {
                    let d = match down.message().await.map(|s| s.map(|s| s.message)) {
                        Ok(Some(Some(Down::Data(d)))) => d,
                        Ok(None) => return,
                        // Before the halves close, which is at this task's end.
                        _ => return says.0.store(true, Ordering::Release),
                    };
                    // For a caller that is gone, read to the end all the same.
                    let given = output_tx.send_timeout(d, within).await;
                    if let Err(SendTimeoutError::Timeout(_)) = given {
                        return;
                    }
                }
            };
            let gone = async {
                output_tx.closed().await;
                tokio::time::sleep(MARGIN).await;
            };
            tokio::select! {
                () = typing => {}
                () = showing => {}
                () = gone => {}
            }
        });
        Ok(Session { input, output, cut })
    }
}

//! The seam's server (#144 S2-5b, S2-5c): the controller program's side of `seam.proto`'s
//! `Store` and `Operations` services, on a Unix socket for one caller.
//!
//! It holds no list and no rule of its own: every call becomes a call of the handle it is given
//! ([`Seam`]), whose checks are the ones a call in one process meets
//! (`the_server_holds_no_list_and_no_rule`). What it adds is the socket's: the caller made at the
//! edge (the socket, the kernel's credentials: [`Socket`]); the protocol number, the calls the
//! caller may make and the store the client was described, all checked before a body is decoded
//! ([`Gate`]); the bounds per caller ([`crate::bounds`]), each call's place held until HTTP/2 has
//! taken its answer ([`Place`]); the watch's ordering ([`watch`]); and the rule for a call whose
//! caller went away (owner's decision Q413 a): a write or an operation runs to its end and holds
//! its place until then; a read stops.
//!
//! A server serves one caller, the one of the handle it is given: the serving program's, a side's
//! of the API (#571: [`TENANT_CALLS`], [`PLATFORM_CALLS`]) or, since
//! S2-5d-3, the scheduling program's, with its own list of calls ([`SCHEDULING_CALLS`]: the store's
//! shared calls and its four of its own) and its own bounds ([`crate::bounds::Bounds::of`]). The
//! fence of its barriers and pinned writes is the handle's, as every rule.
//!
//! Since protocol 6 (#144 S2-6b) a server is one run of its controller program ([`Program`]:
//! its run and its mode, which `Describe` gives and every other call names), serves a handle of
//! the first form only ([`Server::new`] refuses the second), and serves the serving socket the two
//! services the controller program asks of the serving program: the boot attestation's relay
//! ([`Server::relay`], [`crate::relay::RelayOverSeam`]) and the serving program's state
//! ([`Server::serving`]), each one call at a time, a newer one in place of the older.

pub(crate) mod operations;
mod relay;
mod socket;
mod watch;

#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::Bytes;
use tonic::codegen::http;
use tonic::{Request, Response, Status, Streaming};
use torngat_members::leader::{ReadIndexed, Records};
use torngat_proto::http2::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, MAX_HEADER_LIST_BYTES, MAX_LOCAL_ERROR_RESETS,
    MAX_PENDING_ACCEPT_RESETS,
};
use torngat_proto::seam::{
    MAX_MESSAGE_BYTES, OTHER_RUN, OTHER_STORE, SEAM_PROTOCOL, SEAM_PROTOCOL_HEADER,
    SEAM_RUN_HEADER, SEAM_STORE_HEADER, run_header, store_header, v1,
};
use torngat_store::{ClusterUid, Key, Prefix, StoreError, Unconfirmed};

pub use socket::{DIRECTORY_MODE, SOCKET_MODE, SOCKET_NAME, Socket};

use crate::bounds::{Bounds, CALL_WITHIN};
use crate::relay::RelayOverSeam;
use crate::wire::{self, Wire, WireError};
use crate::{Caller, Mode, Seam, View};

/// The gRPC path of each call of the seam's `Store` service.
macro_rules! store_calls {
    ($($c:literal),* $(,)?) => { &[$(concat!("/torngat.seam.v1.Store/", $c)),*] };
}

/// The gRPC path of each call of the seam's `Operations` service.
macro_rules! operations {
    ($($c:literal),* $(,)?) => { &[$(concat!("/torngat.seam.v1.Operations/", $c)),*] };
}

/// The calls of the `Store` service every caller may make.
const SHARED_CALLS: &[&str] = store_calls![
    "Describe",
    "Get",
    "List",
    "ReadPrefixes",
    "Put",
    "Delete",
    "Transact",
    "ConfirmLeader",
    "WaitApplied",
    "Watch",
    "View",
];

/// The calls the serving program may make (`seam.proto`): the shared calls of `Store` with the two
/// reads behind the leader of a member that does not lead, the operations that a node's request asks
/// (#571: the API's went with it), and the two services asked the other way, the boot attestation's
/// relay and its state.
pub const SERVING_CALLS: &[&[&str]] = &[
    SHARED_CALLS,
    store_calls!["ApplyReadIndex", "ReadBehindLeader"],
    operations![
        "VolumeDestroyKey",
        "NodeRenewCertificate",
        "MemberFirstCertificates",
        "JoinFileKey",
        "JoinBegin",
        "JoinFinish",
        "JoinResume",
        "JoinRenewWithToken",
        "ServerCertificate",
        "VolumeKey",
    ],
    &[
        "/torngat.seam.v1.Relay/ProveBoot",
        "/torngat.seam.v1.Serving/State",
    ],
];

/// The calls of the `Store` service a side of the API makes beside the shared ones (#571).
const API_CALLS: &[&str] =
    store_calls!["LocalGet", "ApplyReadIndex", "ReadBehindLeader", "ReadSet"];

/// The calls the customers' API may make (#571): of the operations its own server certificate, the
/// end of a project and the uids of what it makes; and, since protocol 17, that it serves. An
/// operation may be here only if it takes no evidence that the controller program does not read
/// again itself, uses no key, signs nothing and answers no secret. `QuotaUse` (#145) answers sums of
/// records that this caller may read, and the limits. Two are here against that rule,
/// by the owner's decision (Q829 a, #558): what seals the client secret of an organization's
/// identity provider, and what gives it back for one request to that provider.
pub const TENANT_CALLS: &[&[&str]] = &[
    SHARED_CALLS,
    API_CALLS,
    operations![
        "ServerCertificate",
        "ProjectEnd",
        "UidNew",
        "QuotaUse",
        "ProviderSealSecret",
        "ProviderOpenSecret",
    ],
    &["/torngat.seam.v1.Serving/State"],
];

/// The calls that the controller program of a controller that does not lead passes on to the leader:
/// those of the customers' API that write, or that the leader alone can answer. Each is one of
/// [`TENANT_CALLS`]; no other caller's call is passed on.
const PASSED_ON: &[&[&str]] = &[
    store_calls!["Put", "Delete", "Transact"],
    operations!["UidNew", "ProjectEnd", "QuotaUse", "ProviderSealSecret",],
];

/// The calls of `caller` that are passed on to the leader, by gRPC path.
pub fn passed_on(caller: Caller) -> &'static [&'static [&'static str]] {
    match caller {
        Caller::Tenant => PASSED_ON,
        Caller::Serving | Caller::Scheduling | Caller::Platform => &[],
    }
}

/// The calls the operators' API may make (#571): the administrator's operations, its own server
/// certificate and the end of a project of the platform's own organization (#553); none that a
/// node's request asks (a join, a renewal, a volume's key).
pub const PLATFORM_CALLS: &[&[&str]] = &[
    SHARED_CALLS,
    API_CALLS,
    operations![
        "ServerCertificate",
        "NodeRenewalToken",
        "NodeRemove",
        "BackupMake",
        "MembersCreate",
        "MembersMarkRemoving",
        "MembersRenew",
        "MembersSetAddress",
        "MembersMakeController",
        "MembersEndWait",
        "AdminKeysReplace",
        "LevelHold",
        "ProjectEnd",
        "SchedulerState",
        "QuotaUse",
    ],
];

/// The calls the scheduling program may make (`seam.proto`): the shared calls of `Store` and its
/// four of its own (S2-5d-3), no serving-only call of `Store`, no operation, and since protocol 16
/// its scheduler's state (#571 AS-3).
pub const SCHEDULING_CALLS: &[&[&str]] = &[
    SHARED_CALLS,
    store_calls!["LeadToken", "Barrier", "TransactIn", "VolumeKeyDestroyed"],
    &["/torngat.seam.v1.Scheduling/State"],
];

/// The calls a caller may make, by gRPC path.
fn calls(caller: Caller) -> &'static [&'static [&'static str]] {
    match caller {
        Caller::Serving => SERVING_CALLS,
        Caller::Scheduling => SCHEDULING_CALLS,
        Caller::Tenant => TENANT_CALLS,
        Caller::Platform => PLATFORM_CALLS,
    }
}

/// The start of the gRPC path of each call of the `Store` service (as `store_calls!` makes them).
pub(crate) const STORE: &str = "/torngat.seam.v1.Store/";

/// The start of the gRPC path of each call of the `Operations` service (as `operations!`).
pub(crate) const OPERATIONS: &str = "/torngat.seam.v1.Operations/";

/// Whether `caller` may make the call `name` of `service` ([`STORE`] or [`OPERATIONS`]): the
/// list its socket serves, which the handle's first form checks too.
pub(crate) fn may_call(caller: Caller, service: &str, name: &str) -> bool {
    calls(caller)
        .iter()
        .flat_map(|list| list.iter())
        .any(|path| path.strip_prefix(service) == Some(name))
}

/// One connection's state: its places for calls, watches and views, and the revision of its last
/// write answered, which its watches mark.
#[derive(Debug)]
pub(crate) struct Conn {
    calls: Arc<Semaphore>,
    watches: Arc<Semaphore>,
    views: Arc<Semaphore>,
    /// Its relay call and its state call ([`crate::bounds::RELAYS`], [`crate::bounds::STATES`]).
    relays: Arc<Semaphore>,
    states: Arc<Semaphore>,
    /// The revision of its last write answered; a write's task holds it alone, not the connection.
    written: Arc<tokio::sync::watch::Sender<u64>>,
    /// A second handle on its socket, to cut it.
    socket: std::os::unix::net::UnixStream,
}

impl Conn {
    /// A connection of a caller of `bounds`.
    fn new(socket: std::os::unix::net::UnixStream, bounds: Bounds) -> Self {
        Self {
            calls: Arc::new(Semaphore::new(bounds.calls_in_flight)),
            watches: Arc::new(Semaphore::new(bounds.watches)),
            views: Arc::new(Semaphore::new(bounds.views)),
            relays: Arc::new(Semaphore::new(crate::bounds::RELAYS)),
            states: Arc::new(Semaphore::new(crate::bounds::STATES)),
            written: Arc::new(tokio::sync::watch::Sender::new(0)),
            socket,
        }
    }

    /// Whether no call, watch, view, relay or state runs on it (its caller's `bounds` all free).
    fn idle(&self, bounds: Bounds) -> bool {
        self.calls.available_permits() == bounds.calls_in_flight
            && self.watches.available_permits() == bounds.watches
            && self.views.available_permits() == bounds.views
            && self.relays.available_permits() == crate::bounds::RELAYS
            && self.states.available_permits() == crate::bounds::STATES
    }

    /// Cuts the connection: what it sends and receives ends now, whatever it was doing.
    fn cut(&self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }
}

/// The connections a server accepted, to cut those still open when it stops.
pub(crate) type Conns = Arc<std::sync::Mutex<Vec<std::sync::Weak<Conn>>>>;

/// Cuts every connection of `conns` still open.
fn cut_all(conns: &Conns) {
    let all = std::mem::take(
        &mut *conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for c in all.iter().filter_map(std::sync::Weak::upgrade) {
        c.cut();
    }
}

/// Once the server stops: how long a connection has to close by itself (HTTP/2's own end) before
/// it is cut for being idle ([`cut_idle`]).
const IDLE_GRACE: Duration = Duration::from_secs(1);

/// How often the connections are looked at then.
const IDLE_LOOK: Duration = Duration::from_millis(100);

/// After [`IDLE_GRACE`], cuts each connection of `conns` with no call running at two looks in a
/// row (#144 S2-6e), so that a client that keeps its connection open and does nothing does not
/// hold the stop for the whole of [`CALL_WITHIN`]. A full reading's place (`readings`) is the
/// socket's: while one is in flight, no connection is taken as idle. For ever.
async fn cut_idle(conns: Conns, bounds: Bounds, readings: Arc<Semaphore>) {
    tokio::time::sleep(IDLE_GRACE).await;
    let mut before: Vec<std::sync::Weak<Conn>> = Vec::new();
    loop {
        let idle: Vec<_> = if readings.available_permits() == bounds.full_readings {
            conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|c| c.upgrade().is_some_and(|c| c.idle(bounds)))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        for c in &idle {
            if before.iter().any(|b| b.ptr_eq(c))
                && let Some(c) = c.upgrade()
            {
                c.cut();
            }
        }
        before = idle;
        tokio::time::sleep(IDLE_LOOK).await;
    }
}

/// A place among `places`, or the refusal of `what` over its bound.
fn place(places: &Arc<Semaphore>, what: &str) -> Result<OwnedSemaphorePermit, Status> {
    places
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted(format!("too many {what} at once")))
}

/// A call's place (or places), held until HTTP/2 has taken its answer: a handler puts it in its
/// response's extensions ([`holding`]) and [`Gated`] moves it into the answer's body ([`Held`]),
/// which drops it as it gives its trailers, or when it is dropped. The trailers go behind all the
/// data, so a client that has seen an answer's end finds its place free. An answer keeps its place
/// until HTTP/2 has taken its last chunk, which can then still wait for the client; such answers
/// are bounded by the connection's streams ([`Bounds::streams`]).
#[derive(Clone)]
struct Place {
    _held: Arc<dyn Send + Sync>,
}

/// `message`, its answer holding `place` ([`Place`]).
fn holding<T>(message: T, place: impl Send + Sync + 'static) -> Response<T> {
    let mut response = Response::new(message);
    response.extensions_mut().insert(Place {
        _held: Arc::new(place),
    });
    response
}

/// An answer's body and the place it holds.
struct Held {
    body: tonic::body::Body,
    place: Option<Place>,
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Status>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &frame
            && f.is_trailers()
        {
            self.place = None;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// The connection a call came on.
fn conn<T>(request: &Request<T>) -> Result<Arc<Conn>, Status> {
    request
        .extensions()
        .get::<Arc<Conn>>()
        .cloned()
        .ok_or_else(|| Status::internal("a call without its connection"))
}

fn invalid(e: WireError) -> Status {
    Status::invalid_argument(e.to_string())
}

/// `ms` milliseconds, at most [`CALL_WITHIN`].
fn within(ms: u64) -> Duration {
    Duration::from_millis(ms).min(CALL_WITHIN)
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The release of this build: the workspace's version, which `Describe` gives and a client
/// matches exactly (protocol 6, owner's decision Q288 a).
pub const RELEASE: &str = env!("CARGO_PKG_VERSION");

/// One run of the controller program (protocol 6, #144 S2-6b, owner's decision Q519 a): what a
/// server of it says in `Describe` beside the store, the same on both its sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// 16 random bytes made when the controller program starts: every call but `Describe` names
    /// it, and a client that finds another ends. Not a secret.
    pub run: uuid::Uuid,
    /// What its serving program runs.
    pub mode: Mode,
}

impl Program {
    /// A new run of the controller program, in `mode`: its run a random (v4) uuid.
    pub fn new(mode: Mode) -> Self {
        Self {
            run: uuid::Uuid::new_v4(),
            mode,
        }
    }
}

/// [`Server::new`]'s refusal of a handle of the second form: a server of a client would check
/// nothing itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a seam server serves a handle of the first form only (the store in its own process)")]
pub struct SecondForm;

/// What a server serves: the caller's handle and what the controller program gives beside it.
pub struct Server {
    seam: Seam,
    /// The run of the controller program it is.
    program: Program,
    /// The release `Describe` gives: [`RELEASE`].
    release: &'static str,
    /// The boot attestation's relay, which each `Relay.ProveBoot` call attaches.
    relay: RelayOverSeam,
    /// Whether the serving program says it serves (`Serving.State`), and the number of the last
    /// state call, whose end sets it `false`.
    serving: tokio::sync::watch::Sender<bool>,
    state_calls: tokio::sync::watch::Sender<u64>,
    /// The read index source of `ApplyReadIndex` and `ReadBehindLeader` (the peer transport's).
    source: Arc<dyn ReadIndexed>,
    /// The member records, which name the known leader's node and address in a view.
    records: Records,
    cluster: ClusterUid,
    ca_certificate_pem: String,
    calls: &'static [&'static [&'static str]],
    /// Its caller's bounds.
    bounds: Bounds,
    readings: Arc<Semaphore>,
    /// The writes and operations running on the socket, of every connection
    /// ([`Bounds::running`]).
    running: Arc<Semaphore>,
    /// `Backup.Make`'s place: one at a time ([`crate::bounds::BACKUPS`]).
    backups: Arc<Semaphore>,
    /// `Project.End`'s place: one at a time ([`crate::bounds::PROJECT_ENDS`]).
    project_ends: Arc<Semaphore>,
    stopping: tokio::sync::watch::Sender<bool>,
    conns: Conns,
    /// How long calls in flight have to end once the server stops: [`CALL_WITHIN`].
    grace: Duration,
    /// The time a call has to answer its head: [`CALL_WITHIN`].
    call_within: Duration,
    /// Tests: each watch waits here just before its store's watch is made.
    #[cfg(test)]
    pause_watch: Option<Arc<tests::Pause>>,
    /// Tests: while it holds `true`, each watch's task sends no group of its own accord, only
    /// those a mark drains.
    #[cfg(any(test, feature = "test-util"))]
    hold_groups: Option<tokio::sync::watch::Receiver<bool>>,
    /// Tests: the queue of the last backup's answer, to see it dropped.
    #[cfg(test)]
    last_backup: Arc<std::sync::Mutex<std::sync::Weak<operations::Queue>>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("caller", &self.seam.caller())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A server of `seam`'s caller, with the controller program's read index `source`, its
    /// member `records`, its store's `cluster` uid, the cluster CA's certificate (PEM) and the
    /// run of the controller program it is (`program`). `seam` must be the first form (the store
    /// in this process): a server of a client would check nothing itself, and is refused
    /// ([`SecondForm`], #144 S2-6b).
    pub fn new(
        seam: Seam,
        source: Arc<dyn ReadIndexed>,
        records: Records,
        cluster: ClusterUid,
        ca_certificate_pem: String,
        program: Program,
    ) -> Result<Self, SecondForm> {
        if seam.client().is_some() {
            return Err(SecondForm);
        }
        let calls = calls(seam.caller());
        let bounds = Bounds::of(seam.caller());
        Ok(Self {
            seam: seam.with_read_index(source.clone()),
            program,
            release: RELEASE,
            relay: RelayOverSeam::default(),
            serving: tokio::sync::watch::Sender::new(false),
            state_calls: tokio::sync::watch::Sender::new(0),
            source,
            records,
            cluster,
            ca_certificate_pem,
            calls,
            bounds,
            readings: Arc::new(Semaphore::new(bounds.full_readings)),
            running: Arc::new(Semaphore::new(bounds.running())),
            backups: Arc::new(Semaphore::new(bounds.backups)),
            project_ends: Arc::new(Semaphore::new(bounds.project_ends)),
            stopping: tokio::sync::watch::Sender::new(false),
            conns: Conns::default(),
            grace: CALL_WITHIN,
            call_within: CALL_WITHIN,
            #[cfg(test)]
            pause_watch: None,
            #[cfg(any(test, feature = "test-util"))]
            hold_groups: None,
            #[cfg(test)]
            last_backup: Arc::default(),
        })
    }

    /// The same, its socket's relay calls attaching to `relay` (#144 S2-6b): the controller
    /// program makes the relay before its boot attestation and its server, and gives each the same.
    /// Without, the server has a relay of its own ([`Server::relay`]).
    pub fn with_relay(mut self, relay: RelayOverSeam) -> Self {
        self.relay = relay;
        self
    }

    /// The boot attestation's relay of this server's socket (a [`crate::relay::BootRelay`] for the
    /// controller program's boot attestation): each `Relay.ProveBoot` call of its serving program
    /// attaches to it, in place of the one before. Without a call open, every proof is
    /// `NotConnected`. A socket of the scheduling caller refuses the call: its relay never
    /// carries anything.
    pub fn relay(&self) -> RelayOverSeam {
        self.relay.clone()
    }

    /// Whether the program on this server's socket, the serving or the customers' (#571), says it
    /// serves (`Serving.State`, owner's decision Q521 a):
    /// `true` while its last state call is open and its last message said so; `false` before,
    /// and once that call ended in any way.
    pub fn serving(&self) -> tokio::sync::watch::Receiver<bool> {
        self.serving.subscribe()
    }

    /// The same, giving `release` in place of [`RELEASE`] (tests).
    #[cfg(test)]
    fn with_release(mut self, release: &'static str) -> Self {
        self.release = release;
        self
    }

    /// Its connections, for a test to cut them.
    #[cfg(test)]
    fn conns(&self) -> Conns {
        self.conns.clone()
    }

    /// Its running calls' places and its full readings', for a test to count them.
    #[cfg(test)]
    fn places(&self) -> (Arc<Semaphore>, Arc<Semaphore>) {
        (self.running.clone(), self.readings.clone())
    }

    /// Where the queue of its last backup's answer is kept, for a test to see it dropped.
    #[cfg(test)]
    fn last_backup(&self) -> Arc<std::sync::Mutex<std::sync::Weak<operations::Queue>>> {
        self.last_backup.clone()
    }

    /// The same, with `grace` in place of [`CALL_WITHIN`] once it stops (tests).
    #[cfg(test)]
    fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// The same, with `within` in place of [`CALL_WITHIN`] for a call's answer (tests).
    #[cfg(test)]
    fn with_call_within(mut self, within: Duration) -> Self {
        self.call_within = within;
        self
    }

    /// The same, each watch's task sending no group of its own accord while `hold` is `true`
    /// (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn with_hold_groups(mut self, hold: tokio::sync::watch::Receiver<bool>) -> Self {
        self.hold_groups = Some(hold);
        self
    }

    /// The same, each watch waiting at `pause` before its store's watch is made (tests).
    #[cfg(test)]
    fn with_pause_watch(mut self, pause: Arc<tests::Pause>) -> Self {
        self.pause_watch = Some(pause);
        self
    }

    /// The same, serving only `calls` (tests: a socket of the other caller).
    #[cfg(test)]
    fn with_calls(mut self, calls: &'static [&'static [&'static str]]) -> Self {
        self.calls = calls;
        self
    }

    /// Serves `socket` until `stop` completes; then it takes no more calls, ends its watches
    /// (`watch_lagged`: list again) and views, lets the calls in flight end and waits for the
    /// writes and operations still running (also those whose caller went away), all within its
    /// grace of [`CALL_WITHIN`], cutting a connection with no call running after a second
    /// (`cut_idle`); then it cuts every connection still open, removes its socket's
    /// file (if it is still this server's), and returns. A write cut then is an unknown outcome
    /// to its client. A write or an operation still running past the grace is logged with their
    /// number and left to end on its own: the store must outlive `serve` (S2-6 stops the server
    /// before the store), and one that has not ended when the process exits is cut as by a crash.
    pub async fn serve(
        self,
        socket: Socket,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), tonic::transport::Error> {
        let mut stopped = self.stopping.subscribe();
        let gate = Gate {
            calls: self.calls,
            store: store_header(self.cluster.as_bytes(), self.seam.view().id()).into(),
            run: run_header(self.program.run.as_bytes()).into(),
        };
        let grace = self.grace;
        let call_within = self.call_within;
        let bounds = self.bounds;
        let bound = socket.bound();
        let running = self.running.clone();
        let readings = self.readings.clone();
        let shared = Arc::new(self);
        let stopping = shared.clone();
        let conns = shared.conns.clone();
        // The scheduling socket's server follows the lead for what is shown without a scheduling
        // program ([`crate::SchedulerSays`]).
        let seam = shared.seam.clone();
        let follows = async move {
            match seam.scheduler_says() {
                Some(says) if seam.caller() == Caller::Scheduling => {
                    says.follow(|| seam.view().believes_leader()).await
                }
                _ => std::future::pending().await,
            }
        };
        let operations =
            v1::operations_server::OperationsServer::new(operations::Ops(shared.clone()))
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let relay = v1::relay_server::RelayServer::new(relay::Relays(shared.clone()))
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let states = v1::serving_server::ServingServer::new(relay::States(shared.clone()))
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let scheduler =
            v1::scheduling_server::SchedulingServer::new(relay::SchedulerStates(shared.clone()))
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let service = v1::store_server::StoreServer::new(Handler(shared))
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let incoming = ReceiverStream::new(socket.incoming(conns.clone(), bounds));
        let serve = tonic::transport::Server::builder()
            .http2_max_header_list_size(MAX_HEADER_LIST_BYTES)
            .http2_max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESETS))
            .http2_max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESETS))
            .timeout(call_within)
            // A client that hangs with its connection open is noticed as the client notices a
            // server that hangs: the relay's and the state's calls then end (#144 S2-6b).
            .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .max_concurrent_streams(bounds.streams())
            .layer(tower::layer::layer_fn(move |inner| Gated {
                inner,
                gate: gate.clone(),
            }))
            .add_service(service)
            .add_service(operations)
            .add_service(relay)
            .add_service(states)
            .add_service(scheduler)
            .serve_with_incoming_shutdown(incoming, async move {
                stop.await;
                stopping.stopping.send_replace(true);
            });
        tokio::pin!(serve);
        // Ended on its own (every connection closed once it stopped, or failed), or stopped.
        let ended = tokio::select! {
            r = &mut serve => Some(r),
            _ = stopped.wait_for(|s| *s) => None,
            never = follows => match never {},
        };
        let until = tokio::time::Instant::now() + grace;
        let served = match ended {
            Some(r) => r,
            None => tokio::select! {
                r = tokio::time::timeout_at(until, &mut serve) => r.unwrap_or(Ok(())),
                () = cut_idle(conns.clone(), bounds, readings) => Ok(()),
            },
        };
        const {
            assert!(
                crate::bounds::SERVING.running() <= u32::MAX as usize
                    && crate::bounds::SCHEDULING.running() <= u32::MAX as usize
                    && crate::bounds::TENANT.running() <= u32::MAX as usize
                    && crate::bounds::PLATFORM.running() <= u32::MAX as usize
            )
        };
        if tokio::time::timeout_at(until, running.acquire_many(bounds.running() as u32))
            .await
            .is_err()
        {
            tracing::warn!(
                running = bounds.running().saturating_sub(running.available_permits()),
                "seam server stopped with writes or operations still running: they end on their own"
            );
        }
        cut_all(&conns);
        bound.remove();
        served
    }
}

/// The one call made before the client knows the store: it names none.
const DESCRIBE: &str = "/torngat.seam.v1.Store/Describe";

/// The checks made on a call's head, before its body is decoded, in this order: the protocol
/// number (`FAILED_PRECONDITION` with the server's number), a call the caller may make
/// (`PERMISSION_DENIED`), and, on every call but `Describe`, the store the client was described
/// (`FAILED_PRECONDITION`, its message beginning with [`OTHER_STORE`]) and the run of the
/// controller program (protocol 6: `FAILED_PRECONDITION`, its message beginning with
/// [`OTHER_RUN`]).
#[derive(Debug, Clone)]
struct Gate {
    calls: &'static [&'static [&'static str]],
    /// This server's store, as [`store_header`] writes it.
    store: Arc<str>,
    /// Its controller program's run, as [`run_header`] writes it.
    run: Arc<str>,
}

/// A refusal the client's program ends on (the protocol number's, the store's): the one status
/// of this code the server gives (`no_operation_answers_failed_precondition_as_a_status`).
fn ends_the_client(message: String) -> Status {
    Status::failed_precondition(message)
}

impl Gate {
    fn refusal<B>(&self, request: &http::Request<B>) -> Option<Status> {
        let header = |name| request.headers().get(name).and_then(|v| v.to_str().ok());
        if header(SEAM_PROTOCOL_HEADER) != Some(SEAM_PROTOCOL.to_string().as_str()) {
            return Some(ends_the_client(format!(
                "this seam server speaks protocol {SEAM_PROTOCOL} only"
            )));
        }
        let path = request.uri().path();
        if !self.calls.iter().any(|c| c.contains(&path)) {
            return Some(Status::permission_denied(
                "a call this socket's caller may not make",
            ));
        }
        if path != DESCRIBE && header(SEAM_STORE_HEADER) != Some(&*self.store) {
            return Some(ends_the_client(format!(
                "{OTHER_STORE}this seam server serves {}",
                self.store
            )));
        }
        if path != DESCRIBE && header(SEAM_RUN_HEADER) != Some(&*self.run) {
            return Some(ends_the_client(format!(
                "{OTHER_RUN}this seam server is the controller program's run {}",
                self.run
            )));
        }
        None
    }
}

#[derive(Debug, Clone)]
struct Gated<S> {
    inner: S,
    gate: Gate,
}

type Answer<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S> tower::Service<http::Request<tonic::body::Body>> for Gated<S>
where
    S: tower::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = Answer<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        if let Some(status) = self.gate.refusal(&request) {
            return Box::pin(std::future::ready(Ok(status.into_http())));
        }
        // The service that was made ready, leaving a fresh clone in its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let answer = inner.call(request);
        Box::pin(async move {
            let (mut head, body) = answer.await?.into_parts();
            let body = match head.extensions.remove::<Place>() {
                Some(place) => tonic::body::Body::new(Held {
                    body,
                    place: Some(place),
                }),
                None => body,
            };
            Ok(http::Response::from_parts(head, body))
        })
    }
}

/// The `Store` service, each call a call of the handle.
struct Handler(Arc<Server>);

type Pages = tokio_stream::Iter<std::vec::IntoIter<Result<v1::RowsPage, Status>>>;

/// `pages`, their answer holding `place` until it is sent.
fn stream(pages: Vec<v1::RowsPage>, place: OwnedSemaphorePermit) -> Response<Pages> {
    holding(
        tokio_stream::iter(pages.into_iter().map(Ok).collect::<Vec<_>>()),
        place,
    )
}

impl Server {
    /// A place among the writes and operations running on the socket ([`Bounds::running`]).
    fn running(&self) -> Result<OwnedSemaphorePermit, Status> {
        place(&self.running, "writes and operations running")
    }

    /// Runs `call` (a write or an operation) to its end in a task of its own, also after its
    /// caller went away (Q413 a): a place among `conn`'s calls held until then and then until its
    /// answer is sent, and one among the socket's running calls until it ends.
    async fn to_its_end<T>(
        &self,
        conn: &Conn,
        call: impl Future<Output = T> + Send + 'static,
    ) -> Result<Response<T>, Status>
    where
        T: Send + 'static,
    {
        let place = place(&conn.calls, "calls")?;
        let running = self.running()?;
        let (answer, place) = tokio::spawn(async move {
            let answer = call.await;
            drop(running);
            (answer, place)
        })
        .await
        .map_err(|_| Status::internal("a call's task failed"))?;
        Ok(holding(answer, place))
    }
}

impl Handler {
    /// Runs `write` to its end ([`to_its_end`]); a revision it answers is marked on the
    /// connection's watches.
    async fn write<F>(&self, conn: &Conn, write: F) -> Result<Response<v1::WriteAnswer>, Status>
    where
        F: Future<Output = Result<u64, StoreError>> + Send + 'static,
    {
        let written = conn.written.clone();
        self.0
            .to_its_end(conn, async move {
                let done = write.await;
                if let Ok(revision) = done {
                    written.send_modify(|w| *w = (*w).max(revision));
                }
                write_answer(done)
            })
            .await
    }

    fn view(&self) -> View {
        self.0.seam.view()
    }
}

/// What a write answers.
pub(crate) fn write_answer(done: Result<u64, StoreError>) -> v1::WriteAnswer {
    use v1::write_answer::Answer;
    v1::WriteAnswer {
        answer: Some(match done {
            Ok(revision) => Answer::Revision(revision),
            Err(e) => Answer::Failed(e.to_wire()),
        }),
    }
}

/// The store's watch of `prefixes` through the handle (tests: once the pause, if any, lets it).
async fn store_watch(server: &Server, prefixes: Vec<Prefix>) -> Result<crate::Watch, StoreError> {
    #[cfg(test)]
    if let Some(p) = &server.pause_watch {
        p.wait().await;
    }
    server.seam.watch_any(prefixes).await
}

/// This replica's view now.
fn view_state(view: &View, records: &Records, stopped: bool) -> v1::ViewState {
    let group = view.group();
    let (log, applied, snapshot) = view.progress();
    let record = group.leader.and_then(|l| records(l));
    v1::ViewState {
        id: view.id(),
        believes_leader: view.believes_leader(),
        leader: group.leader,
        leader_node: record.as_ref().map(|(n, _)| n.to_string()),
        leader_address: record.map(|(_, a)| a.to_string()),
        votes: view.votes(),
        voters: group.voters.into_iter().collect(),
        learners: group.learners.into_iter().collect(),
        last_log: group.last_log,
        followers: group
            .followers
            .into_iter()
            .map(|(id, (matched, contact))| v1::Follower {
                id,
                matched,
                contact_ms: contact.map(millis),
            })
            .collect(),
        progress_log: log,
        progress_applied: applied,
        progress_snapshot: snapshot,
        stopped,
    }
}

#[tonic::async_trait]
impl v1::store_server::Store for Handler {
    async fn describe(
        &self,
        r: Request<v1::DescribeRequest>,
    ) -> Result<Response<v1::Description>, Status> {
        // The client ends on a caller other than the one it is; the server answers its own.
        let asked = Caller::from_wire(r.into_inner().caller).map_err(invalid)?;
        let caller = self.0.seam.caller();
        if asked != caller {
            tracing::warn!(
                ?asked,
                ?caller,
                "a client of another caller asked this seam socket"
            );
        }
        let view = self.view();
        Ok(Response::new(v1::Description {
            caller: caller.to_wire(),
            id: view.id(),
            cluster: self.0.cluster.to_wire(),
            node: self.0.seam.node().map(ToString::to_string),
            ca_certificate_pem: self.0.ca_certificate_pem.clone(),
            election_timeout_max_ms: millis(view.election_timeout_max()),
            signs: self.0.seam.signs(),
            mode: self.0.program.mode.to_wire(),
            run: self.0.program.run.to_wire(),
            release: self.0.release.to_owned(),
            peer_address: (self.0.records)(view.id()).map(|(_, a)| a.to_string()),
        }))
    }

    async fn get(&self, r: Request<v1::KeyRequest>) -> Result<Response<v1::GetAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let key = Key::from_wire(r.into_inner().key).map_err(invalid)?;
        use v1::get_answer::Answer;
        let answer = match self.0.seam.get(&key).await {
            Ok(Some(v)) => Answer::Found(v.to_wire()),
            Ok(None) => Answer::Absent(v1::Unit {}),
            Err(e) => Answer::Failed(e.to_wire()),
        };
        Ok(holding(
            v1::GetAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    type ListStream = Pages;

    async fn list(&self, r: Request<v1::ListRequest>) -> Result<Response<Pages>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let m = r.into_inner();
        let prefix = Prefix::from_wire(m.prefix).map_err(invalid)?;
        let after = m
            .start_after
            .map(Key::from_wire)
            .transpose()
            .map_err(invalid)?;
        let limit = usize::try_from(m.limit).unwrap_or(usize::MAX);
        let seam = &self.0.seam;
        let pages = if let Some(most) = m.max_bytes {
            // Capped by the store, as the rows are.
            let most = usize::try_from(most).unwrap_or(usize::MAX);
            let listed = seam.list_within(&prefix, after.as_ref(), limit, most).await;
            listed.map(wire::listed_pages)
        } else {
            let rows = seam.list(&prefix, after.as_ref(), limit).await;
            rows.map(|rows| wire::pages(rows, None))
        };
        let pages = pages.unwrap_or_else(|e| vec![wire::failed_page(e)]);
        Ok(stream(pages, place))
    }

    type ReadPrefixesStream = Pages;

    async fn read_prefixes(
        &self,
        r: Request<v1::PrefixesRequest>,
    ) -> Result<Response<Pages>, Status> {
        let place = place(&self.0.readings, "full readings")?;
        let prefixes = wire::prefixes(r.into_inner().prefixes).map_err(invalid)?;
        let pages = match self.0.seam.read_prefixes(&prefixes).await {
            Ok((rows, index)) => wire::pages(rows, index),
            Err(e) => vec![wire::failed_page(e)],
        };
        Ok(stream(pages, place))
    }

    async fn put(&self, r: Request<v1::PutRequest>) -> Result<Response<v1::WriteAnswer>, Status> {
        let conn = conn(&r)?;
        let (key, value, precondition) = wire::put_from_wire(r.into_inner()).map_err(invalid)?;
        let seam = self.0.seam.clone();
        self.write(
            &conn,
            async move { seam.put(key, value, precondition).await },
        )
        .await
    }

    async fn delete(
        &self,
        r: Request<v1::DeleteRequest>,
    ) -> Result<Response<v1::WriteAnswer>, Status> {
        let conn = conn(&r)?;
        let (key, precondition) = wire::delete_from_wire(r.into_inner()).map_err(invalid)?;
        let seam = self.0.seam.clone();
        self.write(&conn, async move { seam.delete(key, precondition).await })
            .await
    }

    async fn transact(
        &self,
        r: Request<v1::TransactRequest>,
    ) -> Result<Response<v1::WriteAnswer>, Status> {
        let conn = conn(&r)?;
        let txn = wire::transact_from_wire(r.into_inner()).map_err(invalid)?;
        let seam = self.0.seam.clone();
        self.write(&conn, async move { seam.transact(txn).await })
            .await
    }

    async fn confirm_leader(
        &self,
        r: Request<v1::ConfirmRequest>,
    ) -> Result<Response<v1::ConfirmAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        use v1::confirm_answer::Answer;
        let answer = match r.into_inner().within {
            None => match self.0.seam.confirm_leader_index().await {
                Ok(index) => Answer::Index(index),
                Err(e) => Answer::Failed(e.to_wire()),
            },
            Some(w) => {
                let confirmed = self
                    .0
                    .seam
                    .confirm_leader_index_within(within(w.quorum_ms), within(w.apply_ms))
                    .await;
                match confirmed {
                    Ok(index) => Answer::Index(index),
                    Err(e) => Answer::Unconfirmed(Unconfirmed::to_wire(e)),
                }
            }
        };
        Ok(holding(
            v1::ConfirmAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    async fn wait_applied(
        &self,
        r: Request<v1::WaitAppliedRequest>,
    ) -> Result<Response<v1::WaitAppliedAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let m = r.into_inner();
        let deadline = tokio::time::Instant::now() + within(m.within_ms);
        let applied = self.view().applied_up_to(m.index, deadline).await;
        Ok(holding(v1::WaitAppliedAnswer { applied }, place))
    }

    type WatchStream = ReceiverStream<Result<v1::WatchMessage, Status>>;

    async fn watch(
        &self,
        r: Request<Streaming<v1::WatchRequest>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let conn = conn(&r)?;
        let place = place(&conn.watches, "watches")?;
        let mut requests = r.into_inner();
        use v1::watch_request::Request as Asked;
        let prefixes = match requests.message().await? {
            Some(v1::WatchRequest {
                request: Some(Asked::Subscribe(p)),
            }) => wire::prefixes(p.prefixes).map_err(invalid)?,
            _ => {
                return Err(Status::invalid_argument(
                    "a watch takes `subscribe` once, first, then `progress`",
                ));
            }
        };
        let (tx, rx) = mpsc::channel(crate::bounds::WATCH_QUEUE);
        use v1::watch_message::Message;
        let first = |message| {
            Ok(v1::WatchMessage {
                message: Some(message),
            })
        };
        match store_watch(&self.0, prefixes).await {
            Err(e) => {
                let _ = tx.try_send(first(Message::Ended(e.to_wire())));
            }
            Ok(store_watch) => {
                // The store's watch exists: a read sent after this is served after it.
                let _ = tx.try_send(first(Message::Subscribed(v1::Unit {})));
                tokio::spawn(
                    watch::Task {
                        watch: store_watch,
                        requests,
                        tx,
                        written: conn.written.subscribe(),
                        view: self.view(),
                        stopping: self.0.stopping.subscribe(),
                        _place: place,
                        #[cfg(any(test, feature = "test-util"))]
                        hold_groups: self.0.hold_groups.clone(),
                    }
                    .run(),
                );
            }
        }
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type ViewStream = ReceiverStream<Result<v1::ViewState, Status>>;

    async fn view(
        &self,
        r: Request<v1::ViewRequest>,
    ) -> Result<Response<Self::ViewStream>, Status> {
        let place = place(&conn(&r)?.views, "views")?;
        let view = self.view();
        let records = self.0.records.clone();
        let mut stopping = self.0.stopping.subscribe();
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let _place = place;
            let mut changes = view.changes();
            loop {
                // Raft stopped: the last state says so, and no change comes.
                let stopped = changes.stopped();
                if tx
                    .send(Ok(view_state(&view, &records, stopped)))
                    .await
                    .is_err()
                    || stopped
                {
                    return;
                }
                tokio::select! {
                    more = changes.changed() => if !more {
                        let _ = tx.send(Ok(view_state(&view, &records, true))).await;
                        return;
                    },
                    () = tx.closed() => return,
                    () = async { let _ = stopping.wait_for(|s| *s).await; } => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn local_get(
        &self,
        r: Request<v1::KeyRequest>,
    ) -> Result<Response<v1::LocalGetAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let key = Key::from_wire(r.into_inner().key).map_err(invalid)?;
        use v1::local_get_answer::Answer;
        // The handle makes the blocking point read off the async threads.
        let answer = match self.0.seam.local_get(&key).await {
            Ok(read) => {
                let applied_index = read.applied_index();
                Answer::Read(v1::LocalRead {
                    value: read.into_stale_value().map(Wire::to_wire),
                    applied_index,
                })
            }
            Err(e) => Answer::Failed(e.to_wire()),
        };
        Ok(holding(
            v1::LocalGetAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    async fn apply_read_index(
        &self,
        r: Request<v1::ApplyReadIndexRequest>,
    ) -> Result<Response<v1::ApplyReadIndexAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let deadline = tokio::time::Instant::now() + within(r.into_inner().within_ms);
        use v1::apply_read_index_answer::Answer;
        let answer = match self.0.source.apply_read_index(deadline).await {
            Ok(index) => Answer::Index(index),
            Err(e) => Answer::Failed(e.to_string()),
        };
        Ok(holding(
            v1::ApplyReadIndexAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    type ReadBehindLeaderStream = Pages;

    async fn read_behind_leader(
        &self,
        r: Request<v1::ReadBehindLeaderRequest>,
    ) -> Result<Response<Pages>, Status> {
        let place = place(&self.0.readings, "full readings")?;
        let m = r.into_inner();
        let prefixes = wire::prefixes(m.prefixes).map_err(invalid)?;
        let deadline = tokio::time::Instant::now() + within(m.within_ms);
        let read = self
            .0
            .seam
            .read_behind_leader(&*self.0.source, prefixes, deadline)
            .await;
        let pages = match read {
            Ok((rows, index)) => wire::pages(rows, index),
            // Why, for this log only (`seam.proto`).
            Err(e) => {
                tracing::info!(error = %e, "a read behind the leader for the seam's client failed");
                vec![wire::failed_page(StoreError::Unavailable)]
            }
        };
        Ok(stream(pages, place))
    }

    /// One message, whole or a failure; its place is a call's, held until it is sent.
    async fn read_set(
        &self,
        r: Request<v1::ReadSetRequest>,
    ) -> Result<Response<v1::ReadSetAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let m = r.into_inner();
        let set = wire::read_set(m.keys, m.prefixes).map_err(invalid)?;
        let deadline = tokio::time::Instant::now() + within(m.within_ms);
        use v1::read_set_answer::Answer;
        let answer = match self.0.seam.read_set(set, deadline).await {
            Ok(read) => Answer::Read(wire::set_read_to_wire(read)),
            Err(e) => Answer::Failed(e.to_wire()),
        };
        Ok(holding(
            v1::ReadSetAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    async fn lead_token(
        &self,
        r: Request<v1::LeadTokenRequest>,
    ) -> Result<Response<v1::LeadAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        use v1::lead_answer::Answer;
        let answer = match self.0.seam.lead_token().await {
            Ok(lead) => Answer::Lead(lead.to_wire()),
            Err(e) => Answer::Failed(e.to_wire()),
        };
        Ok(holding(
            v1::LeadAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }

    /// Runs to its end as a write does ([`Server::to_its_end`]); it changes no key, so it marks
    /// no watch.
    async fn barrier(
        &self,
        r: Request<v1::BarrierRequest>,
    ) -> Result<Response<v1::BarrierAnswer>, Status> {
        let conn = conn(&r)?;
        let fence = wire::required(r.into_inner().fence, "a barrier's fence").map_err(invalid)?;
        let seam = self.0.seam.clone();
        self.0
            .to_its_end(&conn, async move {
                use v1::barrier_answer::Answer;
                v1::BarrierAnswer {
                    answer: Some(match seam.barrier(fence).await {
                        Ok(index) => Answer::Index(index),
                        Err(e) => Answer::Failed(e.to_wire()),
                    }),
                }
            })
            .await
    }

    async fn transact_in(
        &self,
        r: Request<v1::TransactInRequest>,
    ) -> Result<Response<v1::WriteAnswer>, Status> {
        let conn = conn(&r)?;
        let (lead, fence, txn) = wire::transact_in_from_wire(r.into_inner()).map_err(invalid)?;
        let seam = self.0.seam.clone();
        self.write(
            &conn,
            async move { seam.transact_in(&lead, fence, txn).await },
        )
        .await
    }

    async fn volume_key_destroyed(
        &self,
        r: Request<v1::VolumeKeyDestroyedRequest>,
    ) -> Result<Response<v1::VolumeKeyDestroyedAnswer>, Status> {
        let place = place(&conn(&r)?.calls, "calls")?;
        let volume = uuid::Uuid::from_wire(r.into_inner().volume).map_err(invalid)?;
        use v1::volume_key_destroyed_answer::Answer;
        let answer = match self.0.seam.volume_key_destroyed(volume).await {
            Ok(destroyed) => Answer::Destroyed(destroyed),
            Err(e) => Answer::Failed(e.to_wire()),
        };
        Ok(holding(
            v1::VolumeKeyDestroyedAnswer {
                answer: Some(answer),
            },
            place,
        ))
    }
}

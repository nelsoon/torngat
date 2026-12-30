//! The seam's client (#144 S2-5b, S2-5c): the serving program's side of `seam.proto`'s `Store`
//! and `Operations` services, over the controller program's Unix socket.
//!
//! The second form of [`crate::Seam`] since S2-5d ([`crate::Seam::connected`]). It gives the
//! serving code the store's calls as the handle gives them (`Kv`, `Leadership`, a watch, the view,
//! the local read, `ReadIndexed`), and the controller program's operations (`Operations`,
//! `PlatformKeyOperations`, `BackupOperations`, and the three of S2-2 and the eight of S2-3c as
//! methods), each answer converted back into the type it had in one process.
//!
//! - **The server is checked** before anything is sent: its user, from the kernel's credentials,
//!   is the one the client was told ([`Fault::WrongServer`] otherwise).
//! - **A lost answer is an unknown outcome** (spec E4): a status in place of a write's answer, a
//!   lost connection, or an answer that decodes but does not convert is
//!   [`StoreError::Unavailable`], never a refusal and never done. A read's is the same; an
//!   operation's is `OpError::Store(StoreError::Unavailable)`, and `Volume.Key`'s counts 2 writes.
//! - **A write returns after its watches marked it**: only after its answer arrived and every
//!   watch this client had open when it sent the write received that revision's mark, or ended.
//!   So a write's own change is in each such watch's queue when the write returns, as in one
//!   process.
//! - **A write or an operation holds its place until it ends**, in a task of its own, also when
//!   its caller goes away, so the server never refuses a write or an operation of this client for
//!   the calls in flight. A read its caller cancels gives its place back before the server has
//!   seen the reset: a call sent in that moment can be refused (`RESOURCE_EXHAUSTED`,
//!   `Unavailable` to its caller).
//! - **Without a connection** the view fails closed: no leader known, not the leader, not a
//!   voter. The connection is made again when a call needs it; the view's stream with a back-off.
//!   A server that hangs is noticed by HTTP/2's keepalive, the one between members
//!   ([`torngat_proto::http2::KEEPALIVE_INTERVAL`]).
//! - **Another protocol number** is a fault the program ends on ([`Fault::Version`],
//!   [`Client::fault`], awaited with [`Client::faulted`]), to be started again from the file on
//!   disk (spec E19). Once a fault is met the view's stream is not made again: the view stays
//!   without a connection (fails closed) and its changes end. Ending the program on it is the
//!   serving program's `main`, in S2-6.
//! - **Another store** is one too ([`Fault::OtherStore`]): every call but `Describe` names the
//!   store `Describe` gave once, at [`Client::connect`] (the cluster's uid and the replica's id),
//!   and the server refuses it before the body when it serves another, so that a client never
//!   goes on against a controller program that came back restored or joined again under it.
//! - **Another caller's socket** is one too ([`Fault::OtherCaller`], protocol 5): a client is the
//!   serving program's or the scheduling program's ([`Config::caller`]); `Describe` names it, the
//!   server answers the caller it serves, and a client that finds another does not connect. Its
//!   bounds are its caller's ([`crate::bounds::Bounds::of`]).
//! - **Another run of the controller program** is one too ([`Fault::OtherRun`], protocol 6,
//!   owner's decision Q519 a): every call but `Describe` names the run `Describe` gave, and the
//!   server refuses another before the body. A connection made again to the same run goes on (a
//!   stall); one to another run (a controller program started again, perhaps in another mode)
//!   ends the program, so that nothing cached of the description outlives its run. So does
//!   **nobody listening** on the socket ([`Fault::NoServer`], #144 S2-6e): no file, or a
//!   connection refused, once `Describe` had answered. **Another release** is [`Fault::Version`],
//!   at [`Client::connect`] (Q288 a: matched exactly).
//! - **The two services asked the other way** (protocol 6, the serving caller's): the boot
//!   attestation's relay, served with the serving program's own links ([`Client::serve_relay`]), and
//!   the serving program's state ([`Client::report_serving`]). The scheduling caller's one of the
//!   kind (protocol 16): the scheduler's state ([`Client::report_scheduler`]).
//! - **The scheduling caller's calls** (S2-5d-3): its lead, a barrier and a write pinned to the
//!   lead, each of the last two with its fence, and the question on a volume's key. A barrier or a
//!   pinned write whose answer is lost is an unknown outcome, never sent again here: the next
//!   barrier orders it (Q413 a). A watch's progress ([`ClientWatch::reached`]) is asked on the
//!   watch's own stream, which stays open while the watch lives.

mod operations;
mod relay;
mod watch;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Response, Status};
use torngat_api::Name;
use torngat_members::leader::{Answer, Read, ReadIndexed, Records};
use torngat_proto::http2::{KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT};
use torngat_proto::seam::{
    MAX_MESSAGE_BYTES, OTHER_RUN, OTHER_STORE, SEAM_PROTOCOL, SEAM_PROTOCOL_HEADER,
    SEAM_RUN_HEADER, SEAM_STORE_HEADER, max_bytes, run_header, store_header, v1,
};
use torngat_store::{
    ClusterUid, GroupView, Key, Kv, LeadToken, Leadership, Listed, NodeId, Precondition, Prefix,
    ReadSet, Rows, SetRead, StoreError, Transaction, Unconfirmed, Versioned,
};
use uuid::Uuid;

pub use relay::Ended;
pub use watch::ClientWatch;

use crate::bounds::{Bounds, CALL_WITHIN, WATCH_QUEUE};
use crate::server::RELEASE;
use crate::wire::Wire;
use crate::{Caller, Fence, Mode};

/// The least and the most time between two attempts at the view's stream.
const BACKOFF: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(2));

/// Where the controller program serves the seam, the user it must run as, and the caller this
/// client is.
#[derive(Debug, Clone)]
pub struct Config {
    pub path: PathBuf,
    /// The controller program's user, which the socket's server must be.
    pub server_uid: u32,
    /// The program this client is: the socket must serve its calls ([`Fault::OtherCaller`]).
    pub caller: Caller,
}

/// A fault the client cannot get over: the program ends and is started again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The server refused this client's protocol number (`FAILED_PRECONDITION`), with its text.
    #[error("the seam's server speaks another protocol: {0}")]
    Version(String),
    /// The server serves another store than the one `Describe` gave (`FAILED_PRECONDITION`), with
    /// its text.
    #[error("the seam's server serves another store: {0}")]
    OtherStore(String),
    /// The socket is served by another user than the one told.
    #[error("the seam's socket is served by another user than the controller program's")]
    WrongServer,
    /// The socket serves another caller's calls than this client's (`Describe`, protocol 5).
    #[error("the seam's socket serves another program than this one")]
    OtherCaller,
    /// The server is another run of the controller program than the one `Describe` gave
    /// (`FAILED_PRECONDITION`, protocol 6), with its text.
    #[error("the seam's server is another run of the controller program: {0}")]
    OtherRun(String),
    /// Nobody listens on the socket any more (no file, or a connection refused), once
    /// `Describe` had answered on it: the controller program ended (#144 S2-6e, Q519 a).
    #[error("nobody listens on the seam's socket any more: the controller program ended")]
    NoServer,
}

/// Why [`Client::connect`] did not connect.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error(transparent)]
    Fault(Fault),
    #[error("the seam's server did not answer: {0}")]
    Unavailable(String),
}

/// Adds the protocol number to `Describe`, the one call that names no store: it is what names it.
#[derive(Debug, Clone, Copy)]
struct Describing;

impl Interceptor for Describing {
    fn call(&mut self, mut request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        request.metadata_mut().insert(
            SEAM_PROTOCOL_HEADER,
            tonic::metadata::MetadataValue::from(SEAM_PROTOCOL),
        );
        Ok(request)
    }
}

/// Adds the protocol number, the store and the run `Describe` gave to every other call: every
/// client the [`Client`] keeps is built with it, so none can send a call without them.
#[derive(Debug, Clone)]
struct Named {
    store: tonic::metadata::AsciiMetadataValue,
    run: tonic::metadata::AsciiMetadataValue,
}

impl Interceptor for Named {
    fn call(&mut self, request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        let mut request = Describing.call(request)?;
        let metadata = request.metadata_mut();
        metadata.insert(SEAM_STORE_HEADER, self.store.clone());
        metadata.insert(SEAM_RUN_HEADER, self.run.clone());
        Ok(request)
    }
}

type Rpc = v1::store_client::StoreClient<InterceptedService<Channel, Named>>;
type OpsRpc = v1::operations_client::OperationsClient<InterceptedService<Channel, Named>>;
type RelayRpc = v1::relay_client::RelayClient<InterceptedService<Channel, Named>>;
type ServingRpc = v1::serving_client::ServingClient<InterceptedService<Channel, Named>>;
type SchedulingRpc = v1::scheduling_client::SchedulingClient<InterceptedService<Channel, Named>>;

/// The view as the last `ViewState` said.
#[derive(Debug, Clone, Default)]
struct Seen {
    believes_leader: bool,
    leader: Option<NodeId>,
    record: Option<(Name, SocketAddr)>,
    votes: bool,
    group: GroupView,
    progress: (u64, u64, u64),
    stopped: bool,
    /// When the view's stream it came on gave its first view ([`Client::connected_since`]).
    since: Option<std::time::Instant>,
}

impl Seen {
    /// The view of `m`, or `None` when it does not convert (as without a connection).
    fn from_wire(m: v1::ViewState) -> Option<Self> {
        let record = match (m.leader_node, m.leader_address) {
            (Some(n), Some(a)) => Some((Name::new(n).ok()?, a.parse().ok()?)),
            (None, None) => None,
            _ => return None,
        };
        Some(Self {
            believes_leader: m.believes_leader,
            leader: m.leader,
            record,
            votes: m.votes,
            group: GroupView {
                leader: m.leader,
                voters: m.voters.into_iter().collect(),
                learners: m.learners.into_iter().collect(),
                last_log: m.last_log,
                followers: m
                    .followers
                    .into_iter()
                    .map(|f| (f.id, (f.matched, f.contact_ms.map(Duration::from_millis))))
                    .collect(),
            },
            progress: (m.progress_log, m.progress_applied, m.progress_snapshot),
            stopped: m.stopped,
            since: None,
        })
    }
}

/// What `Describe` said, once per client.
#[derive(Debug, Clone)]
struct Described {
    id: NodeId,
    cluster: ClusterUid,
    node: Option<Name>,
    ca_certificate_pem: String,
    election_timeout_max: Duration,
    signs: bool,
    caller: Caller,
    mode: Mode,
    run: Uuid,
    release: String,
    peer_address: Option<SocketAddr>,
}

impl Described {
    fn from_wire(m: v1::Description) -> Option<Self> {
        Some(Self {
            caller: Caller::from_wire(m.caller).ok()?,
            mode: Mode::from_wire(m.mode).ok()?,
            run: Uuid::from_wire(m.run).ok()?,
            release: m.release,
            peer_address: m.peer_address.map(|a| a.parse()).transpose().ok()?,
            id: m.id,
            cluster: ClusterUid::from_wire(m.cluster).ok()?,
            node: m.node.map(Name::new).transpose().ok()?,
            ca_certificate_pem: m.ca_certificate_pem,
            election_timeout_max: Duration::from_millis(m.election_timeout_max_ms),
            signs: m.signs,
        })
    }
}

struct Inner {
    rpc: Rpc,
    ops: OpsRpc,
    relay: RelayRpc,
    serving: ServingRpc,
    scheduling: SchedulingRpc,
    described: Described,
    view: tokio::sync::watch::Receiver<Option<Seen>>,
    /// Whether a view said Raft stopped: it does not start again.
    stopped: Arc<AtomicBool>,
    fault: Arc<tokio::sync::watch::Sender<Option<Fault>>>,
    /// The watches open, for a write to wait for their marks.
    open: Mutex<Vec<Weak<watch::Marks>>>,
    calls: Arc<Semaphore>,
    watches: Arc<Semaphore>,
    readings: Arc<Semaphore>,
    view_task: tokio::task::AbortHandle,
    /// Tests: the answers of the next operations still to be dropped ([`Client::lose_answers`]).
    #[cfg(feature = "test-util")]
    lose: std::sync::atomic::AtomicUsize,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.view_task.abort();
    }
}

/// The serving program's client of the seam. Cheap to clone: clones share one connection.
#[derive(Clone)]
pub struct Client(Arc<Inner>);

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.0.described.id)
            .finish_non_exhaustive()
    }
}

/// The changes of the client's view ([`crate::Changes`] in the second form): one at each view
/// received or lost; none once the view's stream ended for good (the client gone, or a fault).
pub(crate) struct ViewChanges {
    view: tokio::sync::watch::Receiver<Option<Seen>>,
    stopped: Arc<AtomicBool>,
}

impl ViewChanges {
    /// Whether the server said Raft stopped.
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Waits for the next view or its loss: `false` once none can come.
    pub(crate) async fn changed(&mut self) -> bool {
        self.view.changed().await.is_ok()
    }
}

/// A place among `places`, waited for (the client queues where the server would refuse).
async fn place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, StoreError> {
    places
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| StoreError::Closed)
}

/// A status in place of an answer: the refusal of the version, of the store or of the run is a
/// fault; every one is an unknown outcome to the caller.
fn lost(fault: &tokio::sync::watch::Sender<Option<Fault>>, status: &Status) -> StoreError {
    if status.code() == tonic::Code::FailedPrecondition {
        let text = status.message().to_owned();
        fault.send_replace(Some(if text.starts_with(OTHER_STORE) {
            Fault::OtherStore(text)
        } else if text.starts_with(OTHER_RUN) {
            Fault::OtherRun(text)
        } else {
            Fault::Version(text)
        }));
    }
    StoreError::Unavailable
}

/// A write's answer, or the unknown outcome ([`StoreError::Unavailable`]) for a status or an
/// answer that does not convert.
fn write_answer(answer: v1::WriteAnswer) -> Result<u64, StoreError> {
    use v1::write_answer::Answer;
    match answer.answer {
        Some(Answer::Revision(r)) => Ok(r),
        Some(Answer::Failed(f)) => Err(failure(f)),
        None => Err(StoreError::Unavailable),
    }
}

impl Client {
    /// Connects to the seam at `config.path`, checks that its server runs as
    /// `config.server_uid`, and returns once `Describe` and the first view arrived.
    pub async fn connect(config: Config) -> Result<Self, ConnectError> {
        let fault = Arc::new(tokio::sync::watch::Sender::new(None));
        let checked = fault.clone();
        // Set once `Describe` answered: from then on, nobody listening is a fault.
        let described_once = Arc::new(AtomicBool::new(false));
        let known = described_once.clone();
        let Config {
            path,
            server_uid,
            caller,
        } = config;
        let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let path = path.clone();
            let fault = checked.clone();
            let known = known.clone();
            async move {
                let stream = UnixStream::connect(&path).await.inspect_err(|e| {
                    use std::io::ErrorKind::{ConnectionRefused, NotFound};
                    if known.load(Ordering::Acquire)
                        && matches!(e.kind(), ConnectionRefused | NotFound)
                    {
                        fault.send_replace(Some(Fault::NoServer));
                    }
                })?;
                if stream.peer_cred()?.uid() != server_uid {
                    fault.send_replace(Some(Fault::WrongServer));
                    return Err(std::io::Error::other(Fault::WrongServer));
                }
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        });
        // The URI is not used: the connector dials the socket.
        let channel = Endpoint::from_static("http://seam.invalid")
            .timeout(CALL_WITHIN + Duration::from_secs(5))
            .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .connect_with_connector_lazy(connector);
        let unavailable = |s: &Status, fault: &tokio::sync::watch::Sender<Option<Fault>>| {
            lost(fault, s);
            match fault.borrow().clone() {
                Some(f) => ConnectError::Fault(f),
                None => ConnectError::Unavailable(s.message().to_owned()),
            }
        };
        let described =
            v1::store_client::StoreClient::with_interceptor(channel.clone(), Describing)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES)
                .describe(v1::DescribeRequest {
                    caller: caller.to_wire(),
                })
                .await
                .map_err(|s| unavailable(&s, &fault))?
                .into_inner();
        let described = Described::from_wire(described).ok_or_else(|| {
            ConnectError::Unavailable("a description this version cannot read".into())
        })?;
        if described.caller != caller {
            return Err(ConnectError::Fault(Fault::OtherCaller));
        }
        if described.release != RELEASE {
            let f = Fault::Version(format!(
                "the controller program is release {}, this program {RELEASE}",
                described.release
            ));
            fault.send_replace(Some(f.clone()));
            return Err(ConnectError::Fault(f));
        }
        described_once.store(true, Ordering::Release);
        let bounds = Bounds::of(caller);
        let unnamed = |_| ConnectError::Unavailable("a store or a run that cannot be named".into());
        let named = Named {
            store: store_header(described.cluster.as_bytes(), described.id)
                .parse()
                .map_err(unnamed)?,
            run: run_header(described.run.as_bytes())
                .parse()
                .map_err(unnamed)?,
        };
        let rpc = v1::store_client::StoreClient::with_interceptor(channel.clone(), named.clone())
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let ops = v1::operations_client::OperationsClient::with_interceptor(
            channel.clone(),
            named.clone(),
        )
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let relay = v1::relay_client::RelayClient::with_interceptor(channel.clone(), named.clone())
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let serving =
            v1::serving_client::ServingClient::with_interceptor(channel.clone(), named.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let scheduling = v1::scheduling_client::SchedulingClient::with_interceptor(channel, named)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let (seen, view) = tokio::sync::watch::channel(None);
        let stopped = Arc::new(AtomicBool::new(false));
        let view_task = tokio::spawn(follow_view(
            rpc.clone(),
            seen,
            stopped.clone(),
            fault.clone(),
        ))
        .abort_handle();
        let mut first = view.clone();
        let viewed = tokio::time::timeout(CALL_WITHIN, async {
            first.wait_for(Option::is_some).await.is_ok()
        })
        .await;
        if viewed != Ok(true) {
            view_task.abort();
            return Err(match fault.borrow().clone() {
                Some(f) => ConnectError::Fault(f),
                None => ConnectError::Unavailable("no view of the store in time".into()),
            });
        }
        Ok(Self(Arc::new(Inner {
            rpc,
            ops,
            relay,
            serving,
            scheduling,
            described,
            view,
            stopped,
            fault,
            open: Mutex::default(),
            calls: Arc::new(Semaphore::new(bounds.calls_in_flight)),
            watches: Arc::new(Semaphore::new(bounds.watches)),
            readings: Arc::new(Semaphore::new(bounds.full_readings)),
            view_task,
            #[cfg(feature = "test-util")]
            lose: std::sync::atomic::AtomicUsize::new(0),
        })))
    }

    /// The fault this client met, if any: the program ends on one.
    pub fn fault(&self) -> Option<Fault> {
        self.0.fault.borrow().clone()
    }

    /// The fault this client met, to be awaited (`wait_for(Option::is_some)`): the serving
    /// program ends on one (S2-6 wires its `main` to it).
    pub fn faulted(&self) -> tokio::sync::watch::Receiver<Option<Fault>> {
        self.0.fault.subscribe()
    }

    /// The changes of its view, from now.
    pub(crate) fn view_changes(&self) -> ViewChanges {
        let mut view = self.0.view.clone();
        view.borrow_and_update();
        ViewChanges {
            view,
            stopped: self.0.stopped.clone(),
        }
    }

    /// Raises `fault` as a call that met it would (tests).
    #[cfg(test)]
    pub(crate) fn raise(&self, fault: Fault) {
        self.0.fault.send_replace(Some(fault));
    }

    /// Whether its view's stream is still followed (tests).
    #[cfg(test)]
    pub(crate) fn following(&self) -> bool {
        !self.0.view_task.is_finished()
    }

    /// Tests: the answers of the next `n` operations are dropped once they arrived, as a
    /// connection cut then would drop them: each is an unknown outcome to its caller. Never in a
    /// release build.
    #[cfg(feature = "test-util")]
    pub fn lose_answers(&self, n: usize) {
        self.0.lose.store(n, Ordering::SeqCst);
    }

    /// Whether this operation's answer is to be dropped ([`Client::lose_answers`]).
    pub(crate) fn loses_answer(&self) -> bool {
        #[cfg(feature = "test-util")]
        {
            self.0
                .lose
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        }
        #[cfg(not(feature = "test-util"))]
        false
    }

    fn rpc(&self) -> Rpc {
        self.0.rpc.clone()
    }

    fn lost(&self, status: &Status) -> StoreError {
        lost(&self.0.fault, status)
    }

    /// A place among the calls in flight, waited for.
    async fn call_place(&self) -> Result<OwnedSemaphorePermit, StoreError> {
        place(&self.0.calls).await
    }

    /// The free places among its calls in flight (tests).
    #[cfg(test)]
    pub(crate) fn free_calls(&self) -> usize {
        self.0.calls.available_permits()
    }

    /// Whether it has a view now, that is a connection (tests).
    #[cfg(test)]
    pub(crate) fn viewing(&self) -> bool {
        self.0.view.borrow().is_some()
    }

    /// The cluster's store uid.
    pub fn cluster(&self) -> ClusterUid {
        self.0.described.cluster
    }

    /// The node of the controller this client is the serving program of.
    pub fn node(&self) -> Option<&Name> {
        self.0.described.node.as_ref()
    }

    /// The peer address of the controller this client is the serving program of, from its member
    /// record as `Describe` gave it (protocol 11); `None`: that replica had no such record yet. Not
    /// followed: a record's address changes only while the member is being added
    /// (`torngat_members::set_address`), or with a new run of the controller program, which ends
    /// this client.
    pub fn peer_address(&self) -> Option<SocketAddr> {
        self.0.described.peer_address
    }

    /// The cluster CA's certificate (PEM).
    pub fn ca_certificate_pem(&self) -> &str {
        &self.0.described.ca_certificate_pem
    }

    /// The longest election timeout of the store's Raft settings.
    pub fn election_timeout_max(&self) -> Duration {
        self.0.described.election_timeout_max
    }

    /// Whether the controller program has the operations that sign, as `Describe` said.
    pub fn signs(&self) -> bool {
        self.0.described.signs
    }

    /// The caller this client is, which its socket serves (checked at [`Client::connect`]).
    pub fn caller(&self) -> Caller {
        self.0.described.caller
    }

    /// What the serving program runs for its controller program, as `Describe` said (protocol 6).
    pub fn mode(&self) -> Mode {
        self.0.described.mode
    }

    fn seen<T>(&self, f: impl FnOnce(&Seen) -> T, without: T) -> T {
        self.0.view.borrow().as_ref().map_or(without, f)
    }

    /// Since when it has a view of the controller program without a break: the first view of its
    /// view's stream now open. `None` without a connection; a later instant after each break. While
    /// it has none the serving program can admit no heartbeat (#144 S2-6e).
    pub fn connected_since(&self) -> Option<std::time::Instant> {
        self.seen(|s| s.since, None)
    }

    /// Whether it votes; `false` without a connection.
    pub fn votes(&self) -> bool {
        self.seen(|s| s.votes, false)
    }

    /// Its Raft group as it sees it; empty without a connection.
    pub fn group(&self) -> GroupView {
        self.seen(|s| s.group.clone(), GroupView::default())
    }

    /// Its progress, for diagnostics only; zeros without a connection.
    pub fn progress(&self) -> (u64, u64, u64) {
        self.seen(|s| s.progress, (0, 0, 0))
    }

    /// Whether the server said Raft stopped; once it did, also without a connection.
    pub fn stopped(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }

    /// The node and peer address of member `id` as the view names them: the known leader only;
    /// `None` for any other, and without a connection.
    pub fn records(&self) -> Records {
        let view = self.0.view.clone();
        Arc::new(move |id| {
            view.borrow()
                .as_ref()
                .filter(|s| s.leader == Some(id))
                .and_then(|s| s.record.clone())
        })
    }

    /// `WaitApplied`: whether the replica has applied every entry up to `index` by `deadline`;
    /// `false` for a lost answer.
    pub async fn applied_up_to(&self, index: u64, deadline: tokio::time::Instant) -> bool {
        let Ok(_place) = self.call_place().await else {
            return false;
        };
        let within = deadline.saturating_duration_since(tokio::time::Instant::now());
        match self
            .rpc()
            .wait_applied(v1::WaitAppliedRequest {
                index,
                within_ms: u64::try_from(within.as_millis()).unwrap_or(u64::MAX),
            })
            .await
        {
            Ok(r) => r.into_inner().applied,
            Err(s) => {
                self.lost(&s);
                false
            }
        }
    }

    /// `ConfirmLeader` with its two bounds, as `Seam::confirm_leader_index_within`. A lost answer
    /// is late ([`Unconfirmed::QuorumLate`]), never `NotLeader`.
    pub async fn confirm_leader_index_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<u64, Unconfirmed> {
        let _place = self
            .call_place()
            .await
            .map_err(|_| Unconfirmed::QuorumLate)?;
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let answer = self
            .rpc()
            .confirm_leader(v1::ConfirmRequest {
                within: Some(v1::ConfirmWithin {
                    quorum_ms: ms(quorum),
                    apply_ms: ms(apply),
                }),
            })
            .await;
        use v1::confirm_answer::Answer;
        match answer.map(Response::into_inner) {
            Ok(v1::ConfirmAnswer {
                answer: Some(Answer::Index(i)),
            }) => Ok(i),
            Ok(v1::ConfirmAnswer {
                answer: Some(Answer::Unconfirmed(u)),
            }) => Err(Unconfirmed::from_wire(u).unwrap_or(Unconfirmed::QuorumLate)),
            Ok(_) => Err(Unconfirmed::QuorumLate),
            Err(s) => {
                self.lost(&s);
                Err(Unconfirmed::QuorumLate)
            }
        }
    }

    /// `ConfirmLeader` by the store's own bounds: the read index.
    pub async fn confirm_leader_index(&self) -> Result<u64, StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .confirm_leader(v1::ConfirmRequest { within: None })
            .await;
        use v1::confirm_answer::Answer;
        match answer.map(Response::into_inner) {
            Ok(v1::ConfirmAnswer {
                answer: Some(Answer::Index(i)),
            }) => Ok(i),
            Ok(v1::ConfirmAnswer {
                answer: Some(Answer::Failed(f)),
            }) => Err(failure(f)),
            Ok(_) => Err(StoreError::Unavailable),
            Err(s) => Err(self.lost(&s)),
        }
    }

    /// `LocalGet`: the replica's applied value of `key`, for the keys of
    /// `crate::SERVING_LOCAL_GETS` only (the server's handle refuses the others).
    pub async fn local_get(&self, key: &Key) -> Result<crate::LocalRead, StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .local_get(v1::KeyRequest {
                key: key.as_str().to_owned(),
            })
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::local_get_answer::Answer;
        match answer.answer {
            Some(Answer::Read(r)) => Ok(crate::LocalRead {
                value: match r.value {
                    Some(v) => Some(Versioned::from_wire(v).map_err(|_| StoreError::Unavailable)?),
                    None => None,
                },
                applied_index: r.applied_index,
            }),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }

    /// `Watch`: the changes under `prefixes`, from the moment the server subscribed; returns once
    /// it did (`subscribed`), so that a read after it misses no change. A refusal is the
    /// handle's.
    pub async fn watch_any(&self, prefixes: Vec<Prefix>) -> Result<ClientWatch, StoreError> {
        let place = place(&self.0.watches).await?;
        let subscribe = v1::WatchRequest {
            request: Some(v1::watch_request::Request::Subscribe(v1::PrefixesRequest {
                prefixes: prefixes.into_iter().map(Wire::to_wire).collect(),
            })),
        };
        // Kept open while the watch lives: its progress requests follow (`ClientWatch::reached`).
        // Room for the subscription and as many requests as the server holds unanswered.
        let (requests, asked) = tokio::sync::mpsc::channel(WATCH_QUEUE + 1);
        requests
            .try_send(subscribe)
            .map_err(|_| StoreError::Unavailable)?;
        let mut stream = self
            .rpc()
            .watch(tokio_stream::wrappers::ReceiverStream::new(asked))
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::watch_message::Message;
        match stream.message().await {
            Ok(Some(v1::WatchMessage {
                message: Some(Message::Subscribed(_)),
            })) => {}
            Ok(Some(v1::WatchMessage {
                message: Some(Message::Ended(f)),
            })) => return Err(failure(f)),
            Ok(_) => return Err(StoreError::Unavailable),
            Err(s) => return Err(self.lost(&s)),
        }
        let watch = ClientWatch::start(stream, place, requests);
        let mut open = self.0.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|w| w.strong_count() > 0);
        open.extend([Arc::downgrade(&watch.marks)]);
        Ok(watch)
    }

    /// The watches open now.
    fn open_watches(&self) -> Vec<Arc<watch::Marks>> {
        let mut open = self.0.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|w| w.strong_count() > 0);
        open.iter().filter_map(Weak::upgrade).collect()
    }

    /// Sends a write and waits for its answer, then for the mark of its revision on every watch
    /// that was open when it was sent (or for its end). The write runs in a task of its own that
    /// holds its place until the answer came, also if this caller goes away. A watch whose mark
    /// has not come [`CALL_WITHIN`] after the answer, all watches together, is ended (its reader
    /// lists again).
    async fn write<F>(&self, send: F) -> Result<u64, StoreError>
    where
        F: Future<Output = Result<Response<v1::WriteAnswer>, Status>> + Send + 'static,
    {
        let place = self.call_place().await?;
        let open = self.open_watches();
        let revision = write_answer(self.to_its_end(place, send).await?)?;
        let deadline = tokio::time::Instant::now() + CALL_WITHIN;
        for marks in open {
            let mut state = marks.state.subscribe();
            let marked = state.wait_for(|&(at, ended)| ended || at >= revision);
            if tokio::time::timeout_at(deadline, marked).await.is_err() {
                marks.end();
            }
        }
        Ok(revision)
    }

    /// Sends a write or an operation (`send`) in a task of its own that holds `place` until its
    /// answer came, also if this caller goes away: its answer, or the unknown outcome for a status
    /// or a lost connection.
    async fn to_its_end<M, F>(&self, place: OwnedSemaphorePermit, send: F) -> Result<M, StoreError>
    where
        M: Send + 'static,
        F: Future<Output = Result<Response<M>, Status>> + Send + 'static,
    {
        let sent = tokio::spawn(async move {
            let answer = send.await;
            drop(place);
            answer
        })
        .await
        .map_err(|_| StoreError::Unavailable)?;
        sent.map(Response::into_inner).map_err(|s| self.lost(&s))
    }

    /// The rows of a stream of pages: every page up to the last, or the failure. A stream that
    /// ends without its last page is a lost answer. Read to its end, before which the server has
    /// not given its place back ([`crate::bounds`]).
    async fn rows(
        &self,
        answer: Result<Response<tonic::Streaming<v1::RowsPage>>, Status>,
    ) -> Result<Read, StoreError> {
        let (rows, last) = self.rows_and_last(answer).await?;
        Ok((rows, last.index))
    }

    /// [`Self::rows`], with the last page, its rows taken out.
    async fn rows_and_last(
        &self,
        answer: Result<Response<tonic::Streaming<v1::RowsPage>>, Status>,
    ) -> Result<(Rows, v1::RowsPage), StoreError> {
        let mut pages = answer.map_err(|s| self.lost(&s))?.into_inner();
        let mut rows = vec![];
        let read = loop {
            let mut page = match pages.message().await {
                Ok(Some(p)) => p,
                Ok(None) => return Err(StoreError::Unavailable),
                Err(s) => return Err(self.lost(&s)),
            };
            if let Some(f) = page.failed {
                break Err(failure(f));
            }
            for row in std::mem::take(&mut page.rows) {
                rows.extend([
                    <(Key, Versioned)>::from_wire(row).map_err(|_| StoreError::Unavailable)?
                ]);
            }
            if page.last {
                break Ok((rows, page));
            }
        };
        let _ = pages.message().await;
        read
    }

    /// `List` with `max_bytes`, as [`Store::list_within`](torngat_store::Store::list_within).
    pub async fn list_within(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Listed, StoreError> {
        let answer = self.ask_list(prefix, start_after, limit, Some(max_bytes));
        let (rows, last) = answer.await?;
        // Taken for the end, a list would be cut without a word.
        let more = last.more.ok_or(StoreError::Unavailable)?;
        Ok(Listed { rows, more })
    }

    async fn ask_list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
        max_bytes: Option<usize>,
    ) -> Result<(Rows, v1::RowsPage), StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .list(v1::ListRequest {
                prefix: prefix.as_str().to_owned(),
                start_after: start_after.map(|k| k.as_str().to_owned()),
                limit: u64::try_from(limit).unwrap_or(u64::MAX),
                max_bytes: max_bytes.map(|b| u64::try_from(b).unwrap_or(u64::MAX)),
            })
            .await;
        self.rows_and_last(answer).await
    }

    /// `ReadBehindLeader`, as `ReadIndexed::read_prefixes`; its failure is always `Unavailable`.
    async fn read_behind_leader(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Result<Read, StoreError> {
        let _place = place(&self.0.readings).await?;
        let within = deadline.saturating_duration_since(tokio::time::Instant::now());
        let answer = self
            .rpc()
            .read_behind_leader(v1::ReadBehindLeaderRequest {
                prefixes: prefixes.into_iter().map(Wire::to_wire).collect(),
                within_ms: u64::try_from(within.as_millis()).unwrap_or(u64::MAX),
            })
            .await;
        self.rows(answer).await
    }

    /// `ReadSet`, by `deadline`: what the server found, whole; an answer to another set is a lost
    /// one.
    pub async fn read_set(
        &self,
        set: ReadSet,
        deadline: tokio::time::Instant,
    ) -> Result<SetRead, StoreError> {
        let _place = self.call_place().await?;
        let within = deadline.saturating_duration_since(tokio::time::Instant::now());
        let answer = self
            .rpc()
            .read_set(v1::ReadSetRequest {
                keys: set.keys().iter().cloned().map(Wire::to_wire).collect(),
                prefixes: set.prefixes().iter().cloned().map(Wire::to_wire).collect(),
                within_ms: u64::try_from(within.as_millis()).unwrap_or(u64::MAX),
            })
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::read_set_answer::Answer;
        match answer.answer {
            Some(Answer::Read(r)) => {
                crate::wire::set_read_from_wire(r, &set).map_err(|_| StoreError::Unavailable)
            }
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }

    /// `LeadToken` (the scheduling caller's): the lead the replica holds now, its two parts.
    pub async fn lead_token(&self) -> Result<LeadToken, StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .lead_token(v1::LeadTokenRequest {})
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::lead_answer::Answer;
        match answer.answer {
            Some(Answer::Lead(l)) => LeadToken::from_wire(l).map_err(|_| StoreError::Unavailable),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }

    /// `Barrier` (the scheduling caller's), behind the server's handle's fence: the blank entry's
    /// index. Held in a task of its own until its answer came, as a write; a lost answer is an
    /// unknown outcome, never sent again here.
    pub async fn barrier(&self, fence: Fence) -> Result<u64, StoreError> {
        let place = self.call_place().await?;
        let request = v1::BarrierRequest {
            fence: Some(fence.to_wire()),
        };
        let mut rpc = self.rpc();
        let answer = self
            .to_its_end(place, async move { rpc.barrier(request).await })
            .await?;
        use v1::barrier_answer::Answer;
        match answer.answer {
            Some(Answer::Index(i)) => Ok(i),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }

    /// `TransactIn` (the scheduling caller's): a write as `Transact`'s (its place, its marks, its
    /// outcomes), pinned to `lead` and behind the fence of `fence`. A lost answer is an unknown
    /// outcome, never sent again here.
    pub async fn transact_in(
        &self,
        lead: &LeadToken,
        fence: Fence,
        txn: Transaction,
    ) -> Result<u64, StoreError> {
        let request = v1::TransactInRequest {
            lead: Some(lead.to_wire()),
            fence: Some(fence.to_wire()),
            transaction: Some(txn.to_wire()),
        };
        // Over its bound, it is over the store's limits, which refuse it in one process.
        if over_bound(&request) {
            return Err(StoreError::TransactionTooLarge);
        }
        let mut rpc = self.rpc();
        self.write(async move { rpc.transact_in(request).await })
            .await
    }

    /// `VolumeKeyDestroyed` (the scheduling caller's): the controller program's one bit.
    pub async fn volume_key_destroyed(&self, volume: Uuid) -> Result<bool, StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .volume_key_destroyed(v1::VolumeKeyDestroyedRequest {
                volume: volume.to_wire(),
            })
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::volume_key_destroyed_answer::Answer;
        match answer.answer {
            Some(Answer::Destroyed(d)) => Ok(d),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }
}

/// A store failure the server sent, or the unknown outcome when it does not convert.
fn failure(f: v1::StoreFailure) -> StoreError {
    StoreError::from_wire(f).unwrap_or(StoreError::Unavailable)
}

/// Follows the server's view while the client lives: each state received, or `None` while there
/// is no connection, made again after a back-off; until a fault (its own, or one a call met),
/// after which it is not made again (the view stays `None` and its changes end).
async fn follow_view(
    mut rpc: Rpc,
    seen: tokio::sync::watch::Sender<Option<Seen>>,
    stopped: Arc<AtomicBool>,
    fault: Arc<tokio::sync::watch::Sender<Option<Fault>>>,
) {
    let mut backoff = BACKOFF.0;
    // A fault met by a call ends the stream too: no view is believed after it.
    let mut faulted = fault.subscribe();
    loop {
        // A fault met while it waited to try again: no new stream.
        if fault.borrow().is_some() {
            seen.send_replace(None);
            return;
        }
        match rpc.view(v1::ViewRequest {}).await {
            Ok(r) => {
                let mut states = r.into_inner();
                let mut since = None;
                loop {
                    // The fault first: no view is taken once one is met.
                    let next = tokio::select! {
                        biased;
                        _ = faulted.wait_for(Option::is_some) => break,
                        next = states.message() => next,
                    };
                    let Ok(Some(state)) = next else { break };
                    backoff = BACKOFF.0;
                    let since = *since.get_or_insert_with(std::time::Instant::now);
                    let state = Seen::from_wire(state).map(|s| Seen {
                        since: Some(since),
                        ..s
                    });
                    if state.as_ref().is_some_and(|s| s.stopped) {
                        stopped.store(true, Ordering::Release);
                    }
                    let unreadable = state.is_none();
                    seen.send_replace(state);
                    if unreadable {
                        break;
                    }
                }
            }
            Err(s) => {
                lost(&fault, &s);
            }
        }
        seen.send_replace(None);
        if fault.borrow().is_some() {
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF.1);
    }
}

impl Leadership for Client {
    fn id(&self) -> NodeId {
        self.0.described.id
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.seen(|s| s.leader, None)
    }
    /// `false` without a connection.
    fn believes_leader(&self) -> bool {
        self.seen(|s| s.believes_leader, false)
    }
}

/// Whether `message` is over its bound: what the server would refuse before decoding it.
fn over_bound<M: prost::Message + 'static>(message: &M) -> bool {
    max_bytes::<M>().is_none_or(|max| message.encoded_len() > max)
}

impl Kv for Client {
    async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        let _place = self.call_place().await?;
        let answer = self
            .rpc()
            .get(v1::KeyRequest {
                key: key.as_str().to_owned(),
            })
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        use v1::get_answer::Answer;
        match answer.answer {
            Some(Answer::Found(v)) => Versioned::from_wire(v)
                .map(Some)
                .map_err(|_| StoreError::Unavailable),
            Some(Answer::Absent(_)) => Ok(None),
            Some(Answer::Failed(f)) => Err(failure(f)),
            None => Err(StoreError::Unavailable),
        }
    }

    async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        Ok(self.ask_list(prefix, start_after, limit, None).await?.0)
    }

    async fn read_prefixes(&self, prefixes: &[Prefix]) -> Result<Read, StoreError> {
        let _place = place(&self.0.readings).await?;
        let answer = self
            .rpc()
            .read_prefixes(v1::PrefixesRequest {
                prefixes: prefixes.iter().cloned().map(Wire::to_wire).collect(),
            })
            .await;
        self.rows(answer).await
    }

    async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        let request = v1::PutRequest {
            key: key.to_wire(),
            value,
            precondition: Some(precondition.to_wire()),
        };
        // A value that large is refused by the store in one process.
        if over_bound(&request) {
            return Err(StoreError::ValueTooLarge);
        }
        let mut rpc = self.rpc();
        self.write(async move { rpc.put(request).await }).await
    }

    async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        let request = v1::DeleteRequest {
            key: key.to_wire(),
            precondition: Some(precondition.to_wire()),
        };
        let mut rpc = self.rpc();
        self.write(async move { rpc.delete(request).await }).await
    }

    async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        let request = v1::TransactRequest {
            transaction: Some(txn.to_wire()),
        };
        // Over its bound, it is over the store's limits, which refuse it in one process.
        if over_bound(&request) {
            return Err(StoreError::TransactionTooLarge);
        }
        let mut rpc = self.rpc();
        self.write(async move { rpc.transact(request).await }).await
    }

    async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.confirm_leader_index().await.map(drop)
    }
}

impl ReadIndexed for Client {
    fn apply_read_index(&self, deadline: tokio::time::Instant) -> Answer<'_, u64> {
        Box::pin(async move {
            let _place = self.call_place().await?;
            let within = deadline.saturating_duration_since(tokio::time::Instant::now());
            let answer = self
                .rpc()
                .apply_read_index(v1::ApplyReadIndexRequest {
                    within_ms: u64::try_from(within.as_millis()).unwrap_or(u64::MAX),
                })
                .await
                .map_err(|s| self.lost(&s))?
                .into_inner();
            use v1::apply_read_index_answer::Answer;
            match answer.answer {
                Some(Answer::Index(i)) => Ok(i),
                Some(Answer::Failed(why)) => Err(why.into()),
                None => Err(StoreError::Unavailable.into()),
            }
        })
    }

    fn read_prefixes(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Answer<'_, Read> {
        Box::pin(async move { Ok(self.read_behind_leader(prefixes, deadline).await?) })
    }

    fn read_set(&self, set: ReadSet, deadline: tokio::time::Instant) -> Answer<'_, SetRead> {
        Box::pin(async move { Ok(self.read_set(set, deadline).await?) })
    }
}

//! The handle's second form over a real Unix socket, for tests (feature `test-util`, never in a
//! release build; #144 S2-5d): a server of a handle of the first form, in a temporary directory,
//! and a client of it as the test's own user, held as a [`Seam`].

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use torngat_members::leader::{Answer, Read, ReadIndexed, Records};
use torngat_store::{ClusterUid, Prefix, ReadSet, SetRead, Store};

use crate::client::{Client, Config};
use crate::relay::RelayOverSeam;
use crate::server::{DIRECTORY_MODE, Program, Server, Socket};
use crate::{Mode, Seam};

/// `Project.End` as the handle asks it, with `between` awaited after its reads and before its write:
/// for a test of another crate that changes what it read.
pub async fn end_project_between(
    store: &Store,
    scope: &torngat_api::Scope,
    uid: uuid::Uuid,
    marked: u64,
    between: impl AsyncFnMut(),
) -> Result<(), crate::OpError> {
    let now = time::OffsetDateTime::now_utc();
    crate::operations::end_between(store, scope, uid, marked, now, between).await
}

/// The read index source of a store of one replica that leads: its confirmations and its reads.
#[derive(Debug, Clone)]
pub struct LeaderReads(pub Store);

impl ReadIndexed for LeaderReads {
    fn apply_read_index(&self, _: tokio::time::Instant) -> Answer<'_, u64> {
        Box::pin(async move { Ok(self.0.confirm_leader_index().await?) })
    }

    fn read_prefixes(&self, prefixes: Vec<Prefix>, _: tokio::time::Instant) -> Answer<'_, Read> {
        Box::pin(async move { Ok(self.0.read_prefixes(&prefixes).await?) })
    }

    fn read_set(&self, set: ReadSet, _: tokio::time::Instant) -> Answer<'_, SetRead> {
        Box::pin(async move { Ok(self.0.read_set(&set).await?) })
    }
}

/// What a server is made of, to make it again.
struct Serves {
    here: Seam,
    source: Arc<dyn ReadIndexed>,
    records: Records,
    cluster: ClusterUid,
    ca_pem: String,
    dir: PathBuf,
    /// The run of the controller program it is: the same at each start, unless a test starts
    /// another ([`OverSocket::start_another_run`]).
    program: Program,
    /// Whether the watches hold their changes back ([`OverSocket::hold_groups`]).
    hold_groups: tokio::sync::watch::Sender<bool>,
}

/// A server running, stopped when its sender is dropped.
struct Running {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    relay: RelayOverSeam,
    serving: tokio::sync::watch::Receiver<bool>,
}

impl Serves {
    fn start(&self) -> Running {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let socket = Socket::bind(&self.dir, gid, uid).unwrap();
        let server = Server::new(
            self.here.clone(),
            self.source.clone(),
            self.records.clone(),
            self.cluster,
            self.ca_pem.clone(),
            self.program,
        )
        .unwrap()
        .with_hold_groups(self.hold_groups.subscribe());
        let (relay, serving) = (server.relay(), server.serving());
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(socket, async {
            let _ = stopped.await;
        }));
        Running {
            stop,
            task,
            relay,
            serving,
        }
    }

    /// The link to the socket's directory that the clients dial through: it leads to the
    /// server's directory, or while none runs to [`Stalled`]'s, changed at once, so that a client
    /// never finds nobody listening, which is a fault (`Fault::NoServer`).
    fn link(&self) -> std::path::PathBuf {
        self.dir.with_extension("link")
    }

    /// Makes the link lead to `dir`.
    fn lead_to(&self, dir: &std::path::Path) {
        let new = self.dir.with_extension("new");
        std::os::unix::fs::symlink(dir, &new).unwrap();
        std::fs::rename(&new, self.link()).unwrap();
    }

    /// A client of the socket, of `here`'s caller, as the test's own user.
    async fn connect(&self) -> Client {
        Client::connect(Config {
            path: self.link().join(crate::server::SOCKET_NAME),
            server_uid: rustix::process::geteuid().as_raw(),
            caller: self.here.caller(),
        })
        .await
        .unwrap()
    }
}

/// A socket that takes each connection and closes it: a controller program that is there and
/// answers nothing, while the test has stopped its server ([`OverSocket::stop_server`]).
struct Stalled(tokio::task::JoinHandle<()>);

impl Stalled {
    fn listen(dir: &std::path::Path) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(crate::server::SOCKET_NAME);
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        Self(tokio::spawn(async move {
            loop {
                drop(listener.accept().await);
            }
        }))
    }
}

impl Drop for Stalled {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A handle of the second form ([`OverSocket::seam`]) over a server of a handle of the first. The
/// server stops when this is dropped.
pub struct OverSocket {
    /// The handle over the socket.
    pub seam: Seam,
    serves: Serves,
    server: Option<Running>,
    stalled: Option<Stalled>,
    _root: tempfile::TempDir,
}

impl std::fmt::Debug for OverSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverSocket")
            .field("serving", &self.server.is_some())
            .finish_non_exhaustive()
    }
}

/// Serves `here` (a handle of the first form, of either caller) on a socket in a new directory
/// (mode 2750, the test's own group), with the controller program's read index `source`, its
/// member `records`, the store's `cluster` uid and the CA's certificate `ca_pem`, as one run of
/// a controller program in mode [`Mode::Services`]; connects a client of `here`'s caller as the
/// test's own user; returns once `Describe` and the first view arrived.
pub async fn over_socket(
    here: Seam,
    source: Arc<dyn ReadIndexed>,
    records: Records,
    cluster: ClusterUid,
    ca_pem: String,
) -> OverSocket {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("seam");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
    let serves = Serves {
        here,
        source,
        records,
        cluster,
        ca_pem,
        dir,
        program: Program::new(Mode::Services),
        hold_groups: tokio::sync::watch::Sender::new(false),
    };
    let server = serves.start();
    serves.lead_to(&serves.dir);
    let client = serves.connect().await;
    OverSocket {
        seam: Seam::connected(client),
        serves,
        server: Some(server),
        stalled: None,
        _root: root,
    }
}

impl OverSocket {
    /// Has the watches opened from now on bring no change of their own accord (`hold`), as when they
    /// are behind the answers of the calls beside them, or as they come again. Held, a change comes only
    /// before a mark that covers it: one the reader asked for, or that of a write of its connection.
    pub fn hold_groups(&self, hold: bool) {
        self.serves.hold_groups.send_replace(hold);
    }

    /// Stops the server and waits until it ended: the client's connection is lost. The controller
    /// program is still there, as one that stalls: a connection made meanwhile is closed.
    pub async fn stop_server(&mut self) {
        let dir = self.serves.dir.with_extension("stalled");
        self.stalled = Some(Stalled::listen(&dir));
        self.serves.lead_to(&dir);
        self.end_server().await;
    }

    /// Stops the server and waits until it ended, as when its controller program ended: nobody
    /// listens on the socket any more (`Fault::NoServer`).
    pub async fn end_server(&mut self) {
        if let Some(r) = self.server.take() {
            let _ = r.stop.send(());
            let _ = tokio::time::timeout(Duration::from_secs(40), r.task).await;
        }
    }

    /// Starts the server again on the same socket, the same run of its controller program: the
    /// client connects again when a call needs it, its view's stream after its back-off.
    pub fn start_server(&mut self) {
        if self.server.is_none() {
            self.started();
        }
    }

    /// Starts the server again on the same socket as another run of its controller program (a
    /// controller program started again): the client's next call meets a fault
    /// (`Fault::OtherRun`).
    pub fn start_another_run(&mut self) {
        if self.server.is_none() {
            self.serves.program = Program::new(self.serves.program.mode);
            self.started();
        }
    }

    /// Starts the server again on the same socket as one of the store `cluster`, the same run of its
    /// controller program: the client's next call meets a fault (`Fault::OtherStore`).
    pub fn start_another_store(&mut self, cluster: ClusterUid) {
        if self.server.is_none() {
            self.serves.cluster = cluster;
            self.started();
        }
    }

    fn started(&mut self) {
        self.server = Some(self.serves.start());
        self.serves.lead_to(&self.serves.dir);
        self.stalled = None;
    }

    /// The socket's path in the server's own directory, for a test to put another in its place.
    pub fn socket(&self) -> std::path::PathBuf {
        self.serves.dir.join(crate::server::SOCKET_NAME)
    }

    /// The boot attestation's relay of the server running (the controller program's side); a relay
    /// with no call (every proof `NotConnected`) while none runs.
    pub fn relay(&self) -> RelayOverSeam {
        self.server
            .as_ref()
            .map_or_else(RelayOverSeam::default, |r| r.relay.clone())
    }

    /// A new client of the same socket, on a connection of its own.
    pub async fn client(&self) -> Client {
        self.serves.connect().await
    }

    /// Whether the serving program says it serves, as the server running hears it.
    pub fn serving(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        self.server.as_ref().map(|r| r.serving.clone())
    }
}

/// The liveness stream's times for tests: batches every 20 ms, a reader that calls again 10 to
/// 50 ms after a break and is given the table at once; the bounds a running program has otherwise.
pub const HEARD_TIMING: crate::heard::Timing = crate::heard::Timing {
    batch_every: Duration::from_millis(20),
    open_every: Duration::ZERO,
    backoff: (Duration::from_millis(10), Duration::from_millis(50)),
    ..crate::heard::TIMING
};

/// A server's task.
type Served = tokio::task::JoinHandle<Result<(), tonic::transport::Error>>;

/// A liveness stream's server on a socket in a new directory (mode 2750, the test's own group),
/// admitting the test's own user, started and stopped by the test (#144 S2-8a).
pub struct HeardOverSocket {
    table: Arc<dyn crate::heard::Table>,
    shown: crate::SchedulerStatusHandle,
    timing: crate::heard::Timing,
    dir: PathBuf,
    /// Its stop, and its task.
    running: Option<(oneshot::Sender<()>, Served)>,
    /// What the server last started knows of its calls.
    calls: Option<tokio::sync::watch::Receiver<crate::heard::Calls>>,
    _root: tempfile::TempDir,
}

impl std::fmt::Debug for HeardOverSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeardOverSocket")
            .field("serving", &self.running.is_some())
            .finish_non_exhaustive()
    }
}

impl HeardOverSocket {
    /// A server of `table` that shows the scheduler's state in `shown`, with `timing`; not
    /// started.
    pub fn new(
        table: Arc<dyn crate::heard::Table>,
        shown: crate::SchedulerStatusHandle,
        timing: crate::heard::Timing,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("heard");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
        Self {
            table,
            shown,
            timing,
            dir,
            running: None,
            calls: None,
            _root: root,
        }
    }

    /// Where a client of the test's own user finds it.
    pub fn config(&self) -> crate::heard::Config {
        crate::heard::Config {
            path: self.dir.join(crate::heard::SOCKET_NAME),
            server_uid: rustix::process::geteuid().as_raw(),
        }
    }

    /// Serves `table` from the next start on (a serving program started again: a new table).
    pub fn set_table(&mut self, table: Arc<dyn crate::heard::Table>) {
        self.table = table;
    }

    /// Starts it, if it is not running.
    pub fn start(&mut self) {
        if self.running.is_some() {
            return;
        }
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let socket = Socket::bind_named(&self.dir, crate::heard::SOCKET_NAME, gid, uid).unwrap();
        let server = crate::heard::Server::new(self.table.clone(), self.shown.clone())
            .with_timing(self.timing);
        self.calls = Some(server.calls());
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(socket, async {
            let _ = stopped.await;
        }));
        self.running = Some((stop, task));
    }

    /// What the server last started knows of its calls.
    pub fn calls(&self) -> tokio::sync::watch::Receiver<crate::heard::Calls> {
        self.calls.clone().unwrap()
    }

    /// Stops it and waits until it ended: its call ends.
    pub async fn stop(&mut self) {
        if let Some((stop, task)) = self.running.take() {
            let _ = stop.send(());
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
        }
    }
}

/// A directory as a root step makes it for a socket of the local channel ([`crate::channel`],
/// #571 AS-4): mode 2750, the test's own user and group.
#[derive(Debug)]
pub struct ChannelDir {
    dir: PathBuf,
    _root: tempfile::TempDir,
}

impl Default for ChannelDir {
    fn default() -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("channel");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
        Self { dir, _root: root }
    }
}

impl ChannelDir {
    /// Where a client finds the socket `name`, served by the test's own user.
    pub fn config(&self, name: &str) -> crate::channel::Config {
        crate::channel::Config {
            path: self.dir.join(name),
            server_uid: rustix::process::geteuid().as_raw(),
        }
    }

    /// Binds `name` for the user `uid`; the test's own if `None`.
    pub fn bind(&self, name: &str, uid: Option<u32>) -> Socket {
        let me = rustix::process::geteuid().as_raw();
        let group = rustix::process::getegid().as_raw();
        Socket::bind_named(&self.dir, name, group, uid.unwrap_or(me)).unwrap()
    }
}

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
use torngat_store::{ClusterUid, Prefix, Store};

use crate::client::{Client, Config};
use crate::relay::RelayOverSeam;
use crate::server::{DIRECTORY_MODE, Program, Server, Socket};
use crate::{Mode, Seam};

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
        .unwrap();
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

    fn started(&mut self) {
        self.server = Some(self.serves.start());
        self.serves.lead_to(&self.serves.dir);
        self.stalled = None;
    }

    /// The socket's path in the server's own directory, for a test to put another in its place.
    pub fn socket(&self) -> std::path::PathBuf {
        self.serves.dir.join(crate::server::SOCKET_NAME)
    }

    /// The boot proof's relay of the server running (the controller program's side); a relay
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

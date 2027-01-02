//! The seam's sockets of the controller program (#144 S2-6d; spec-144-s2-6 3.2, 3.3, S6-N2): where
//! it binds them and for whom. On a node they are in `/run/torngat-controller`, a directory of
//! root's, in two directories root steps of its unit make (`serve` and `schedule`, its own user's,
//! mode 2750, each of the group of the one user its socket admits: `torngat-serving`,
//! `torngat-scheduling`), and since #571 in two more (`platform`, for the operators' program's
//! `torngat-platform`; `tenant`, for the customers' program's `torngat-tenant`); it makes none of
//! them. In the test form (`--seam-dir`) it makes the directories itself, of its own user and
//! group, and admits its own user. Nothing here holds a store or a key: the servers on these
//! sockets are made by the keys' half (`start_keys_side`), or by the member that serves the
//! operators' program's only ([`MemberSocket`]).
//!
//! Without the user `torngat-tenant` alone the customers' socket is not bound, which is said, and all
//! else goes on: nodes and operators do not wait for that program. A base image from before that user
//! has no `torngat-platform` either, and without any other of the users nothing starts.
//!
//! And the sockets the other programs bind beside them, each in a directory a root step makes:
//! the serving program's of the liveness stream ([`bind_heard`], #144 S2-8b) and of the consoles
//! ([`bind_consoles`], kept by [`keep_consoles`], #571), the operators' and the customers' program's
//! of their finished uploads ([`bind_uploads`], #571); and how the client programs reach their controller program ([`Reach`]).

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use torngat_controller::Stop;
use torngat_controller::local_channel::Side;
use torngat_seam::Caller;
use torngat_seam::client::{Client, Config, ConnectError, Fault};
use torngat_seam::server::{DIRECTORY_MODE, Server, Socket};

use crate::Res;

/// The directory of root's that holds the socket directories on a node: made by the first
/// root step of `torngat-controller.service` (root, 0755), so that only root can replace what is
/// in it (GNU `install -d` follows a link and changes its target).
pub(crate) const SEAM_DIR: &str = "/run/torngat-controller";
/// The serving program's socket directory, in [`SEAM_DIR`] (or the test form's directory).
pub(crate) const SERVE: &str = "serve";
/// The scheduling caller's socket directory, beside [`SERVE`].
pub(crate) const SCHEDULE: &str = "schedule";
/// The operators' program's socket directory, beside [`SERVE`] (#571).
pub(crate) const PLATFORM: &str = "platform";
/// The user the operators' program's socket admits on a node, and the group of its directory (made
/// by `sysusers.d`).
pub(crate) const PLATFORM_USER: &str = "torngat-platform";
/// The customers' program's socket directory, beside [`SERVE`] (#571).
pub(crate) const TENANT: &str = "tenant";
/// The user the customers' program's socket admits on a node, and the group of its directory
/// (made by `sysusers.d`).
pub(crate) const TENANT_USER: &str = "torngat-tenant";
/// The user the serving socket admits on a node, and the group of its directory: the serving
/// program's (made by `sysusers.d`).
pub(crate) const SERVING_USER: &str = "torngat-serving";
/// The liveness stream's socket directory, beside [`SERVE`]: the serving program's own user's, of
/// the group [`SCHEDULING_USER`], made by the root step of its unit (#144 S2-8b).
pub(crate) const HEARD: &str = "heard";
/// The consoles' socket directory, beside [`SERVE`] (#571): the serving program's own user's, of the
/// group [`TENANT_USER`], made by a root step of its unit.
pub(crate) const CONSOLES: &str = "console";
/// The same of the operators' consoles, of the group [`PLATFORM_USER`].
pub(crate) const PLATFORM_CONSOLES: &str = "console-platform";
/// The socket directory of the customers' program's finished uploads, beside [`SERVE`] (#571): that
/// program's own user's, of the group [`SERVING_USER`], made by a root step of the controller
/// program's unit.
pub(crate) const TENANT_UPLOADS: &str = "uploads-tenant";
/// The same of the operators' program's.
pub(crate) const PLATFORM_UPLOADS: &str = "uploads-platform";
/// The user the scheduling socket and the liveness stream's admit on a node, and the group of
/// their directories: the scheduling program's (made by `sysusers.d`, #144 S2-8c).
pub(crate) const SCHEDULING_USER: &str = "torngat-scheduling";

/// The uid and gid of `user` on a node, one the base image makes; `None`: the node has no such user.
fn ids_on_a_node(user: &str) -> Res<Option<(u32, u32)>> {
    let passwd = std::fs::read_to_string("/etc/passwd")?;
    Ok(crate::agent_side::user_ids(&passwd, user))
}

fn missing(user: &str) -> String {
    format!("the user {user} is missing (the base image's sysusers.d makes it)")
}

/// The uid and gid of `user` on a node, which needs it.
pub(crate) fn node_user(user: &str) -> Res<(u32, u32)> {
    ids_on_a_node(user)?.ok_or_else(|| missing(user).into())
}

/// The user a client's server must be: `user` on a node; in the test form (`test`), this
/// process's own.
pub(crate) fn server_uid(user: &str, test: bool) -> Res<u32> {
    if test {
        return Ok(rustix::process::geteuid().as_raw());
    }
    node_user(user).map(|(uid, _)| uid)
}

/// The least and the most time between two attempts to reach the controller program's socket.
const WAIT: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(1));

/// How the other programs reach their controller program: the directory of its sockets, and the
/// user that program must be.
pub(crate) struct Reach {
    dir: PathBuf,
    server_uid: u32,
}

impl Reach {
    /// On a node ([`SEAM_DIR`]) the controller program is the user `torngat-controller`; in the
    /// child form (`test`, its `--seam-dir`), this program's own.
    pub(crate) fn of(test: Option<PathBuf>) -> Res<Self> {
        Ok(Self {
            server_uid: server_uid(crate::agent_side::CONTROLLER_USER, test.is_some())?,
            dir: test.unwrap_or_else(|| SEAM_DIR.into()),
        })
    }

    /// The directory of the socket directories.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The client of the socket in directory `which`, for `caller`, waited for as long as the
    /// controller program does not answer (it is not started, its own start waits, or it has no
    /// such socket): said at first, then every `said_every`. An error is a fault.
    pub(crate) async fn connect(
        &self,
        which: &str,
        caller: Caller,
        said_every: Duration,
    ) -> Res<Client> {
        let mut wait = WAIT.0;
        let mut said: Option<Instant> = None;
        loop {
            let config = Config {
                path: self.dir.join(which).join(torngat_seam::server::SOCKET_NAME),
                server_uid: self.server_uid,
                caller,
            };
            match Client::connect(config).await {
                Ok(client) => return Ok(client),
                Err(ConnectError::Fault(f)) => return Err(f.into()),
                Err(ConnectError::Unavailable(why)) => {
                    if said.is_none_or(|at| at.elapsed() >= said_every) {
                        tracing::info!(reason = %why,
                            "waiting for the controller program: nothing is done until it answers");
                        said = Some(Instant::now());
                    }
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(WAIT.1);
        }
    }
}

/// How this program reaches the socket `name` that another program, of the user `user`, binds beside
/// the seam's in `dir` ([`bind_beside`]). On a base image without that user there is no such program,
/// so the server is asked to be a user that no process is: nobody answers. A failed look-up is an
/// error.
pub(crate) fn channel(
    test: Option<&Path>,
    dir: &str,
    name: &str,
    user: &str,
) -> Res<torngat_seam::channel::Config> {
    let server_uid = match test {
        Some(_) => server_uid(user, true)?,
        None => ids_on_a_node(user)?.map_or(u32::MAX, |(uid, _)| uid),
    };
    Ok(torngat_seam::channel::Config {
        path: test.unwrap_or(Path::new(SEAM_DIR)).join(dir).join(name),
        server_uid,
    })
}

/// Once `client` met a fault: what it is.
pub(crate) async fn fault(client: Client) -> String {
    let mut faulted = client.faulted();
    match faulted.wait_for(Option::is_some).await.as_deref() {
        Ok(Some(f)) => f.to_string(),
        _ => Fault::NoServer.to_string(),
    }
}

/// Binds the socket `name` of this program's own: on a node in [`SEAM_DIR`]'s `dir`, made by a root
/// step, for `user`; in the test form in the `dir` of `test` (the controller program's
/// `--seam-dir`), made here, for this process's own user. The directory is checked and the socket
/// made as the seam's are ([`Socket::bind_named`]).
fn bind_beside(test: Option<&Path>, dir: &str, name: &str, user: &str) -> Res<Socket> {
    let dir = test.unwrap_or(Path::new(SEAM_DIR)).join(dir);
    let (uid, gid) = match test {
        None => node_user(user)?,
        Some(_) => own_client_dir(&dir)?,
    };
    Socket::bind_named(&dir, name, gid, uid).map_err(|e| format!("{}: {e}", dir.display()).into())
}

/// Binds the liveness stream's socket ([`torngat_seam::heard`], #144 S2-8b) in [`HEARD`].
pub(crate) fn bind_heard(test: Option<&Path>) -> Res<Socket> {
    let name = torngat_seam::heard::SOCKET_NAME;
    bind_beside(test, HEARD, name, SCHEDULING_USER)
}

/// Binds the socket of the consoles of `side` ([`torngat_seam::channel::consoles`], #571), for that
/// side's program: in [`CONSOLES`] or [`PLATFORM_CONSOLES`]. The customers' it cannot on a base
/// image from before [`TENANT_USER`]: see [`keep_consoles`].
pub(crate) fn bind_consoles(test: Option<&Path>, side: Side) -> Res<Socket> {
    let (dir, user) = match side {
        Side::Customers => (CONSOLES, TENANT_USER),
        Side::Operators => (PLATFORM_CONSOLES, PLATFORM_USER),
    };
    bind_beside(test, dir, torngat_seam::channel::CONSOLE_SOCKET, user)
}

/// Keeps the consoles' socket of `side` (`bound`, what [`bind_consoles`] gave) served with `serve`
/// until `stop`: one that could not be bound, or whose server ended, is bound again after `retry`,
/// and what is wrong is logged when it changes; one that ends within `retry` counts as wrong still.
/// Nodes do not lose this program for it.
pub(crate) async fn keep_consoles<F>(
    test: Option<&Path>,
    side: Side,
    mut bound: Res<Socket>,
    retry: Duration,
    stop: Stop,
    serve: impl Fn(Socket) -> F,
) where
    F: Future<Output = Result<(), String>>,
{
    let mut said = None;
    loop {
        let wrong = match bound {
            Err(e) => e.to_string(),
            Ok(socket) => {
                let mut served = std::pin::pin!(serve(socket));
                let ended = match tokio::time::timeout(retry, &mut served).await {
                    Ok(ended) => ended,
                    Err(_) => {
                        if said.take().is_some() {
                            tracing::info!(
                                "the consoles' socket of the {}' program is served again",
                                side.program()
                            );
                        }
                        served.await
                    }
                };
                if stop.is_requested() {
                    return;
                }
                format!("its server ended: {ended:?}")
            }
        };
        if said.as_ref() != Some(&wrong) {
            tracing::error!(error = %wrong, ?retry,
                "no consoles for the {}' program: tried again (said once)", side.program());
            said = Some(wrong);
        }
        tokio::select! {
            () = tokio::time::sleep(retry) => {}
            () = stop.clone().requested() => return,
        }
        bound = bind_consoles(test, side);
    }
}

/// Binds the socket of the finished uploads ([`torngat_seam::channel::uploads`], #571) of the program
/// of the API that binds in `dir` ([`TENANT_UPLOADS`], [`PLATFORM_UPLOADS`]).
pub(crate) fn bind_uploads(test: Option<&Path>, dir: &str) -> Res<Socket> {
    let name = torngat_seam::channel::UPLOADS_SOCKET;
    bind_beside(test, dir, name, SERVING_USER)
}

/// Where the controller program binds its sockets, and for whom.
#[derive(Debug, Clone)]
pub(crate) enum SeamAt {
    /// A node: in [`SEAM_DIR`]'s directories, made by root steps of its unit, for the users
    /// [`SERVING_USER`], [`SCHEDULING_USER`], [`PLATFORM_USER`] and [`TENANT_USER`], whose groups
    /// they have.
    Node,
    /// The test form: in this directory's, made by the program itself (mode 2750, its own
    /// group), for its own user.
    Test(PathBuf),
}

/// The uid and gid of the one user each of the sockets admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Clients {
    serving: (u32, u32),
    scheduling: (u32, u32),
    platform: (u32, u32),
    /// `None`: the base image has no such user, and its socket is not bound.
    tenant: Option<(u32, u32)>,
}

/// Why a program cannot be answered on a node without its `user`, one that an older base image does
/// not make.
fn older_image(user: &str) -> String {
    let why = missing(user);
    format!("{why}: write this release's host image to this node and restart it")
}

impl Clients {
    /// On a node: `ids` of each program's user. On one without the customers' program's user only
    /// that program is without its socket, and why is said. A look-up that failed says nothing of
    /// the node's users: it is an error, whichever user it is for.
    fn on_a_node(ids: impl Fn(&str) -> Res<Option<(u32, u32)>>) -> Res<Self> {
        let needed = |user: &str| -> Res<_> { ids(user)?.ok_or_else(|| missing(user).into()) };
        let (serving, scheduling) = (needed(SERVING_USER)?, needed(SCHEDULING_USER)?);
        let platform = ids(PLATFORM_USER)?.ok_or_else(|| older_image(PLATFORM_USER))?;
        let tenant = ids(TENANT_USER)
            .map_err(|e| format!("the user {TENANT_USER} was not looked up: {e}"))?;
        if tenant.is_none() {
            tracing::error!(why = %older_image(TENANT_USER),
                "the customers' program has no socket here and does not serve (nodes, operators \
                 and the scheduler are served)");
        }
        Ok(Self {
            serving,
            scheduling,
            platform,
            tenant,
        })
    }
}

impl SeamAt {
    /// The directory of the socket directories, and their clients. In the test form the
    /// directories are made here, and the group each was made with is its client's: the test's
    /// user is the client of each.
    fn place(&self) -> Res<(PathBuf, Clients)> {
        match self {
            Self::Node => Ok((SEAM_DIR.into(), Clients::on_a_node(ids_on_a_node)?)),
            Self::Test(dir) => {
                crate::private_dir(dir)?;
                let clients = Clients {
                    serving: own_client_dir(&dir.join(SERVE))?,
                    scheduling: own_client_dir(&dir.join(SCHEDULE))?,
                    platform: own_client_dir(&dir.join(PLATFORM))?,
                    tenant: Some(own_client_dir(&dir.join(TENANT))?),
                };
                Ok((dir.clone(), clients))
            }
        }
    }

    /// Binds the sockets, the serving one first: each in its directory, once that is a
    /// directory, not a link, of this user, of its client's group, mode 2750
    /// ([`Socket::bind`]). A socket bound here and not served is removed when dropped.
    pub(crate) fn bind(&self) -> Res<Sockets> {
        let (dir, clients) = self.place()?;
        bind_all(&dir, clients)
    }

    /// Binds the operators' program's socket alone, as [`SeamAt::bind`] does: a member that does not
    /// run the controller's services, which has no work for the other programs.
    fn bind_platform(&self) -> Res<Armed> {
        let (dir, clients) = self.place()?;
        Armed::bind(&dir.join(PLATFORM), clients.platform)
    }
}

/// Binds the sockets in `dir`'s directories, the serving one first, each for its client: each
/// directory must have its client's group ([`Socket::bind`]).
fn bind_all(dir: &Path, clients: Clients) -> Res<Sockets> {
    let serving = Armed::bind(&dir.join(SERVE), clients.serving)?;
    let scheduling = Armed::bind(&dir.join(SCHEDULE), clients.scheduling)?;
    let platform = Armed::bind(&dir.join(PLATFORM), clients.platform)?;
    let tenant = clients.tenant;
    let tenant = tenant.map(|c| Armed::bind(&dir.join(TENANT), c));
    Ok(Sockets {
        serving,
        scheduling,
        platform,
        tenant: tenant.transpose()?,
    })
}

/// The test form's socket directory `dir`: made if missing, given mode 2750. Its client: this
/// process's user, and the group the directory was made with (this process's, or its parent's if
/// that is set-group-id).
fn own_client_dir(dir: &Path) -> Res<(u32, u32)> {
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
    let group = std::fs::symlink_metadata(dir)?.gid();
    Ok((rustix::process::geteuid().as_raw(), group))
}

/// The sockets, bound and not served yet.
#[derive(Debug)]
pub(crate) struct Sockets {
    pub(crate) serving: Armed,
    pub(crate) scheduling: Armed,
    pub(crate) platform: Armed,
    pub(crate) tenant: Option<Armed>,
}

/// A socket bound and not served yet: its file is removed when it is dropped, unless it was
/// taken to be served ([`Armed::take`]), whose server removes it when it stops.
#[derive(Debug)]
pub(crate) struct Armed {
    socket: Socket,
    file: Unserved,
}

/// The file of a socket not served: removed when dropped, if it is still that socket's.
#[derive(Debug)]
struct Unserved {
    path: PathBuf,
    /// The file it was bound as (device, inode), to remove that file only.
    file: Option<(u64, u64)>,
}

impl Armed {
    /// Binds `<dir>/seam.sock` for the client `(uid, gid)`, once `dir` has the client's group
    /// (on a node root made it so; [`Socket::bind`] checks it).
    fn bind(dir: &Path, (uid, gid): (u32, u32)) -> Res<Self> {
        let socket = Socket::bind(dir, gid, uid).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = socket.path().to_owned();
        let m = std::fs::symlink_metadata(&path)?;
        let file = Unserved {
            path,
            file: Some((m.dev(), m.ino())),
        };
        Ok(Self { socket, file })
    }

    /// The socket, to be served: its server removes its file when it stops.
    pub(crate) fn take(self) -> Socket {
        let Self { socket, mut file } = self;
        file.file = None;
        socket
    }
}

impl Drop for Unserved {
    fn drop(&mut self) {
        let same = self.file.is_some_and(|f| {
            std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == f)
        });
        if same && let Err(e) = std::fs::remove_file(&self.path) {
            tracing::warn!(error = %e, socket = %self.path.display(), "seam socket: not removed");
        }
    }
}

/// The seam's servers, each with its socket bound: made by the keys' half
/// (`KeysSide::seam`), served at once ([`SeamServers::serve`]). Dropped
/// unserved, their sockets' files go ([`Armed`]).
#[derive(Debug)]
pub(crate) struct SeamServers {
    pub(crate) serving: (Server, Armed),
    pub(crate) scheduling: (Server, Armed),
    pub(crate) platform: (Server, Armed),
    pub(crate) tenant: Option<(Server, Armed)>,
}

/// A server's task: its error as text (the transport's).
pub(crate) type Served = tokio::task::JoinHandle<Result<(), String>>;

/// The seam's servers serving ([`SeamServers::serve`]), until [`SeamTasks::stop`].
pub(crate) struct SeamTasks {
    pub(crate) serving: Served,
    pub(crate) scheduling: Served,
    pub(crate) platform: Served,
    pub(crate) tenant: Option<Served>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl SeamServers {
    /// Serves the sockets, each in a task of its own, until [`SeamTasks::stop`] (or until the
    /// tasks are dropped with their stop's sender).
    pub(crate) fn serve(self) -> SeamTasks {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let serve = |(server, socket): (Server, Armed)| {
            let mut stopped = stopped.clone();
            let served = server.serve(socket.take(), async move {
                let _ = stopped.wait_for(|s| *s).await;
            });
            tokio::spawn(async move { served.await.map_err(|e| e.to_string()) })
        };
        SeamTasks {
            serving: serve(self.serving),
            scheduling: serve(self.scheduling),
            platform: serve(self.platform),
            tenant: self.tenant.map(serve),
            stop,
        }
    }
}

impl SeamTasks {
    /// Stops the servers and waits for them: each lets its calls end and waits for the writes
    /// and operations still running, [`torngat_seam::bounds::CALL_WITHIN`] at most, then cuts its
    /// connections and removes its socket's file. Called before the peer listener and the store
    /// stop: the store must outlive the servers. A task that ended has been awaited by
    /// `Services::serve`.
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(true);
        let servers = [self.serving, self.scheduling, self.platform];
        for server in servers.into_iter().chain(self.tenant) {
            if !server.is_finished() {
                let _ = server.await;
            }
        }
    }
}

/// The operators' program's socket on a member that does not run the controller's services (mode no
/// services, #144 S2-6e), served until [`MemberSocket::stop`].
pub(crate) struct MemberSocket {
    task: tokio::task::JoinHandle<()>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl MemberSocket {
    /// Binds it where `at` says and serves on it what `server` makes, bound again after `retry`
    /// when that fails or ends: the member's store runs on whatever this does.
    pub(crate) fn keep(
        at: SeamAt,
        retry: std::time::Duration,
        server: impl Fn() -> Res<Server> + Send + 'static,
    ) -> Self {
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                let mut until = stopped.clone();
                let ended = match at.bind_platform().and_then(|s| Ok((s, server()?))) {
                    Ok((socket, server)) => server
                        .serve(socket.take(), async move {
                            let _ = until.wait_for(|s| *s).await;
                        })
                        .await
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                if *stopped.borrow() {
                    return;
                }
                tracing::error!(result = ?ended, ?retry,
                    "the operators' program's socket is not served: tried again (the store runs on)");
                tokio::select! {
                    () = tokio::time::sleep(retry) => {}
                    _ = stopped.wait_for(|s| *s) => return,
                }
            }
        });
        Self { task, stop }
    }

    /// Stops its server and waits for it, as [`SeamTasks::stop`].
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// The socket's path in `dir`, for tests.
#[cfg(test)]
pub(crate) fn socket_in(dir: &Path, which: &str) -> PathBuf {
    dir.join(which).join(torngat_seam::server::SOCKET_NAME)
}

/// What the peer listener answers the customers' calls of other controllers with: whoever is at
/// `desk`; while nobody is, a refusal of a call that was not made.
pub fn answers_passed_on(desk: torngat_seam::passed_on::Desk) -> torngat_peer::customers::Answerer {
    std::sync::Arc::new(move |caller, call| {
        let answers = desk.answers();
        Box::pin(async move {
            let Some(answers) = answers else {
                return Err(torngat_peer::Refusal::NotServing.status());
            };
            answers.answer(caller.id, call).await
        })
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Test form: the directories are made 2750 and the sockets bound 0660 in them; dropped
    /// unserved (a serving half that failed after the keys' half bound them), their files go.
    #[tokio::test]
    async fn sockets_bound_and_not_served_are_removed_when_dropped() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        let at = SeamAt::Test(dir.clone());
        let sockets = at.bind().unwrap();
        for which in [SERVE, SCHEDULE, PLATFORM, TENANT] {
            let d = std::fs::symlink_metadata(dir.join(which)).unwrap();
            assert_eq!(d.permissions().mode() & 0o7777, DIRECTORY_MODE, "{which}");
            let s = std::fs::symlink_metadata(socket_in(&dir, which)).unwrap();
            assert_eq!(s.permissions().mode() & 0o777, 0o660, "{which}");
        }
        drop(sockets);
        for which in [SERVE, SCHEDULE, PLATFORM, TENANT] {
            assert!(!socket_in(&dir, which).exists(), "{which} left");
        }
        // Bound again in the same directories (a start tried again).
        let again = at.bind().unwrap();
        let serving = again.serving.take();
        // A socket taken to be served is its server's to remove.
        drop(again.scheduling);
        assert!(socket_in(&dir, SERVE).exists());
        assert!(!socket_in(&dir, SCHEDULE).exists());
        drop(serving);
    }

    /// The customers' calls that another controller passes on are answered while the controller's
    /// services run. Before and after, each is refused as not served, which its sender takes as not
    /// made.
    #[tokio::test]
    async fn a_passed_on_call_is_answered_only_while_the_services_run() {
        use torngat_peer::customers::{Answer, Call};
        use torngat_seam::passed_on::{Answers, Desk};
        let root = tempfile::tempdir().unwrap();
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(root.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        let desk = Desk::default();
        let answerer = answers_passed_on(desk.clone());
        let ask = || {
            let caller = torngat_peer::auth::Caller {
                id: 2,
                spki_sha256: "11".repeat(32),
            };
            answerer(caller, Call::UidNew(Default::default()))
        };
        let before = ask().await.unwrap_err();
        let seam = torngat_seam::Seam::serving(store.clone(), None);
        let open = desk.open(Answers::new(&seam).unwrap());
        assert!(matches!(ask().await, Ok(Answer::Uid(_))));
        let found_open = desk.answers().unwrap();
        open.close().await;
        let after = ask().await.unwrap_err();
        let late = found_open.answer(2, Call::Put(Default::default()));
        let want = torngat_peer::Refusal::NotServing.status();
        for s in [before, after, late.await.unwrap_err()] {
            assert_eq!((s.code(), s.message()), (want.code(), want.message()));
        }
        store.shutdown().await.unwrap();
    }

    /// The same user and group for each socket.
    fn both(uid: u32, gid: u32) -> Clients {
        Clients {
            serving: (uid, gid),
            scheduling: (uid, gid),
            platform: (uid, gid),
            tenant: Some((uid, gid)),
        }
    }

    /// S6-N2 (#144 S2-8c; fails first: the scheduling socket admitted the serving program's user):
    /// on a node each of the sockets is bound for its own program's user. The scheduling socket's directory must have the scheduling
    /// user's group: one of the serving program's is refused; and a socket bound for another user
    /// closes a connection of this one before a byte is read. The two real users: the lab
    /// (`image/test/hardening.sh`).
    #[tokio::test]
    async fn the_controller_program_admits_the_scheduling_user_on_its_scheduling_socket() {
        let ids = |user: &str| match user {
            "torngat-serving" => Ok(Some((991, 981))),
            "torngat-scheduling" => Ok(Some((992, 982))),
            "torngat-tenant" => Ok(Some((993, 983))),
            "torngat-platform" => Ok(Some((994, 984))),
            _ => Err("another user".into()),
        };
        let clients = Clients::on_a_node(ids).unwrap();
        assert_eq!(clients.serving, (991, 981));
        assert_eq!(clients.scheduling, (992, 982));
        assert_eq!(clients.platform, (994, 984));
        assert_eq!(clients.tenant, Some((993, 983)));

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        drop(SeamAt::Test(dir.clone()).bind().unwrap());
        let group = std::fs::symlink_metadata(dir.join(SERVE)).unwrap().gid();
        let uid = rustix::process::geteuid().as_raw();
        // The scheduling directory of the serving program's group (here this process's): refused.
        let clients = Clients {
            serving: (uid, group),
            scheduling: (uid, group.wrapping_add(1)),
            platform: (uid, group),
            tenant: None,
        };
        let e = bind_all(&dir, clients).unwrap_err().to_string();
        assert!(e.contains("client's group") && e.contains(SCHEDULE), "{e}");

        // Likewise the operators' program's (#571).
        let clients = Clients {
            platform: (uid, group.wrapping_add(1)),
            ..both(uid, group)
        };
        let e = bind_all(&dir, clients).unwrap_err().to_string();
        assert!(e.contains("client's group") && e.contains(PLATFORM), "{e}");

        // This user is the serving socket's client, and neither the scheduling one's nor the
        // operators' program's.
        let clients = Clients {
            serving: (uid, group),
            scheduling: (uid.wrapping_add(1), group),
            platform: (uid.wrapping_add(1), group),
            tenant: None,
        };
        let sockets = bind_all(&dir, clients).unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(store_dir.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        let program = torngat_seam::server::Program::new(torngat_seam::Mode::Services);
        let server = |seam: torngat_seam::Seam| {
            Server::new(
                seam,
                std::sync::Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
                std::sync::Arc::new(|_| None),
                torngat_store::ClusterUid::from_bytes([7; 16]),
                "the CA's certificate".into(),
                program,
            )
            .unwrap()
        };
        let tasks = SeamServers {
            serving: (
                server(torngat_seam::Seam::serving(store.clone(), None)),
                sockets.serving,
            ),
            scheduling: (
                server(torngat_seam::Seam::scheduling(store.clone())),
                sockets.scheduling,
            ),
            platform: (
                server(torngat_seam::Seam::serving(store.clone(), None).for_operators()),
                sockets.platform,
            ),
            tenant: None,
        }
        .serve();
        let answered = |which: &'static str, caller| {
            let config = Config {
                path: socket_in(&dir, which),
                server_uid: uid,
                caller,
            };
            async move { Client::connect(config).await.map(drop) }
        };
        answered(SERVE, Caller::Serving).await.unwrap();
        for (which, caller) in [(SCHEDULE, Caller::Scheduling), (PLATFORM, Caller::Platform)] {
            let e = answered(which, caller).await.unwrap_err();
            assert!(matches!(e, ConnectError::Unavailable(_)), "{e:?}");
        }
        // Nor are the scheduling caller's calls served on the serving program's socket.
        assert!(answered(SERVE, Caller::Scheduling).await.is_err());
        tasks.stop().await;
        store.shutdown().await.unwrap();
    }

    /// #571: without the customers' program's user alone (its root step made no directory), its
    /// socket alone is not bound: nodes and operators keep the controller. The other users stay
    /// needed, the operators' program's among them, which every base image with this one has. With
    /// the user there, a directory that is not its is refused as any.
    #[tokio::test]
    async fn without_the_customers_user_only_its_socket_is_missing() {
        let without = |missing: &'static str| {
            Clients::on_a_node(move |user| match user {
                u if u == missing => Ok(None),
                _ => Ok(Some((991, 981))),
            })
        };
        assert_eq!(without(TENANT_USER).unwrap().tenant, None);
        assert!(older_image(TENANT_USER).contains("host image"));
        assert!(without(SERVING_USER).is_err() && without(SCHEDULING_USER).is_err());
        let e = without(PLATFORM_USER).unwrap_err().to_string();
        assert!(e.contains(PLATFORM_USER) && e.contains("host image"), "{e}");

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        drop(SeamAt::Test(dir.clone()).bind().unwrap());
        std::fs::remove_dir(dir.join(TENANT)).unwrap();
        let group = std::fs::symlink_metadata(dir.join(SERVE)).unwrap().gid();
        let uid = rustix::process::geteuid().as_raw();
        let clients = Clients {
            tenant: None,
            ..both(uid, group)
        };
        let sockets = bind_all(&dir, clients).unwrap();
        assert!(sockets.tenant.is_none());
        assert!(socket_in(&dir, SERVE).exists() && socket_in(&dir, SCHEDULE).exists());
        drop(sockets);
        assert!(bind_all(&dir, both(uid, group)).is_err());
    }

    /// #571 (fails first: the program went on without that socket until its next start): a look-up
    /// of the customers' program's user that failed, unlike a user that is not there, ends the
    /// start as this node's own fault, so that the unit starts the program again.
    #[test]
    fn a_failed_look_up_of_the_customers_user_ends_the_start() {
        let e = Clients::on_a_node(|user| match user {
            TENANT_USER => Err("unread".into()),
            _ => Ok(Some((991, 981))),
        })
        .unwrap_err();
        assert_eq!(crate::after_start(&*e), crate::AfterStart::Fatal);
        let why = e.to_string();
        assert!(why.contains(TENANT_USER) && why.ends_with(": unread"));
        assert!(!why.contains("image"), "{why}");

        // One that fails for long ends each start where it did before this user was looked up at
        // all: at the first user, needed on every node.
        let asked = std::cell::RefCell::new(Vec::new());
        let failed = Clients::on_a_node(|user| {
            asked.borrow_mut().push(user.to_owned());
            Err("unread".into())
        });
        assert!(failed.is_err());
        assert_eq!(*asked.borrow(), [SERVING_USER]);

        // A node that never has the user: its file is read and names none.
        assert!(matches!(ids_on_a_node("no-such-user"), Ok(None)));
    }

    /// #571: the consoles' socket that cannot be bound, or whose server ended, is bound and served
    /// again, at each end, until the stop. What is wrong is said once over many tries, also when
    /// the server is bound and ends at once each time, and again after it served for a while.
    #[tokio::test(start_paused = true)]
    async fn the_consoles_socket_is_served_again_after_its_server_ended() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        let log = root.path().join("log");
        // With one subscriber in the process, `tracing` asks only the thread that first reaches a
        // log line whether the line is wanted, and keeps the answer for all. With two it asks both
        // (#139).
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let to_file = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::fs::File::create(&log).unwrap());
        let _set = tracing::subscriber::set_default(to_file.finish());
        let said = |what: &str| {
            let text = std::fs::read_to_string(&log).unwrap();
            text.lines().filter(|l| l.contains(what)).count()
        };
        let wrong = || said("no consoles for the customers' program");
        let again = || said("the consoles' socket of the customers' program is served again");

        let retry = Duration::from_secs(30);
        let (stop, stopped) = Stop::new();
        let (times, ends) = (std::cell::Cell::new(0), stopped.clone());
        // Ends at once five times, then after ten tries' time, then at the stop.
        let serve = |socket: Socket| {
            times.set(times.get() + 1);
            let (time, ends) = (times.get(), ends.clone());
            async move {
                match time {
                    ..=5 => {}
                    6 => tokio::time::sleep(10 * retry).await,
                    _ => ends.requested().await,
                }
                // Its socket's file goes with a server that ends.
                std::fs::remove_file(socket.path()).unwrap();
                Ok(())
            }
        };
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(CONSOLES), "in its way").unwrap();
        let side = Side::Customers;
        let bound = bind_consoles(Some(&dir), side);
        let kept = keep_consoles(Some(&dir), side, bound, retry, stopped, serve);
        let seen = async {
            tokio::time::sleep(retry * 9 / 2).await;
            assert_eq!((times.get(), wrong(), again()), (0, 1, 0), "in its way");
            std::fs::remove_file(dir.join(CONSOLES)).unwrap();
            tokio::time::sleep(5 * retry).await;
            assert_eq!((times.get(), wrong(), again()), (5, 2, 0), "ends at once");
            tokio::time::sleep(5 * retry).await;
            assert_eq!((times.get(), wrong(), again()), (6, 2, 1), "serves");
            tokio::time::sleep(10 * retry).await;
            assert_eq!((times.get(), wrong(), again()), (7, 3, 2), "after its end");
            stop.send(true).unwrap();
        };
        tokio::join!(kept, seen);
    }

    /// A directory of another group than the client's is refused, the sockets' files are not
    /// left, and nothing is bound in the other directory: the node form's check (the client's
    /// group from `/etc/passwd`, not the directory's own).
    #[tokio::test]
    async fn a_directory_of_another_group_than_the_client_s_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        // The directories as the test form makes them, of this process's group.
        drop(SeamAt::Test(dir.clone()).bind().unwrap());
        let group = std::fs::symlink_metadata(dir.join(SERVE)).unwrap().gid();
        let uid = rustix::process::geteuid().as_raw();
        let e = bind_all(&dir, both(uid, group.wrapping_add(1))).unwrap_err();
        assert!(e.to_string().contains("client's group"), "{e}");
        for which in [SERVE, SCHEDULE, PLATFORM, TENANT] {
            assert!(!socket_in(&dir, which).exists(), "{which} left");
        }
        // The client's own group is admitted.
        drop(bind_all(&dir, both(uid, group)).unwrap());
    }

    /// The second socket's bind fails (its directory is a file): the first, bound, is removed.
    #[tokio::test]
    async fn a_failed_second_bind_removes_the_first() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        crate::private_dir(&dir).unwrap();
        std::fs::write(dir.join(SCHEDULE), b"").unwrap();
        let e = SeamAt::Test(dir.clone()).bind().unwrap_err();
        assert!(e.to_string().contains(SCHEDULE), "{e}");
        assert!(!socket_in(&dir, SERVE).exists());
    }
}

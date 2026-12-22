//! The seam's two sockets of the controller program (#144 S2-6d; spec-144-s2-6 3.2, 3.3, S6-N2):
//! where it binds them and for whom. On a node they are in `/run/torngat-controller`, a directory
//! of root's, in two directories root steps of its unit make (`serve` and `schedule`, its own
//! user's, of the group `torngat-serving`, mode 2750), and they admit the user `torngat-serving`
//! only; it makes none of them. In the test form (`--seam-dir`) it makes the two directories
//! itself, of its own user and group, and admits its own user. Nothing here holds a store or a
//! key: the servers on these sockets are made by the keys' half (`start_keys_side`), or by the
//! member that serves the first one only ([`ServingSocket`]).
//!
//! And the liveness stream's socket, which the serving program binds beside them ([`bind_heard`],
//! #144 S2-8b), in a directory a root step of its own unit makes.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use torngat_seam::server::{DIRECTORY_MODE, Server, Socket};

use crate::Res;

/// The directory of root's that holds the two socket directories on a node: made by the first
/// root step of `torngat-controller.service` (root, 0755), so that only root can replace what is
/// in it (GNU `install -d` follows a link and changes its target).
pub(crate) const SEAM_DIR: &str = "/run/torngat-controller";
/// The serving program's socket directory, in [`SEAM_DIR`] (or the test form's directory).
pub(crate) const SERVE: &str = "serve";
/// The scheduling caller's socket directory, beside [`SERVE`].
pub(crate) const SCHEDULE: &str = "schedule";
/// The user both sockets admit on a node, and the group of their directories: the serving
/// program's (made by `sysusers.d`). The scheduling caller is the serving program's until the
/// scheduling program is its own (S2-8), which gives its directory the group
/// `torngat-scheduling`.
pub(crate) const SERVING_USER: &str = "torngat-serving";
/// The liveness stream's socket directory, beside [`SERVE`]: the serving program's own user's, of
/// the group [`SCHEDULING_USER`], made by the root step of its unit (#144 S2-8b).
pub(crate) const HEARD: &str = "heard";
/// The user the liveness stream's socket admits on a node: the scheduling program's (made by
/// `sysusers.d`; nothing runs as it until S2-8c).
pub(crate) const SCHEDULING_USER: &str = "torngat-scheduling";

/// The uid and gid of `user` on a node, one the base image makes.
pub(crate) fn node_user(user: &str) -> Res<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd")?;
    crate::agent_side::user_ids(&passwd, user).ok_or_else(|| {
        format!("the user {user} is missing (the base image's sysusers.d makes it)").into()
    })
}

/// Binds the liveness stream's socket ([`torngat_seam::heard`], #144 S2-8b): on a node in
/// [`SEAM_DIR`]'s [`HEARD`], made by the root step of the serving program's unit, for
/// [`SCHEDULING_USER`]; in the test form in the `HEARD` of `test` (the controller program's
/// `--seam-dir`), made here, for this process's own user. The directory is checked and the socket
/// made as the seam's are ([`Socket::bind_named`]).
pub(crate) fn bind_heard(test: Option<&Path>) -> Res<Socket> {
    let dir = test.unwrap_or(Path::new(SEAM_DIR)).join(HEARD);
    let (uid, gid) = match test {
        None => node_user(SCHEDULING_USER)?,
        Some(_) => own_client_dir(&dir)?,
    };
    Socket::bind_named(&dir, torngat_seam::heard::SOCKET_NAME, gid, uid)
        .map_err(|e| format!("{}: {e}", dir.display()).into())
}

/// Where the controller program binds its two sockets, and for whom.
#[derive(Debug, Clone)]
pub(crate) enum SeamAt {
    /// A node: in [`SEAM_DIR`]'s two directories, made by root steps of its unit, for the user
    /// [`SERVING_USER`], whose group they have.
    Node,
    /// The test form: in this directory's two, made by the program itself (mode 2750, its own
    /// group), for its own user.
    Test(PathBuf),
}

impl SeamAt {
    /// The directory of the two socket directories, and the client's uid and gid. In the test
    /// form both directories are made here, and the group they were made with is the client's:
    /// the test's user is the client.
    fn place(&self) -> Res<(PathBuf, (u32, u32))> {
        match self {
            Self::Node => Ok((SEAM_DIR.into(), node_user(SERVING_USER)?)),
            Self::Test(dir) => {
                crate::private_dir(dir)?;
                own_client_dir(&dir.join(SCHEDULE))?;
                let client = own_client_dir(&dir.join(SERVE))?;
                Ok((dir.clone(), client))
            }
        }
    }

    /// Binds both sockets, the serving one first: each in its directory, once that is a
    /// directory, not a link, of this user, of the client's group, mode 2750
    /// ([`Socket::bind`]). A socket bound here and not served is removed when dropped.
    pub(crate) fn bind(&self) -> Res<Sockets> {
        let (dir, client) = self.place()?;
        bind_both(&dir, client)
    }

    /// Binds the serving socket alone, as [`SeamAt::bind`] does: a member that does not run the
    /// controller's services, which has no work for the scheduling caller.
    fn bind_serving(&self) -> Res<Armed> {
        let (dir, client) = self.place()?;
        Armed::bind(&dir.join(SERVE), client)
    }
}

/// Binds both sockets in `dir`'s two directories, the serving one first, for the client
/// `(uid, gid)`: each directory must have the client's group ([`Socket::bind`]).
fn bind_both(dir: &Path, client: (u32, u32)) -> Res<Sockets> {
    let serving = Armed::bind(&dir.join(SERVE), client)?;
    let scheduling = Armed::bind(&dir.join(SCHEDULE), client)?;
    Ok(Sockets {
        serving,
        scheduling,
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

/// The two sockets, bound and not served yet.
#[derive(Debug)]
pub(crate) struct Sockets {
    pub(crate) serving: Armed,
    pub(crate) scheduling: Armed,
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

/// The seam's two servers, each with its socket bound: made by the keys' half
/// (`KeysSide::seam`), served at once ([`SeamServers::serve`]). Dropped
/// unserved, their sockets' files go ([`Armed`]).
#[derive(Debug)]
pub(crate) struct SeamServers {
    pub(crate) serving: (Server, Armed),
    pub(crate) scheduling: (Server, Armed),
}

/// A server's task: its error as text (the transport's).
type Served = tokio::task::JoinHandle<Result<(), String>>;

/// The seam's two servers serving ([`SeamServers::serve`]), until [`SeamTasks::stop`].
pub(crate) struct SeamTasks {
    pub(crate) serving: Served,
    pub(crate) scheduling: Served,
    stop: tokio::sync::watch::Sender<bool>,
}

impl SeamServers {
    /// Serves both sockets, each in a task of its own, until [`SeamTasks::stop`] (or until the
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
            stop,
        }
    }
}

impl SeamTasks {
    /// Stops both servers and waits for them: each lets its calls end and waits for the writes
    /// and operations still running, [`torngat_seam::bounds::CALL_WITHIN`] at most, then cuts its
    /// connections and removes its socket's file. Called before the peer listener and the store
    /// stop: the store must outlive the servers. A task that ended has been awaited by
    /// `Services::serve`.
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(true);
        for server in [self.serving, self.scheduling] {
            if !server.is_finished() {
                let _ = server.await;
            }
        }
    }
}

/// The serving socket of a member that does not run the controller's services (mode no services,
/// #144 S2-6e), served until [`ServingSocket::stop`].
pub(crate) struct ServingSocket {
    task: tokio::task::JoinHandle<()>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl ServingSocket {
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
                let ended = match at.bind_serving().and_then(|s| Ok((s, server()?))) {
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
                    "the serving program's socket is not served: tried again (the store runs on)");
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Test form: both directories are made 2750 and both sockets bound 0660 in them; dropped
    /// unserved (a serving half that failed after the keys' half bound them), their files go.
    #[tokio::test]
    async fn sockets_bound_and_not_served_are_removed_when_dropped() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("seam");
        let at = SeamAt::Test(dir.clone());
        let sockets = at.bind().unwrap();
        for which in [SERVE, SCHEDULE] {
            let d = std::fs::symlink_metadata(dir.join(which)).unwrap();
            assert_eq!(d.permissions().mode() & 0o7777, DIRECTORY_MODE, "{which}");
            let s = std::fs::symlink_metadata(socket_in(&dir, which)).unwrap();
            assert_eq!(s.permissions().mode() & 0o777, 0o660, "{which}");
        }
        drop(sockets);
        for which in [SERVE, SCHEDULE] {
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
        let e = bind_both(&dir, (uid, group.wrapping_add(1))).unwrap_err();
        assert!(e.to_string().contains("client's group"), "{e}");
        for which in [SERVE, SCHEDULE] {
            assert!(!socket_in(&dir, which).exists(), "{which} left");
        }
        // The client's own group is admitted.
        drop(bind_both(&dir, (uid, group)).unwrap());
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

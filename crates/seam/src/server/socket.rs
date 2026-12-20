//! The seam's socket (owner's decision Q410 b on #144): the controller program binds it itself, in
//! a directory a root step of its unit made for one client (S2-6's unit lines), and admits that
//! client's user only, from the kernel's credentials, before a byte is read.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tonic::transport::server::Connected;

use super::{Conn, Conns};
use crate::bounds::{Bounds, CONNECTIONS};

/// The socket's name in its directory.
pub const SOCKET_NAME: &str = "seam.sock";

/// The mode the socket's directory must have: the client's group may enter it, nobody else, and
/// what is made in it takes its group (set-group-id).
pub const DIRECTORY_MODE: u32 = 0o2750;

/// The socket's mode: its owner and the client's group may connect.
pub const SOCKET_MODE: u32 = 0o660;

/// The wait after an error accepting a connection that may pass.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// The least time between two warnings of a refused connection, per socket.
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// A seam socket, bound and checked, for one client user.
#[derive(Debug)]
pub struct Socket {
    listener: UnixListener,
    path: PathBuf,
    client_uid: u32,
    /// The file it was bound as (device, inode), to remove that file only.
    file: (u64, u64),
}

/// A socket's file, removed when its server ends if it is still that socket's.
#[derive(Debug)]
pub(super) struct Bound {
    path: PathBuf,
    file: (u64, u64),
}

impl Bound {
    /// Removes the socket's file, unless another one took its place.
    pub(super) fn remove(&self) {
        let same =
            std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.file);
        if same && let Err(e) = std::fs::remove_file(&self.path) {
            tracing::warn!(error = %e, socket = %self.path.display(), "seam socket: not removed");
        }
    }
}

fn refused(msg: String) -> std::io::Error {
    std::io::Error::other(msg)
}

/// `dir` is a directory, not a link, of this process's user, of `group`, mode
/// [`DIRECTORY_MODE`].
fn client_dir(dir: &Path, group: u32) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    let ok = m.file_type().is_dir()
        && m.uid() == rustix::process::geteuid().as_raw()
        && m.gid() == group
        && m.permissions().mode() & 0o7777 == DIRECTORY_MODE;
    ok.then_some(()).ok_or_else(|| {
        refused(format!(
            "{}: not a directory of this user, of the client's group and mode 2750 (a link, \
             another owner or group, or another mode)",
            dir.display()
        ))
    })
}

/// A socket at `p` that nobody listens on (a leftover of an earlier run) is removed; a socket
/// someone listens on, or anything else, is refused.
fn remove_stale(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => match std::os::unix::net::UnixStream::connect(p) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => std::fs::remove_file(p),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(refused(format!(
                "{}: a socket someone listens on: not replaced",
                p.display()
            ))),
            Err(e) => Err(e),
        },
        Ok(_) => Err(refused(format!(
            "{}: there and not a socket: not replaced",
            p.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Socket {
    /// Binds `<dir>/seam.sock` for the client user `client_uid` (never root), once `dir` is
    /// checked: a directory, not a link, of this process's user, of `group` (the client's), mode
    /// 2750. The socket is made under a temporary name, given mode 0660, checked to have taken
    /// `group` from the directory, then renamed into place: nothing is at the path but a socket
    /// that serves. A stale socket of an earlier run is removed first. Must be called within a
    /// tokio runtime.
    pub fn bind(dir: &Path, group: u32, client_uid: u32) -> std::io::Result<Self> {
        if client_uid == 0 {
            return Err(refused("the seam's client may not be root".into()));
        }
        client_dir(dir, group)?;
        let path = dir.join(SOCKET_NAME);
        let tmp = dir.join(format!("{SOCKET_NAME}.{}.new", std::process::id()));
        remove_stale(&path)?;
        remove_stale(&tmp)?;
        let listener = std::os::unix::net::UnixListener::bind(&tmp)?;
        let made = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(SOCKET_MODE))
            .and_then(|()| std::fs::symlink_metadata(&tmp))
            .and_then(|m| {
                (m.gid() == group).then_some(()).ok_or_else(|| {
                    refused(format!(
                        "{}: the socket did not take the directory's group",
                        tmp.display()
                    ))
                })
            })
            .and_then(|()| listener.set_nonblocking(true))
            .and_then(|()| UnixListener::from_std(listener))
            .and_then(|l| std::fs::rename(&tmp, &path).map(|()| l))
            .and_then(|l| std::fs::symlink_metadata(&path).map(|m| (l, (m.dev(), m.ino()))));
        match made {
            Ok((listener, file)) => Ok(Self {
                listener,
                path,
                client_uid,
                file,
            }),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Its file, to remove when its server ends.
    pub(super) fn bound(&self) -> Bound {
        Bound {
            path: self.path.clone(),
            file: self.file,
        }
    }

    /// The connections of the client user, at most [`CONNECTIONS`] at once, each with its state;
    /// every other connection is closed before a byte is read, with a warning at most once a
    /// minute. Ends when the server stops taking them (the receiver is dropped).
    pub(super) fn incoming(
        self,
        conns: Conns,
        bounds: Bounds,
    ) -> mpsc::Receiver<std::io::Result<Accepted>> {
        let (tx, rx) = mpsc::channel(CONNECTIONS);
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        tokio::spawn(async move {
            let mut warned: Option<tokio::time::Instant> = None;
            let mut warn = |what: &str, uid: Option<u32>| {
                if warned.is_none_or(|w| w.elapsed() >= WARN_EVERY) {
                    warned = Some(tokio::time::Instant::now());
                    tracing::warn!(uid, socket = %self.path.display(), "seam socket: {what}: closed");
                }
            };
            loop {
                let accepted = tokio::select! {
                    a = self.listener.accept() => a,
                    () = tx.closed() => return,
                };
                let stream = match accepted {
                    Ok((s, _)) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "seam socket: accepting failed: tried again");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                };
                let uid = stream.peer_cred().ok().map(|c| c.uid());
                if uid != Some(self.client_uid) {
                    warn("a connection of another user", uid);
                    continue;
                }
                let Ok(place) = places.clone().try_acquire_owned() else {
                    warn("a connection over the bound", uid);
                    continue;
                };
                // A second handle on the socket, to cut the connection ([`Conn::cut`]).
                let Ok((stream, handle)) = stream.into_std().and_then(|s| {
                    let handle = s.try_clone()?;
                    Ok((UnixStream::from_std(s)?, handle))
                }) else {
                    warn("a connection that cannot be kept", uid);
                    continue;
                };
                let conn = Arc::new(Conn::new(handle, bounds));
                {
                    let mut all = conns.lock().unwrap_or_else(PoisonError::into_inner);
                    all.retain(|c| c.strong_count() > 0);
                    all.extend([Arc::downgrade(&conn)]);
                }
                let accepted = Accepted {
                    stream,
                    conn,
                    _place: place,
                };
                if tx.send(Ok(accepted)).await.is_err() {
                    return;
                }
            }
        });
        rx
    }
}

/// A connection of the client user: its stream, its state, and its place among
/// [`CONNECTIONS`], given back when it closes.
#[derive(Debug)]
pub(super) struct Accepted {
    stream: UnixStream,
    conn: Arc<Conn>,
    _place: OwnedSemaphorePermit,
}

impl Connected for Accepted {
    type ConnectInfo = Arc<Conn>;

    fn connect_info(&self) -> Arc<Conn> {
        self.conn.clone()
    }
}

impl AsyncRead for Accepted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Accepted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

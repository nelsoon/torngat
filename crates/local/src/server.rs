//! The agent's side: the socket, who may connect, and the rules every answer follows.
//!
//! - The socket's directory must be the agent's alone: not a symbolic link, owned by the
//!   effective user, writable by no group and no other user. The socket is made there under a
//!   temporary name, given its mode (0660) and group, then renamed into place: it is never
//!   reachable at its path with another mode. A socket someone still listens on, or a file that
//!   is not a socket, is refused, not replaced. That is [`Server::bind`], for the child form and
//!   tests. On a node systemd makes the socket (`torngatd.socket`, with the same owner, group and
//!   mode: the agent has no `CAP_CHOWN`) and passes it as standard input; the agent takes it
//!   ([`take_stdin_socket`]) and serves it only once it is a listening socket bound at the path,
//!   and the path a socket of its own user, of the group and mode it would have given it
//!   ([`Server::inherited`]).
//! - Each connection's peer is read from the kernel (`SO_PEERCRED`, through tokio's
//!   `UnixStream::peer_cred`) before anything is read from it: every user but the one admitted
//!   (never root) is closed at once. The mode is the first refusal, this the second.
//! - At most [`MAX_CONNECTIONS`] at a time. `hello` begun within [`HELLO_WITHIN`]; once a frame
//!   begins, the rest of it within [`FRAME_WITHIN`]; an answer written within [`FRAME_WITHIN`];
//!   after `hello`, the next request begun within [`IDLE_WITHIN`]; each call of the handler
//!   answered within [`HANDLER_WITHIN`].
//! - `hello` first, with [`crate::PROTOCOL`]; a peer certificate only for the member section's
//!   id, and one a minute for the whole socket.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::frame::{FrameError, read_body, read_kind, write_frame};
use crate::message::{
    Answer, Chain, Code, Csr, Issued, Membership, NodeCsr, Outcome, Refusal, Report, Request,
};

/// Connections served at once; one more is closed at once.
pub const MAX_CONNECTIONS: usize = 4;
/// The time a new connection has to begin its `hello`.
pub const HELLO_WITHIN: Duration = Duration::from_secs(10);
/// The time the rest of a frame has once its first byte came, and an answer has to be written.
pub const FRAME_WITHIN: Duration = Duration::from_secs(10);
/// The time a connection that said `hello` has to begin its next request.
pub const IDLE_WITHIN: Duration = Duration::from_secs(300);
/// The time a call of the handler has to answer; past it, the request is refused
/// (`unavailable`). Below the client's [`crate::client::ANSWER_WITHIN`], so the program gets
/// the refusal, not a timeout of its own.
pub const HANDLER_WITHIN: Duration = Duration::from_secs(100);
/// The least time between two peer certificate requests passed on to the leader.
pub const PEER_CERTIFICATE_EVERY: Duration = Duration::from_secs(60);
/// The least time between two requests of the node's key (`node_csr`: a TPM signature each),
/// for the whole socket.
pub const NODE_CSR_EVERY: Duration = Duration::from_secs(60);
/// The wait after an error accepting a connection that may pass (no descriptor left, a
/// connection given up before it was accepted).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// What the agent does for each request. Its refusals are sent as they are (their detail is cut
/// to its bound): they must name no secret, and none passes here.
///
/// Cancel safety: a call can be dropped at any await, at [`HANDLER_WITHIN`] or when the server is
/// stopped, and the program may ask again. What a call does must therefore be crash-safe: a
/// write is whole or absent (a temporary file and a rename), and a call done again does no harm.
pub trait Handler: Send + Sync + 'static {
    /// What `node.json` says now; `None` when the node has not joined.
    fn hello(&self) -> impl Future<Output = Result<Option<Membership>, Refusal>> + Send;
    /// Relays a peer certificate request for member `id` (already checked to be the section's).
    fn peer_certificate(
        &self,
        id: u64,
        csr: Csr,
    ) -> impl Future<Output = Result<Chain, Refusal>> + Send;
    /// Relays a controller certificate request `csr`, with `peer_csr`, a request of the member
    /// key (the leader issues both in one call).
    fn controller_certificate(
        &self,
        csr: Csr,
        peer_csr: Csr,
    ) -> impl Future<Output = Result<Chain, Refusal>> + Send;
    /// The node's certificate request and current chain.
    fn node_csr(&self) -> impl Future<Output = Result<NodeCsr, Refusal>> + Send;
    /// The node's current chain.
    fn node_chain(&self) -> impl Future<Output = Result<Chain, Refusal>> + Send;
    /// Takes a certificate for the node under the agent's own rule.
    fn node_certificate(
        &self,
        chain: Chain,
    ) -> impl Future<Output = Result<Outcome, Refusal>> + Send;
    /// Keeps the program's report: its whole state, replacing the last one.
    fn report(&self, report: Report) -> impl Future<Output = Result<(), Refusal>> + Send;
}

/// Where and for whom the socket is made.
#[derive(Debug, Clone)]
pub struct Config {
    /// The socket's path ([`crate::SOCKET`] on a node). Its directory must exist and be the
    /// agent's alone.
    pub path: PathBuf,
    /// The socket's group: the controller user's.
    pub group: u32,
    /// The one user admitted: the controller user. Never 0.
    pub peer_uid: u32,
}

/// The socket, bound and ready to serve.
#[derive(Debug)]
pub struct Server {
    listener: UnixListener,
    peer_uid: u32,
}

fn io_other(msg: String) -> std::io::Error {
    std::io::Error::other(msg)
}

/// The directory `dir` is the agent's alone: not a symbolic link, a directory owned by the
/// effective user, writable by no group and no other user.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    let ok = m.file_type().is_dir()
        && m.uid() == rustix::process::geteuid().as_raw()
        && m.permissions().mode() & 0o022 == 0;
    ok.then_some(()).ok_or_else(|| {
        io_other(format!(
            "{}: not a directory of this user's alone (a link, another owner, or writable by others)",
            dir.display()
        ))
    })
}

/// The file at `path` is a socket as `torngatd.socket` makes it: of `owner` (the effective user),
/// of `group`, mode 0660.
fn made_socket(path: &Path, owner: u32, group: u32) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(path)?;
    let made = m.file_type().is_socket()
        && m.uid() == owner
        && m.gid() == group
        && m.permissions().mode() & 0o7777 == 0o660;
    made.then_some(()).ok_or_else(|| {
        io_other(format!(
            "{}: not a socket of this user, of the group given and mode 0660",
            path.display()
        ))
    })
}

/// A socket at `p` may be replaced if no one listens on it (a leftover of an earlier run);
/// anything else may not.
fn replaceable(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => match std::os::unix::net::UnixStream::connect(p) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(io_other(format!(
                "{}: a socket someone listens on: not replaced",
                p.display()
            ))),
            Err(e) => Err(e),
        },
        Ok(_) => Err(io_other(format!(
            "{}: there and not a socket: not replaced",
            p.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Takes the listening socket systemd passes as standard input (`StandardInput=socket` in
/// `torngatd.service`, the socket of `torngatd.socket`): `None`, and standard input left as it
/// is, when it is not a listening socket (the agent started by hand, over SSH, or in tests).
/// Standard input is `/dev/null` afterwards, so that no program the agent starts inherits the
/// socket; the descriptor returned is close-on-exec. Give it to [`Server::inherited`].
pub fn take_stdin_socket() -> std::io::Result<Option<OwnedFd>> {
    let stdin = std::io::stdin();
    if !rustix::net::sockopt::socket_acceptconn(stdin.as_fd()).unwrap_or(false) {
        return Ok(None);
    }
    let socket = stdin.as_fd().try_clone_to_owned()?;
    rustix::stdio::dup2_stdin(std::fs::File::open("/dev/null")?)?;
    Ok(Some(socket))
}

/// An error accepting a connection that may pass: logged, waited out, and accepting goes on.
fn transient(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.kind() == std::io::ErrorKind::Interrupted
        || [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM]
            .iter()
            .any(|n| e.raw_os_error() == Some(n.raw_os_error()))
}

impl Server {
    /// Makes the socket: checks its directory, binds it under a temporary name beside the path,
    /// sets mode 0660 and group `cfg.group`, then renames it to the path. Must be called within a
    /// tokio runtime.
    pub fn bind(cfg: &Config) -> std::io::Result<Self> {
        if cfg.peer_uid == 0 {
            return Err(io_other("the admitted user may not be root".into()));
        }
        let dir = cfg
            .path
            .parent()
            .ok_or_else(|| io_other(format!("{}: no directory", cfg.path.display())))?;
        private_dir(dir)?;
        let name = cfg
            .path
            .file_name()
            .ok_or_else(|| io_other(format!("{}: no file name", cfg.path.display())))?;
        let mut tmp_name = name.to_os_string();
        tmp_name.push(format!(".{}.new", std::process::id()));
        let tmp = cfg.path.with_file_name(tmp_name);
        replaceable(&cfg.path)?;
        replaceable(&tmp)?;
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let std_listener = std::os::unix::net::UnixListener::bind(&tmp)?;
        // Everything that can fail is done before the rename: nothing is left at the path but a
        // socket that serves.
        let made = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660))
            .and_then(|()| std::os::unix::fs::chown(&tmp, None, Some(cfg.group)))
            .and_then(|()| std_listener.set_nonblocking(true))
            .and_then(|()| UnixListener::from_std(std_listener))
            .and_then(|l| std::fs::rename(&tmp, &cfg.path).map(|()| l));
        match made {
            Ok(listener) => Ok(Self {
                listener,
                peer_uid: cfg.peer_uid,
            }),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// Takes the socket systemd made (`torngatd.socket` on a node: the agent has no
    /// `CAP_CHOWN` to give one its group) and passed as `listener` ([`take_stdin_socket`]), after
    /// the checks [`Server::bind`] makes true by itself: a listening stream socket bound at
    /// `cfg.path`, which is a socket of the effective user, of group `cfg.group` and mode 0660, in
    /// a directory of that user's alone. Must be called within a tokio runtime.
    pub fn inherited(listener: OwnedFd, cfg: &Config) -> std::io::Result<Self> {
        use rustix::net::{SocketType, sockopt};
        if cfg.peer_uid == 0 {
            return Err(io_other("the admitted user may not be root".into()));
        }
        let at = cfg.path.display();
        let listening = sockopt::socket_type(&listener).is_ok_and(|t| t == SocketType::STREAM)
            && sockopt::socket_acceptconn(&listener).unwrap_or(false);
        let std_listener = std::os::unix::net::UnixListener::from(listener);
        let bound = std_listener
            .local_addr()
            .is_ok_and(|a| a.as_pathname() == Some(cfg.path.as_path()));
        if !listening || !bound {
            return Err(io_other(format!(
                "{at}: the socket passed is not a listening stream socket bound there"
            )));
        }
        let dir = cfg
            .path
            .parent()
            .ok_or_else(|| io_other(format!("{at}: no directory")))?;
        private_dir(dir)?;
        made_socket(&cfg.path, rustix::process::geteuid().as_raw(), cfg.group)?;
        std_listener.set_nonblocking(true)?;
        Ok(Self {
            listener: UnixListener::from_std(std_listener)?,
            peer_uid: cfg.peer_uid,
        })
    }

    /// Serves connections with `handler` until `stop` completes (then every connection is
    /// closed and it returns `Ok`) or accepting fails for good. Errors that may pass are logged
    /// and waited out.
    pub async fn serve<H: Handler>(
        self,
        handler: Arc<H>,
        stop: impl Future<Output = ()>,
    ) -> std::io::Result<()> {
        let shared = Arc::new(Shared {
            handler,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            last_peer_certificate: Mutex::new(None),
            last_node_csr: Mutex::new(None),
        });
        // Dropped on return: every connection still served is closed.
        let mut connections = JoinSet::new();
        tokio::pin!(stop);
        loop {
            while connections.try_join_next().is_some() {}
            let accepted = tokio::select! {
                () = &mut stop => return Ok(()),
                a = self.listener.accept() => a,
            };
            let stream = match accepted {
                Ok((s, _)) => s,
                Err(e) if transient(&e) => {
                    tracing::warn!(error = %e, "local socket: accepting failed: tried again");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let cred = match stream.peer_cred() {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "local socket: peer credentials unreadable: closed");
                    continue;
                }
            };
            if cred.uid() != self.peer_uid {
                tracing::warn!(uid = cred.uid(), pid = ?cred.pid(),
                    "local socket: a connection of another user refused");
                continue;
            }
            let Ok(slot) = shared.slots.clone().try_acquire_owned() else {
                tracing::warn!(pid = ?cred.pid(), "local socket: too many connections: closed");
                continue;
            };
            let shared = shared.clone();
            connections.spawn(async move {
                if let Err(e) = connection(stream, &shared).await {
                    tracing::info!(error = %e, "local socket: connection ended");
                }
                drop(slot);
            });
        }
    }
}

struct Shared<H> {
    handler: Arc<H>,
    slots: Arc<Semaphore>,
    last_peer_certificate: Mutex<Option<Instant>>,
    last_node_csr: Mutex<Option<Instant>>,
}

#[derive(Debug, thiserror::Error)]
enum ConnError {
    #[error("{0}")]
    Frame(#[from] FrameError),
    #[error("timed out")]
    Timeout,
    #[error("refused: {0:?}")]
    Closed(Code),
}

impl From<tokio::time::error::Elapsed> for ConnError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}

async fn send(stream: &mut UnixStream, a: &Answer) -> Result<(), ConnError> {
    let (kind, body) = a.encode();
    timeout(FRAME_WITHIN, write_frame(stream, kind, &body)).await??;
    Ok(())
}

async fn connection<H: Handler>(
    mut stream: UnixStream,
    shared: &Shared<H>,
) -> Result<(), ConnError> {
    let mut said_hello = false;
    loop {
        let wait = if said_hello {
            IDLE_WITHIN
        } else {
            HELLO_WITHIN
        };
        let Some(kind) = timeout(wait, read_kind(&mut stream)).await?? else {
            return Ok(());
        };
        let body = timeout(FRAME_WITHIN, read_body(&mut stream)).await??;
        let answer = match Request::decode(kind, &body) {
            Err(e) => Answer::Refused(Refusal::new(Code::Malformed, e.to_string())),
            Ok(r) => answer(r, &mut said_hello, shared).await,
        };
        send(&mut stream, &answer).await?;
        if let Answer::Refused(r) = &answer
            && r.closes()
        {
            return Err(ConnError::Closed(r.code));
        }
    }
}

/// The answer to a request; `said_hello` is whether this connection said `hello` before.
async fn answer<H: Handler>(r: Request, said_hello: &mut bool, shared: &Shared<H>) -> Answer {
    let h = &shared.handler;
    let done = async {
        match r {
            Request::Hello(hello) if hello.protocol != crate::PROTOCOL => {
                tracing::warn!(protocol = hello.protocol, release = %hello.release,
                    "local socket: a hello of another protocol refused");
                Err(Refusal::new(
                    Code::Protocol,
                    format!("this agent speaks protocol {}", crate::PROTOCOL),
                ))
            }
            Request::Hello(hello) => {
                if !*said_hello {
                    tracing::info!(release = %hello.release, "local socket: the controller program said hello");
                }
                *said_hello = true;
                h.hello().await.map(Answer::Hello)
            }
            _ if !*said_hello => Err(Refusal::new(Code::HelloFirst, "hello first")),
            Request::PeerCertificate(p) => relay_peer_certificate(p.id, p.csr, shared)
                .await
                .map(|chain| Answer::PeerCertificate(Issued { chain })),
            Request::ControllerCertificate(c) => h
                .controller_certificate(c.csr, c.peer_csr)
                .await
                .map(|chain| Answer::ControllerCertificate(Issued { chain })),
            Request::NodeCsr => {
                let mut last = shared.last_node_csr.lock().await;
                if last.is_some_and(|t| t.elapsed() < NODE_CSR_EVERY) {
                    Err(Refusal::new(
                        Code::TooSoon,
                        "one request of the node's key a minute",
                    ))
                } else {
                    *last = Some(Instant::now());
                    drop(last);
                    h.node_csr().await.map(Answer::NodeCsr)
                }
            }
            Request::NodeChain => h
                .node_chain()
                .await
                .map(|chain| Answer::NodeChain(Issued { chain })),
            Request::NodeCertificate(n) => h
                .node_certificate(n.chain)
                .await
                .map(Answer::NodeCertificate),
            Request::Report(r) => h.report(r).await.map(|()| Answer::Report),
        }
    };
    let done = timeout(HANDLER_WITHIN, done).await.unwrap_or_else(|_| {
        Err(Refusal::new(
            Code::Unavailable,
            "the agent did not answer in time",
        ))
    });
    // A refusal of the handler's own is cut to its bound too.
    done.unwrap_or_else(|r| Answer::Refused(Refusal::new(r.code, r.detail)))
}

/// A peer certificate request goes on only for the member section's id, while the membership has
/// not ended, one at a time for the whole socket, and within [`PEER_CERTIFICATE_EVERY`] of a
/// relay that was answered with a certificate only once that time passed: a relay that failed
/// (no leader, a refusal) does not use up the minute, so that the program can ask again sooner.
async fn relay_peer_certificate<H: Handler>(
    id: u64,
    csr: Csr,
    shared: &Shared<H>,
) -> Result<Chain, Refusal> {
    let current = shared.handler.hello().await?;
    let ours = current
        .as_ref()
        .filter(|m| !m.end)
        .and_then(|m| m.member.as_ref())
        .is_some_and(|m| m.id == id);
    if !ours {
        return Err(Refusal::new(
            Code::NotMember,
            format!("member {id} is not this node's current membership"),
        ));
    }
    // Held over the relay: one at a time.
    let mut last = shared.last_peer_certificate.lock().await;
    if last.is_some_and(|t| t.elapsed() < PEER_CERTIFICATE_EVERY) {
        return Err(Refusal::new(Code::TooSoon, "one peer certificate a minute"));
    }
    let chain = shared.handler.peer_certificate(id, csr).await?;
    *last = Some(Instant::now());
    Ok(chain)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::made_socket;
    use std::os::unix::fs::PermissionsExt;

    /// The socket passed must be the effective user's: one of another owner, as `torngatd.socket`
    /// makes it otherwise, is refused.
    #[test]
    fn a_socket_of_another_owner_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let (me, gid) = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        made_socket(&path, me, gid).unwrap();
        assert!(made_socket(&path, me.wrapping_add(1), gid).is_err());
    }
}

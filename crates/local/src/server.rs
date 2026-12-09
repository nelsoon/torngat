//! The agent's side: the socket, who may connect, and the rules every answer follows.
//!
//! - The socket is made under a temporary name, given its mode (0660) and group, then renamed
//!   into place: it is never reachable at its path with another mode. A file at the path that is
//!   not a socket is refused, not replaced.
//! - Each connection's peer is read from the kernel (`SO_PEERCRED`, through tokio's
//!   `UnixStream::peer_cred`) before anything is read from it: any user but the one given is
//!   closed at once. The mode is the first refusal, this the second.
//! - At most [`MAX_CONNECTIONS`] at a time. `hello` begun within [`HELLO_WITHIN`]; once a frame
//!   begins, the rest of it within [`FRAME_WITHIN`]; an answer written within [`FRAME_WITHIN`].
//! - `hello` first, with [`crate::PROTOCOL`]; a peer certificate only for the member section's
//!   id, and one a minute for the whole socket.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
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
/// The least time between two peer certificate requests passed on to the leader.
pub const PEER_CERTIFICATE_EVERY: Duration = Duration::from_secs(60);

/// What the agent does for each request. Its refusals are sent as they are (their detail is cut
/// to its bound): they must name no secret, and none passes here.
pub trait Handler: Send + Sync + 'static {
    /// What `node.json` says now; `None` when the node has not joined.
    fn hello(&self) -> impl Future<Output = Result<Option<Membership>, Refusal>> + Send;
    /// Relays a peer certificate request for member `id` (already checked to be the section's).
    fn peer_certificate(
        &self,
        id: u64,
        csr: Csr,
    ) -> impl Future<Output = Result<Chain, Refusal>> + Send;
    /// Relays a controller certificate request.
    fn controller_certificate(
        &self,
        csr: Csr,
    ) -> impl Future<Output = Result<Chain, Refusal>> + Send;
    /// The node's certificate request and current chain.
    fn node_csr(&self) -> impl Future<Output = Result<NodeCsr, Refusal>> + Send;
    /// Takes a certificate for the node under the agent's own rule.
    fn node_certificate(
        &self,
        chain: Chain,
    ) -> impl Future<Output = Result<Outcome, Refusal>> + Send;
    /// Keeps the program's report.
    fn report(&self, report: Report) -> impl Future<Output = Result<(), Refusal>> + Send;
}

/// Where and for whom the socket is made.
#[derive(Debug, Clone)]
pub struct Config {
    /// The socket's path ([`crate::SOCKET`] on a node). Its directory must exist.
    pub path: PathBuf,
    /// The socket's group: the controller user's.
    pub group: u32,
    /// The one user admitted: the controller user.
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

/// A socket at `p` may be replaced (a leftover of an earlier run); anything else may not.
fn replaceable(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => Ok(()),
        Ok(_) => Err(io_other(format!(
            "{}: there and not a socket: not replaced",
            p.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Server {
    /// Makes the socket: bound under a temporary name beside the path, mode 0660, group
    /// `cfg.group`, then renamed to the path. Must be called within a tokio runtime.
    pub fn bind(cfg: &Config) -> std::io::Result<Self> {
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
        let made = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660))
            .and_then(|()| std::os::unix::fs::chown(&tmp, None, Some(cfg.group)))
            .and_then(|()| std::fs::rename(&tmp, &cfg.path));
        if let Err(e) = made {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std_listener.set_nonblocking(true)?;
        Ok(Self {
            listener: UnixListener::from_std(std_listener)?,
            peer_uid: cfg.peer_uid,
        })
    }

    /// Serves connections with `handler` until accepting fails.
    pub async fn serve<H: Handler>(self, handler: Arc<H>) -> std::io::Result<()> {
        let shared = Arc::new(Shared {
            handler,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            last_peer_certificate: Mutex::new(None),
        });
        loop {
            let (stream, _) = self.listener.accept().await?;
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
            tokio::spawn(async move {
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
        let kind = if said_hello {
            read_kind(&mut stream).await?
        } else {
            timeout(HELLO_WITHIN, read_kind(&mut stream)).await??
        };
        let Some(kind) = kind else {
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
    let done = match r {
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
        Request::PeerCertificate(p) => match peer_certificate_allowed(p.id, shared).await {
            Ok(()) => h
                .peer_certificate(p.id, p.csr)
                .await
                .map(|chain| Answer::PeerCertificate(Issued { chain })),
            Err(r) => Err(r),
        },
        Request::ControllerCertificate(c) => h
            .controller_certificate(c.csr)
            .await
            .map(|chain| Answer::ControllerCertificate(Issued { chain })),
        Request::NodeCsr => h.node_csr().await.map(Answer::NodeCsr),
        Request::NodeCertificate(n) => h
            .node_certificate(n.chain)
            .await
            .map(Answer::NodeCertificate),
        Request::Report(r) => h.report(r).await.map(|()| Answer::Report),
    };
    // A refusal of the handler's own is cut to its bound too.
    done.unwrap_or_else(|r| Answer::Refused(Refusal::new(r.code, r.detail)))
}

/// A peer certificate request goes on only for the member section's id, while the membership has
/// not ended, and at most once each [`PEER_CERTIFICATE_EVERY`] for the whole socket.
async fn peer_certificate_allowed<H: Handler>(id: u64, shared: &Shared<H>) -> Result<(), Refusal> {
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
    let mut last = shared.last_peer_certificate.lock().await;
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < PEER_CERTIFICATE_EVERY) {
        return Err(Refusal::new(
            Code::TooSoon,
            "one peer certificate request a minute",
        ));
    }
    *last = Some(now);
    Ok(())
}

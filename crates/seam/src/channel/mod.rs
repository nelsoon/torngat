//! The local channel between a program that serves the API and the node-facing one (#571 AS-4;
//! `console.proto`), over two Unix sockets bound as the seam's are ([`crate::server::Socket`]).
//! Each program serves its own socket and asks on the other's. The API's form that asks for consoles
//! here is `torngat_apiserver::Consoles::by_channel`.
//!
//! - **Consoles** ([`consoles`]): the node-facing program serves them, on [`CONSOLE_SOCKET`], to
//!   an API program, each on a socket of its own. The server is told an instance's names and nothing of its node: what
//!   it serves ([`consoles::Consoles`]) reads the records itself. A session ends on both sides when
//!   either ends it, stops or is gone.
//! - **The instances on a node** ([`on_nodes`]): the node-facing program tells the operators' program
//!   what its node index holds, on that program's socket of the consoles.
//! - **Finished uploads** ([`uploads`]): an API program serves its own, on [`UPLOADS_SOCKET`], to
//!   the node-facing one, whose reader goes on at its offset after a break and never gives a part
//!   of a file as the whole.
//!
//! Both sides check the other: the server admits one user, by the kernel's credentials
//! (`Socket::admit`); the client connects only to a socket of the user it was told, of the
//! seam's mode, and checks who answers ([`Config`]).
//!
//! No call holds up another: every wait has a time, every queue and number a bound, and a
//! connection's flow-control window is as large as those of all its calls together, so that one
//! nobody reads does not stop the others.

pub mod consoles;
pub mod on_nodes;
pub mod uploads;

#[cfg(test)]
mod tests;

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tonic::Status;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use torngat_proto::console::{CONSOLE_PROTOCOL, CONSOLE_PROTOCOL_HEADER, CONSOLE_RELEASE_HEADER};
use torngat_proto::http2::{KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT};

use crate::local::{Names, warns};
use crate::server::SOCKET_MODE;

/// The consoles' socket in its directory (the node-facing program's, of the group of the program it is
/// for).
pub const CONSOLE_SOCKET: &str = "console.sock";

/// The finished uploads' socket in its directory (an API program's, of the node-facing group).
pub const UPLOADS_SOCKET: &str = "uploads.sock";

/// What a call names, and how its server says what it speaks.
const NAMES: Names = Names {
    protocol: CONSOLE_PROTOCOL,
    protocol_header: CONSOLE_PROTOCOL_HEADER,
    release_header: CONSOLE_RELEASE_HEADER,
    server: "channel",
};

/// Where a server of the channel is, and the user it must run as.
#[derive(Debug, Clone)]
pub struct Config {
    pub path: PathBuf,
    /// The user the socket belongs to and its server runs as.
    pub server_uid: u32,
}

/// The connection to a server: made at the first call and again after a break.
type Connection = InterceptedService<Channel, Names>;

/// The connection to the server of `config`, whose calls (at most `calls` at once) have a window
/// of `window` bytes each; and whether what was last there was not that server. Must be called
/// within a tokio runtime.
fn connection(config: &Config, window: u32, calls: u32) -> (Connection, Arc<AtomicBool>) {
    let config = Arc::new(config.clone());
    let wrong = Arc::new(AtomicBool::new(false));
    let warned = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let seen = wrong.clone();
    let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let (config, wrong, warned) = (config.clone(), seen.clone(), warned.clone());
        async move {
            let uid = config.server_uid;
            let stream = dial(&config.path, uid, uid).await?;
            wrong.store(stream.is_none(), Ordering::Release);
            stream.map(TokioIo::new).ok_or_else(|| {
                if warns(&warned) {
                    tracing::error!(
                        socket = %config.path.display(),
                        "a local socket is not the expected program's: not used"
                    );
                }
                std::io::Error::other("not the expected program's socket")
            })
        }
    });
    // The URI is not used: the connector dials the socket.
    let channel = Endpoint::from_static("http://channel.invalid")
        .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(window)
        .initial_connection_window_size(window * calls)
        .connect_with_connector_lazy(connector);
    (InterceptedService::new(channel, NAMES), wrong)
}

/// A connection to the socket at `path`; `None` if the file there is not a socket of the user
/// `owner` and of the seam's mode, or one that another user than `server` answers at.
async fn dial(path: &Path, owner: u32, server: u32) -> std::io::Result<Option<UnixStream>> {
    if !expected(path, owner)? {
        return Ok(None);
    }
    let stream = UnixStream::connect(path).await?;
    let server = stream.peer_cred()?.uid() == server;
    Ok(server.then_some(stream))
}

/// Whether what is at `path` is a socket, not a link, of the user `uid` and the seam's mode.
fn expected(path: &Path, uid: u32) -> std::io::Result<bool> {
    let m = std::fs::symlink_metadata(path)?;
    Ok(m.file_type().is_socket() && m.uid() == uid && m.mode() & 0o7777 == SOCKET_MODE)
}

/// Sends `item`; whether it was taken within `within`.
async fn taken<T>(tx: &mpsc::Sender<T>, item: T, within: Duration) -> bool {
    matches!(
        tokio::time::timeout(within, tx.send(item)).await,
        Ok(Ok(()))
    )
}

/// What a call ends with when its server stops.
fn stopping() -> Status {
    Status::unavailable("the server stops")
}

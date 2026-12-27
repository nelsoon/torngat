//! The program of the web interface's pages (#558, S3b): `torngatd web`, run by `torngat-web.service`
//! as the user `torngat-web`, never as root. It gives browsers the files of the sign-in's pages and of
//! the application's, each under its own name, and nothing else: it reaches no store, no socket and no
//! other program, calls nobody, and knows nothing of a person. Every controller runs it, one that does
//! not lead too.
//!
//! What it gives is fixed at its start ([`files`]): no path of a request reaches the file system. Its
//! certificate is the operator's ([`crate::sites`]), good for the names of the pages and not for the
//! API's: until it has one it opens no port, and looks again every minute.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use rustix::net::sockopt;
use tokio::task::JoinSet;
use torngat_apiserver::serve_pages_until;
use torngat_controller::tls::{self, API_BACKLOG, Clients};
use torngat_controller::{STOP_GRACE, Stop};

use crate::Res;
use crate::serve::{Running, live};
use crate::sites::{Certificate, Names};

mod files;
use files::Files;

/// Where the pages are in the platform extension.
pub(crate) const PAGES: &str = "/usr/share/torngat/web";

/// The user of its unit.
const USER: &str = "torngat-web";

/// How often it asks for its certificate, whose files are read once a minute.
const LOOK: Duration = Duration::from_secs(1);

/// The kernel's buffers of one connection, in bytes, which it doubles for its own part. They count for
/// the unit's memory limit, and grow to megabytes for a client that asks for a large file and does not
/// read it. So a page of 400 KB takes some ten ways to a browser and back.
const SENT: usize = 32 * 1024;
const RECEIVED: usize = 16 * 1024;

/// `torngatd web`'s arguments.
pub(crate) struct Args {
    pub listen: SocketAddr,
    /// What the operator gives for browsers ([`crate::sites`]).
    pub sites: PathBuf,
    /// The built pages ([`files`]).
    pub pages: PathBuf,
}

/// `torngatd web`.
pub(crate) async fn web(a: Args) -> Res<()> {
    crate::program::not_dumpable("web")?;
    crate::program::never_root(rustix::process::geteuid(), "web", USER)?;
    live(start(a), "the web program").await
}

/// Opens the port once there is a certificate for it.
async fn start(a: Args) -> Res<Running> {
    let names = Names::read(&a.sites)?.ok_or_else(|| {
        let file = a.sites.join("names");
        format!("{}: not there, so no web interface", file.display())
    })?;
    let files = Files::read(&a.pages, &names)?;
    let mut certificate = Certificate::of_the_pages(&a.sites, &names);
    let slot = loop {
        if let Some(slot) = certificate.look() {
            break slot;
        }
        tokio::time::sleep(LOOK).await;
    };
    let at = a.listen;
    let port = tls::listen(at, API_BACKLOG).map_err(|e| format!("the pages on {at}: {e}"))?;
    // Its connections have them from it.
    sockopt::set_socket_send_buffer_size(&port, SENT)?;
    sockopt::set_socket_recv_buffer_size(&port, RECEIVED)?;
    let (stop, stopped) = Stop::new();
    let conns = tls::api_incoming_of(Clients::Browsers, port, slot, stopped.clone())?;
    let mut listeners = JoinSet::new();
    listeners.spawn(async move {
        let over = stopped.clone().handshakes_over();
        let served = serve_pages_until(conns, files.router(), over, STOP_GRACE);
        let ended = stopped.bound(served).await;
        format!("the pages on {at} are no longer served: {ended:?}")
    });
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::time::sleep(LOOK).await;
            certificate.look();
        }
    });
    tracing::info!(%at, "torngatd web: serving the pages");
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

#[cfg(test)]
mod tests;

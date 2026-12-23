//! The customers' program (#571): `torngatd tenant`, run by `torngat-controller-tenant.service` as
//! the user `torngat-tenant`, never as root. The customers' API moves into it, so that what reads
//! customers' requests holds no link to a node, no operation of an administrator and no key but its
//! own server's.
//!
//! **It serves no customer yet**: the serving program still has the customers' listeners, consoles
//! and uploads. What is here is the program around them: its user, its directory, its socket at the
//! controller program ([`Caller::Tenant`], under the customers' lists), its wipe
//! ([`crate::serve_wipe::wipe_tenant`]), its limits; and what it serves the serving program, its
//! finished uploads ([`torngat_seam::channel::uploads`], none yet), on a socket it binds itself
//! ([`bind_uploads`]), with their clean-up.
//!
//! It lives as long as one run of its controller program, as the scheduling program does: until
//! that one answered its first `Describe` it opens nothing else, and it waits for good on a member
//! without the controller's services, and on a node whose base image has not its user's socket. It
//! ends, with a failure its unit starts again, on a fault of its client and when its uploads'
//! socket is no longer served.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use torngat_controller::Stop;
use torngat_controller::uploads::{UPLOADS_EVERY, run_for_projects};
use torngat_members::leader::Current;
use torngat_seam::channel::uploads::Server;
use torngat_seam::client::Client;
use torngat_seam::{Caller, Seam};

use crate::Res;
use crate::seam_sockets::{Reach, TENANT, TENANT_USER, bind_uploads, fault};

/// Its state directory on a node.
pub(crate) const DATA: &str = "/var/lib/torngat-controller-tenant";

/// The refusal of a second program (or its wipe) on a directory held.
pub(crate) const BUSY: &str = "a customers' program is running on this state directory (stop it \
                    first: `systemctl stop torngat-controller-tenant`)";

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// How long its stop may take before it ends anyway: the uploads' server gives its connections a
/// second. Within its unit's `TimeoutStopSec=`.
const STOP_LIMIT: Duration = Duration::from_secs(5);

/// `torngatd tenant`'s arguments.
pub(crate) struct Args {
    /// Its state directory.
    pub data: PathBuf,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Child form: the directory its controller program binds its sockets in (`--seam-dir`), run
    /// by its own user. `None`: a node.
    pub seam_dir: Option<PathBuf>,
}

/// Makes the process not dumpable, then refuses root, as the other programs do.
fn refuse_root() -> Res<()> {
    crate::program::not_dumpable("customers'")?;
    crate::program::never_root(rustix::process::geteuid(), "customers'", TENANT_USER)
}

/// `torngatd tenant`.
pub(crate) async fn tenant(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by itself in the child form.
    crate::private_dir(&a.data)?;
    let _running = crate::hold(&a.data, BUSY)?;
    let stopped = crate::stop_signal();
    tokio::pin!(stopped);
    let ending = || {
        tracing::info!("shutting down");
        Ok(())
    };
    let client = tokio::select! {
        client = connected(&a) => match client {
            Ok(client) => client,
            Err(e) => ended(Err(e)),
        },
        () = &mut stopped => crate::exit_now(ending()),
    };
    let (stop, told) = Stop::new();
    let run = run(&a, client, told);
    tokio::pin!(run);
    let why = tokio::select! {
        why = &mut run => why,
        () = stopped => {
            let result = ending();
            let _ = stop.send(true);
            let _ = tokio::time::timeout(STOP_LIMIT, run).await;
            crate::exit_now(result)
        }
    };
    ended(why)
}

/// Ends the program with a failure, for its unit to start it again: `why`.
fn ended(why: Res<String>) -> ! {
    let why = why.unwrap_or_else(|e| e.to_string());
    tracing::error!(error = %why, "the customers' program ends (its unit starts it again)");
    crate::exit_now(Err(why.into()))
}

/// Its client, once its controller program answered.
async fn connected(a: &Args) -> Res<Client> {
    let reach = Reach::of(a.seam_dir.clone())?;
    reach.connect(TENANT, Caller::Tenant, WAIT_SAID_EVERY).await
}

/// Runs for as long as its controller program's run, or until `stop`: why it ended.
async fn run(a: &Args, client: Client, stop: Stop) -> Res<String> {
    let uploads = crate::serve::uploads(&a.data).await?;
    let seam = Seam::connected(client.clone());
    let current = Current::new(client.clone());
    current.read_from(Arc::new(client.clone()));
    let socket = bind_uploads(a.seam_dir.as_deref())?;
    let served = Server::new(uploads.clone()).serve(socket, stop.requested());
    tracing::info!("torngatd customers' program: connected (the serving program serves customers)");
    Ok(tokio::select! {
        why = fault(client) => why,
        r = served => format!("the uploads' socket stopped: {r:?}"),
        () = run_for_projects(seam, current, uploads, UPLOADS_EVERY) => "upload clean-up stopped".into(),
    })
}

#[cfg(test)]
mod tests;

//! The customers' program (#571): `torngatd tenant`, run by `torngat-controller-tenant.service` as
//! the user `torngat-tenant`, never as root. The customers' API moves into it, so that what reads
//! customers' requests holds no link to a node, no operation of an administrator and no key but its
//! own server's.
//!
//! **It serves nothing yet**: the serving program still has the customers' listeners, consoles and
//! uploads. What is here is the program around them: its user, its directory, its socket at the
//! controller program ([`Caller::Tenant`], under the customers' lists), its wipe
//! ([`crate::serve_wipe::wipe_tenant`]) and its limits.
//!
//! It lives as long as one run of its controller program, as the scheduling program does: until
//! that one answered its first `Describe` it opens nothing else, and it waits for good on a member
//! without the controller's services, and on a node whose base image has not its user's socket. It
//! ends, with a failure its unit starts again, on a fault of its client.

use std::path::PathBuf;
use std::time::Duration;

use torngat_seam::Caller;

use crate::Res;
use crate::seam_sockets::{Reach, TENANT, TENANT_USER, fault};

/// Its state directory on a node.
pub(crate) const DATA: &str = "/var/lib/torngat-controller-tenant";

/// The refusal of a second program (or its wipe) on a directory held.
pub(crate) const BUSY: &str = "a customers' program is running on this state directory (stop it \
                    first: `systemctl stop torngat-controller-tenant`)";

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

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
    let why = tokio::select! {
        why = run(a.seam_dir) => why,
        () = crate::stop_signal() => {
            tracing::info!("shutting down");
            crate::exit_now(Ok(()))
        }
    };
    let why = why.unwrap_or_else(|e| e.to_string());
    tracing::error!(error = %why, "the customers' program ends (its unit starts it again)");
    crate::exit_now(Err(why.into()))
}

/// Waits for its controller program, then runs for as long as that program's run: why it ended.
async fn run(seam_dir: Option<PathBuf>) -> Res<String> {
    let reach = Reach::of(seam_dir)?;
    let client = reach
        .connect(TENANT, Caller::Tenant, WAIT_SAID_EVERY)
        .await?;
    tracing::info!("torngatd customers' program: connected (the serving program serves customers)");
    Ok(fault(client).await)
}

#[cfg(test)]
mod tests;

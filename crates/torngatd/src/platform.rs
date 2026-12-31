//! The operators' program (#571): `torngatd platform`, run by `torngat-controller-platform.service`
//! as the user `torngat-platform`, never as root. It is to be the operators' API: what does an administrator's operations holds no link to a node and no volume key, and
//! what nodes reach does none of them.
//!
//! It serves nothing yet: the operators' listeners are the serving program's ([`crate::serve`]). It
//! holds its directory and is connected to its controller program, as its own caller
//! ([`Caller::Platform`], under the operators' lists); on a member without the controller's services
//! nobody answers it yet, and it waits. Its wipe is
//! [`crate::serve_wipe::wipe_platform`].
//!
//! It lives as long as one run of its controller program, as the serving program does: until that
//! one answered its first `Describe` it opens nothing but its directory's lock. It ends, with a
//! failure its unit starts again, on a fault of its client.

use std::path::PathBuf;
use std::time::Duration;

use tokio::task::JoinSet;
use torngat_controller::Stop;
use torngat_seam::Caller;

use crate::Res;
use crate::seam_sockets::{PLATFORM, PLATFORM_USER, Reach, fault};
use crate::serve::{Running, live};

/// Its state directory on a node.
pub(crate) const DATA: &str = "/var/lib/torngat-controller-platform";

/// The refusal of a second program (or its wipe) on a directory held.
pub(crate) const BUSY: &str = "an operators' program is running on this state directory (stop it \
                    first: `systemctl stop torngat-controller-platform`)";

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// `torngatd platform`'s arguments.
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
    crate::program::not_dumpable("operators'")?;
    crate::program::never_root(rustix::process::geteuid(), "operators'", PLATFORM_USER)
}

/// `torngatd platform`.
pub(crate) async fn platform(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by itself in the child form.
    crate::private_dir(&a.data)?;
    let _running = crate::hold(&a.data, BUSY)?;
    live(start(a), "the operators' program").await
}

/// Waits for its controller program, then lives as long as its run.
pub(crate) async fn start(a: Args) -> Res<Running> {
    let client = Reach::of(a.seam_dir)?
        .connect(PLATFORM, Caller::Platform, WAIT_SAID_EVERY)
        .await?;
    tracing::info!(mode = ?client.mode(), "torngatd operators' program: connected");
    let mut tasks = JoinSet::new();
    tasks.spawn(fault(client));
    Ok(Running {
        listeners: JoinSet::new(),
        tasks,
        stop: Stop::new().0,
    })
}

#[cfg(test)]
mod tests;

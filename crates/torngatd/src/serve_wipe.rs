//! `torngatd serve-wipe` (#144 S2-6f): empties the serving program's directory once a membership
//! ended: `tls/` (the API's key and the control and join endpoints', with their certificates) and
//! `uploads/` (image uploads: owner's decision Q523 a). Run by
//! `torngat-controller-serve-wipe.service` as the serving program's user.
//!
//! It decides nothing: whether the membership ended is the controller's wipe's to say
//! ([`crate::program::wipe`]), and this one runs only after that one exited 0. The agent starts
//! them in that order ([`crate::agent_side::Supervisor::wipe`]), `member reset` starts this one
//! once its controller half wiped ([`crate::offline::Launch::empty_serving`]), and its unit
//! refuses to run while the controller program's member directory, the last thing the controller's
//! wipe removes, is there.
//!
//! Cut anywhere, it is finished by the next run: what is left is removed, and the directory is
//! synced again whether or not anything was left.

use std::path::{Path, PathBuf};

use crate::Res;
use crate::seam_sockets::SERVING_USER;
use crate::serve::{BUSY, TLS_DIR, UPLOADS_DIR};

/// `torngatd serve-wipe` on the serving program's directory `data`. Refused as busy
/// ([`crate::EXIT_BUSY`]) while a serving program holds it.
pub(crate) fn wipe(data: &Path) -> Res<()> {
    // As the serving program does, first of all.
    crate::program::not_dumpable("serving")?;
    crate::program::never_root(rustix::process::geteuid(), "serving", SERVING_USER)?;
    crate::private_dir(data)?;
    let _held = crate::hold(data, BUSY)?;
    empty(data, || std::fs::File::open(data)?.sync_all())
}

/// The two parts of the serving program's directory `data`, the keys first.
fn parts(data: &Path) -> [PathBuf; 2] {
    [TLS_DIR, UPLOADS_DIR].map(|d| data.join(d))
}

/// Those of [`parts`] that a membership left there.
pub(crate) fn left(data: &Path) -> Vec<PathBuf> {
    let mut left = Vec::from(parts(data));
    left.retain(|p| crate::may_exist(p));
    left
}

/// Removes [`parts`], with `sync` (of `data`) after each, so that a wipe that exited 0 does not
/// give a key back after a power cut. A symbolic link is removed, never followed (`remove_dir_all`
/// follows none, at any depth).
fn empty(data: &Path, mut sync: impl FnMut() -> std::io::Result<()>) -> Res<()> {
    for p in parts(data) {
        let removed = p.symlink_metadata().and_then(|m| {
            if m.is_dir() {
                std::fs::remove_dir_all(&p)
            } else {
                std::fs::remove_file(&p)
            }
        });
        match removed {
            Ok(()) => tracing::warn!(path = %p.display(), "removed (no longer a member)"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", p.display()).into()),
        }
        sync().map_err(|e| format!("{}: {e}", data.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

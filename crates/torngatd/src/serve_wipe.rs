//! `torngatd serve-wipe` (#144 S2-6f): empties the serving program's directory once a membership
//! ended: `tls/` (the control and join endpoints' key and certificate) and, where a version before #571
//! left it, `uploads/` (image uploads: owner's decision Q523 a). Run by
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
//!
//! And `torngatd platform-wipe` and `tenant-wipe` (#571), the same of the operators' and of the
//! customers' program's directory ([`crate::platform`], [`crate::tenant`]), which keep the same two
//! parts: run after it, in that order, in the same places and on the same terms, by
//! `torngat-controller-platform-wipe.service` and `-tenant-wipe.service` as those programs' users.

use std::path::{Path, PathBuf};

use crate::Res;
use crate::api_program::UPLOADS_DIR;
use crate::seam_sockets::{PLATFORM_USER, SERVING_USER, TENANT_USER};
use crate::serve::{BUSY, TLS_DIR};

/// `torngatd serve-wipe` on the serving program's directory `data`. Refused as busy
/// ([`crate::EXIT_BUSY`]) while a serving program holds it.
pub(crate) fn wipe(data: &Path) -> Res<()> {
    // As the serving program does, first of all.
    crate::program::not_dumpable("serving")?;
    crate::program::never_root(rustix::process::geteuid(), "serving", SERVING_USER)?;
    empty_held(data, BUSY)
}

/// `torngatd platform-wipe` on the operators' program's directory `data`, as [`wipe`].
pub(crate) fn wipe_platform(data: &Path) -> Res<()> {
    crate::program::not_dumpable("operators'")?;
    crate::program::never_root(rustix::process::geteuid(), "operators'", PLATFORM_USER)?;
    empty_held(data, crate::platform::BUSY)
}

/// `torngatd tenant-wipe` on the customers' program's directory `data`, as [`wipe`].
pub(crate) fn wipe_tenant(data: &Path) -> Res<()> {
    crate::program::not_dumpable("customers'")?;
    crate::program::never_root(rustix::process::geteuid(), "customers'", TENANT_USER)?;
    empty_held(data, crate::tenant::BUSY)
}

/// Empties `data` while no program holds it, or refuses with `busy`.
fn empty_held(data: &Path, busy: &'static str) -> Res<()> {
    crate::private_dir(data)?;
    let _held = crate::hold(data, busy)?;
    empty(data, || std::fs::File::open(data)?.sync_all())
}

/// The two parts of a program's directory `data`, the keys first.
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
/// give a key back after a power cut. No link is followed ([`crate::member::remove_tree`]).
fn empty(data: &Path, mut sync: impl FnMut() -> std::io::Result<()>) -> Res<()> {
    for p in parts(data) {
        crate::member::remove_tree(&p, &mut Vec::new())?;
        sync().map_err(|e| format!("{}: {e}", data.display()))?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;

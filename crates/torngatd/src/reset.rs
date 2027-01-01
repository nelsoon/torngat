//! `torngatd member reset`: clears this node's copy of the store, on this machine only, with the
//! daemon stopped: for a copy of another cluster (after a restore) or of a cluster that is gone.
//! Inside a running cluster, a standby gets a fresh copy with `torngat member renew` instead.
//!
//! It removes the member section of `node.json` and wipes the store directory and the member
//! directory (`store/`, `member/`, the member key included), and the keys a leader needs if the
//! node holds them (`pki/`, `keys/platform.key`), and the image uploads an earlier release left
//! there ([`member::old_uploads`]), as a node does when it is told to leave
//! ([`member::write_section`], then [`member::wipe`]), without the controller program's evidence that
//! the membership ended: the operator's word is the evidence. Then the serving program's directory
//! is emptied (its server key, `crate::serve_wipe`, #144 S2-6f), and those of the two programs of the
//! API (#571). Nothing
//! else is touched: not the node's identity or key files, not its
//! volumes, pools or instances. Nothing remote triggers it: it is a command an operator runs as
//! root on the node.
//!
//! It runs in two halves (#144 step 1, S1-7a, [`crate::offline`]): the node half (root) holds the
//! node's state directory, asks the confirmation and writes `node.json`
//! ([`crate::offline::node_half::reset`]); the controller half, as the controller's user, holds
//! the controller's directory and its store's lock, says what it holds, and wipes it once
//! `node.json` is written ([`controller_half`], this module). A reset cut between the two (the
//! half ended before its wipe) leaves a plain node whose controller's directory still holds the
//! copy, which the agent's wipe unit does not empty (no evidence): the reset run again finishes
//! it. One cut after it, before the serving program's directory is empty, is finished by the reset
//! run again, or by the agent's next start (the controller's wipe then finds nothing and lets the
//! serving one run); a serving wipe that fails fails the reset.
//!
//! On a node whose role is the controller's (one set up by `init` or `restore`, or a former voter:
//! a controller of a cluster replaced by a restore), it asks first for a typed confirmation that
//! shows the cluster uid and member id it clears; it then writes `node.json` with the role of an
//! agent, which dials the controller address `node.json` has (a former voter's) or the one given
//! with `--controller` (required on a node that has none: the first controller).
//!
//! On every node, whatever its role, it removes the admin token files if there are any
//! (`admin-token`, `admin-token.new`, written by a version before administrator keys: on a plain
//! node they would be a live credential of a cluster that still uses that token), and their
//! presence alone is something to reset: a reset
//! of a controller cut after it wrote the role of an agent leaves none behind once run again.
//!
//! Refused while `torngatd` runs on the state directory ([`crate::hold_state`]), while the
//! controller program holds its directory or a store holds the store directory open
//! (`torngat_store::lock`), and when there is nothing to reset.
//!
//! It leaves a mark in `node.json` ([`member::Cleared`]: the cluster uid and the id cleared):
//! after the next start the node is a plain node, and a join of that cluster at that id or a lower
//! one is not taken (a reset made while that cluster still holds the record does nothing harmful:
//! the operator renews the member); a join of another cluster or of a higher id is taken.
//!
//! Copies of an old store set aside by a restore in place ([`crate::replaced`]) are left as they
//! are and listed; `torngatd member reset --replaced` deletes them, after its own confirmation,
//! and nothing else.

use std::path::{Path, PathBuf};

use torngat_api::node::MemberKind;

use crate::offline::wire::{Done, Found};
use crate::{Res, member};
#[cfg(test)]
use crate::{Role, offline};

/// What a reset removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reset {
    /// The member section removed from `node.json`: Raft id, cluster uid and kind.
    pub section: Option<(torngat_store::NodeId, String, MemberKind)>,
    /// The directories and files removed.
    pub wiped: Vec<PathBuf>,
    /// The controller address a former controller dials from now on (`None`: not a controller).
    pub dials: Option<String>,
    /// The copies set aside by a restore, left as they are.
    pub replaced: Vec<PathBuf>,
}

/// The reset of the node whose state is in `data`, its controller's state there too, both halves
/// in this process (tests). `controller` is `--controller`; `answer` reads the confirmation.
#[cfg(test)]
pub(crate) fn reset(
    data: &Path,
    controller: Option<&str>,
    mut answer: impl FnMut() -> Res<zeroize::Zeroizing<String>>,
) -> Res<Reset> {
    let launch = offline::Launch::in_process(data.to_path_buf(), true);
    offline::node_half::reset(data, controller, &mut answer, &launch)
}

/// `--replaced` of [`reset`], its controller's state in `data` too (tests).
#[cfg(test)]
pub(crate) fn reset_replaced(
    data: &Path,
    mut answer: impl FnMut() -> Res<zeroize::Zeroizing<String>>,
) -> Res<Vec<PathBuf>> {
    let launch = offline::Launch::in_process(data.to_path_buf(), true);
    offline::node_half::reset_replaced(data, &mut answer, &launch)
}

/// The controller half of `member reset`, on the controller's directory `cdata` (held by the
/// caller). Refused while a recovery is cut short (a controller that stood down, `recover.json`
/// phase `void`, is reset as any controller) and while a store holds the store directory open.
/// It says what it found (`found`, which returns once the node half wrote `node.json`), then
/// wipes ([`member::wipe`], the program's copy of its membership last), removes the void state
/// and syncs the directory. What it removed, and the copies a restore set aside.
pub(crate) fn controller_half(cdata: &Path, found: impl FnOnce(Found) -> Res<()>) -> Res<Done> {
    let void = crate::recover::void_or_refuse(cdata)?;
    let store = member::store_dir(cdata);
    // Until this returns, however it does: dropped after all that the wipe opens.
    let _store = torngat_store::lock(&store).map_err(|e| {
        format!(
            "{e}: is torngatd running? Stop both units before `torngatd member reset`: \
             `systemctl stop torngatd torngat-controller`"
        )
    })?;
    found(Found {
        dirs: member::member_dirs(cdata).iter().any(|p| p.exists())
            || crate::may_exist(&member::old_uploads(cdata)),
        void_control: void.as_ref().and_then(|v| v.control).map(|c| c.to_string()),
        replaced: Vec::new(),
    })?;
    let removed = member::wipe(cdata)?;
    if void.is_some() {
        crate::recover::remove_void(cdata)?;
    }
    std::fs::File::open(cdata)?.sync_all()?;
    Ok(Done {
        removed,
        replaced: crate::replaced::list(cdata)?,
    })
}

/// The controller half of `member reset --replaced`, on `cdata` (held by the caller): it lists the
/// copies a restore set aside (`found`, which returns once the operator confirmed), then deletes
/// them, and nothing else. Refused while a recovery is cut short, when `replaced` is a symlink,
/// and when there is none.
pub(crate) fn replaced_half(cdata: &Path, found: impl FnOnce(Found) -> Res<()>) -> Res<Done> {
    crate::recover::refuse_if_cut(cdata)?;
    crate::replaced::refuse_symlink(cdata)?;
    let copies = crate::replaced::list(cdata)?;
    if copies.is_empty() {
        return Err(format!(
            "nothing to delete: there is no copy set aside in {}",
            cdata.join(crate::replaced::DIR).display()
        )
        .into());
    }
    found(Found {
        replaced: copies,
        ..Found::default()
    })?;
    Ok(Done {
        removed: crate::replaced::remove_all(cdata)?,
        replaced: Vec::new(),
    })
}

#[cfg(test)]
mod tests;

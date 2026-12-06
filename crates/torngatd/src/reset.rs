//! `torngatd member reset`: clears this node's copy of the store, on this machine only, with the
//! daemon stopped.
//!
//! It removes the member section of `node.json` and wipes the store directory and the member
//! directory (`store/`, `member/`), as a node does when it is told to leave
//! ([`member::write_section`], then [`member::wipe`]). Nothing else is touched: not the node's
//! identity or key files, not its volumes, pools or instances. Nothing remote triggers it: it is
//! a command an operator runs as root on the node.
//!
//! Refused on a controller (its store is the cluster's: `init` and `restore` set it up), while
//! `torngatd` runs on the state directory ([`crate::hold_state`]) or a store holds the store
//! directory open (`torngat_store::lock`), and when there is nothing to reset.
//!
//! After the next start the node is a plain node. If the cluster's controller still holds its
//! current non-voting record, its instruction makes it a member again under the same id, with an
//! empty store: the leader lets that member's log revert once (the reconciler, see
//! `torngat_controller::membership`) and sends it a fresh copy.

use std::path::{Path, PathBuf};

use torngat_api::node::MemberKind;

use crate::{Res, Role, member};

/// What a reset removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reset {
    /// The member section removed from `node.json`: Raft id, cluster uid and kind.
    pub section: Option<(torngat_store::NodeId, String, MemberKind)>,
    /// The directories wiped.
    pub wiped: Vec<PathBuf>,
}

/// Resets the node whose state is in `data` (see the module's documentation).
pub(crate) fn reset(data: &Path) -> Res<Reset> {
    let cfg = crate::node_config(data)?;
    if cfg.role == Role::Controller
        || cfg
            .member
            .as_ref()
            .is_some_and(|m| m.kind == MemberKind::Controller)
    {
        return Err(
            "this node is a controller: its store is the cluster's, and is never reset \
                    (a controller is set up again with `torngatd restore`)"
                .into(),
        );
    }
    let _running = crate::hold_state(data)?;
    let store = member::store_dir(data);
    let _store = torngat_store::lock(&store)
        .map_err(|e| format!("{e}: is torngatd running? Stop it before `torngatd member reset`"))?;
    let dirs = member::member_dirs(data);
    if cfg.member.is_none() && !dirs.iter().any(|d| d.exists()) {
        return Err(
            "nothing to reset: node.json has no member section, and there is no store \
                    or member directory"
                .into(),
        );
    }
    let section = cfg
        .member
        .as_ref()
        .map(|m| (m.id, m.cluster.clone(), m.kind));
    // As a leave: the section first, then the directories.
    if section.is_some() {
        member::write_section(data, &cfg, None)?;
    }
    let wiped = member::wipe(data)?;
    Ok(Reset { section, wiped })
}

/// `torngatd member reset`: [`reset`], and what it removed.
pub(crate) fn run(data: &Path) -> Res<()> {
    let r = reset(data)?;
    if let Some((id, cluster, _)) = &r.section {
        println!(
            "Removed from node.json: membership of the store as member {id} of cluster {cluster}."
        );
    }
    for d in &r.wiped {
        println!("Removed {}.", d.display());
    }
    println!(
        "Start torngatd again: the node runs as a plain node; if it is still a standby controller, \
         the controller makes it a member again and sends it a fresh copy of the store."
    );
    Ok(())
}

#[cfg(test)]
mod tests;

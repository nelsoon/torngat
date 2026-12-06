//! `torngatd member reset`: clears this node's copy of the store, on this machine only, with the
//! daemon stopped: for a copy of another cluster (after a restore) or of a cluster that is gone.
//! Inside a running cluster, a standby gets a fresh copy with `torngat member renew` instead.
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
//! It leaves a mark in `node.json` ([`member::Cleared`]: the cluster uid and the id cleared):
//! after the next start the node is a plain node, and a join of that cluster at that id or a lower
//! one is not taken (a reset made while that cluster still holds the record does nothing harmful:
//! the operator renews the member); a join of another cluster or of a higher id is taken.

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
    let _running = crate::hold_state(data)?;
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
    // The keys a leader needs, given to this node as a controller member: never reset away (its
    // membership ends, and they with it, when the role controller is taken away).
    if let Some(f) = torngat_agent::controller_keys::key_files(data)
        .iter()
        .find(|f| f.exists())
    {
        return Err(format!(
            "this node holds {}, a key a controller holds (it is, or was, a controller member): \
             it is never reset; take the role controller away from it (its membership ends and \
             the keys are removed)",
            f.display()
        )
        .into());
    }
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
    // As a leave: the section first (with the mark of what it held), then the directories.
    if let Some(m) = &cfg.member {
        let marked = crate::NodeConfig {
            cleared_member: Some(member::Cleared::of(m)),
            ..cfg.clone()
        };
        member::write_section(data, &marked, None)?;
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
        "Start torngatd again: the node runs as a plain node. It joins a cluster that makes it a \
         member under another id (a restored cluster, or after `torngat member renew <node>`); \
         it does not join the membership cleared here again."
    );
    Ok(())
}

#[cfg(test)]
mod tests;

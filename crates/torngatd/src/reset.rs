//! `torngatd member reset`: clears this node's copy of the store, on this machine only, with the
//! daemon stopped: for a copy of another cluster (after a restore) or of a cluster that is gone.
//! Inside a running cluster, a standby gets a fresh copy with `torngat member renew` instead.
//!
//! It removes the member section of `node.json` and wipes the store directory and the member
//! directory (`store/`, `member/`, the member key included), and the keys a leader needs if the
//! node holds them (`pki/`, `keys/platform.key`), as a node does when it is told to leave
//! ([`member::write_section`], then [`member::wipe`]), without the controller program's evidence that
//! the membership ended: the operator's word is the evidence. Nothing
//! else is touched: not the node's identity or key files, not its
//! volumes, pools or instances. Nothing remote triggers it: it is a command an operator runs as
//! root on the node.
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
//! Refused while `torngatd` runs on the state directory ([`crate::hold_state`]) or a store holds
//! the store directory open (`torngat_store::lock`), and when there is nothing to reset.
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
use zeroize::Zeroizing;

use crate::{Res, Role, member};

/// The admin token's file, where `init` wrote it before administrator keys.
const ADMIN_TOKEN: &str = "admin-token";

/// Where `new-admin-token` wrote a new token before administrator keys.
const ADMIN_TOKEN_NEXT: &str = "admin-token.new";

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

/// `host:port`, as `node.json` keeps the controller address: a host that is not empty and a port.
pub(crate) fn controller_address(s: &str) -> Res<String> {
    let ok = s
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && !h.contains('/') && p.parse::<u16>().is_ok());
    if !ok {
        return Err(format!(
            "--controller takes the control endpoint as host:port (got {s:?}), e.g. \
             192.0.2.1:7443"
        )
        .into());
    }
    Ok(s.to_owned())
}

/// [`reset_in`] with one directory for the node's state and the controller's (tests).
#[cfg(test)]
pub(crate) fn reset(
    data: &Path,
    controller: Option<&str>,
    answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<Reset> {
    reset_in(data, data, controller, answer)
}

/// Resets the node whose state is in `data`, and whose controller's state is in `cdata` (see the
/// module's documentation). `controller` is `--controller`; `answer` reads the confirmation (asked
/// on a node whose role is the controller's only). Until the command runs its controller half as
/// the controller user (S1-7), this process opens both directories.
pub(crate) fn reset_in(
    data: &Path,
    cdata: &Path,
    controller: Option<&str>,
    mut answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<Reset> {
    let _running = crate::hold_both(data, cdata)?;
    // A controller that stood down after its store's recovery was refused (`recover.json` phase
    // `void`) is reset as any controller; any other recovery state refuses.
    let void = crate::recover::void_or_refuse(cdata)?;
    let cfg = crate::node_config(data)?;
    let store = member::store_dir(cdata);
    let _store = torngat_store::lock(&store).map_err(|e| {
        format!(
            "{e}: is torngatd running? Stop both units before `torngatd member reset`: \
                 `systemctl stop torngatd torngat-controller`"
        )
    })?;
    let dirs = member::member_dirs(cdata);
    let dials = match (cfg.role, controller) {
        (Role::Agent, Some(_)) => {
            return Err(
                "--controller is for a node whose role is the controller's: this node dials \
                 the controller address its node.json has"
                    .into(),
            );
        }
        (Role::Agent, None) => None,
        (Role::Controller, Some(c)) => Some(controller_address(c)?),
        (Role::Controller, None) => {
            match (&cfg.controller, void.as_ref().and_then(|v| v.control)) {
                (Some(c), _) => Some(c.clone()),
                // One that stood down: the leader that refused its recovery.
                (None, Some(c)) => Some(c.to_string()),
                (None, None) => {
                    return Err(
                    "this node is a controller with no controller address to dial once it is a \
                     plain node (the cluster's first controller): give the control endpoint of \
                     the controller it is to follow with --controller <host:port>"
                        .into(),
                );
                }
            }
        }
    };
    let tokens = [ADMIN_TOKEN, ADMIN_TOKEN_NEXT].map(|f| data.join(f));
    if cfg.member.is_none() && dials.is_none() && !dirs.iter().chain(&tokens).any(|p| p.exists()) {
        return Err(
            "nothing to reset: node.json has no member section, and there is no store \
             directory, member directory or admin token file"
                .into(),
        );
    }
    let section = cfg
        .member
        .as_ref()
        .map(|m| (m.id, m.cluster.clone(), m.kind));
    if let Some(dials) = &dials {
        let what = match &section {
            Some((id, cluster, _)) => format!("member {id} of the store of cluster {cluster}"),
            None => "a controller without a member section".to_owned(),
        };
        eprint!(
            "This node is a controller: {what}. The reset deletes here its copy of the store, its \
             member certificates, the cluster CA's key, the platform key and the admin token \
             files, and makes it a plain node that dials {dials}. If this controller still is \
             one of its cluster's, the cluster loses it, and if it is the cluster's only one, \
             the cluster is gone. Type yes: "
        );
        if answer()?.trim() != "yes" {
            return Err("this node is a controller, and was not reset (not confirmed)".into());
        }
    }
    // As a leave: `node.json` first (with the mark of what it held, and an agent's role on a
    // controller, so that nothing reads its role as the controller's once its keys are gone),
    // then the directories.
    let marked = crate::NodeConfig {
        role: Role::Agent,
        controller: dials.clone().or(cfg.controller.clone()),
        cleared_member: cfg
            .member
            .as_ref()
            .map(member::Cleared::of)
            .or(cfg.cleared_member.clone()),
        ..cfg.clone()
    };
    // A controller address given: the node dials it, not a list of the cluster it leaves (as
    // `set-controller`, the list first).
    let list = data.join(torngat_agent::controllers::LIST_FILE);
    let forgot = controller.is_some() && crate::forget_controllers(data)?;
    member::write_section(data, &marked, None)?;
    let mut wiped = member::wipe(cdata)?;
    if forgot {
        wiped.push(list);
    }
    // Whatever the role: a reset cut before this point leaves an agent's role in `node.json`, and
    // its rerun must still remove them.
    for p in tokens {
        if crate::remove_if_any(&p)? {
            wiped.extend([p]);
        }
    }
    if void.is_some() {
        crate::recover::remove_void(cdata)?;
    }
    for d in [data, cdata] {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(Reset {
        section,
        wiped,
        dials,
        replaced: crate::replaced::list(cdata)?,
    })
}

/// [`reset_replaced_in`] with one directory for the node's state and the controller's (tests).
#[cfg(test)]
pub(crate) fn reset_replaced(
    data: &Path,
    answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<Vec<PathBuf>> {
    reset_replaced_in(data, data, answer)
}

/// `torngatd member reset --replaced`: deletes the copies a restore set aside in the controller's
/// directory `cdata`, after the confirmation `answer` reads, and nothing else. Refused while the
/// agent runs on the node's state directory `data` or the controller program on `cdata`. The
/// copies deleted.
pub(crate) fn reset_replaced_in(
    data: &Path,
    cdata: &Path,
    mut answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<Vec<PathBuf>> {
    let _running = crate::hold_both(data, cdata)?;
    crate::recover::refuse_if_cut(cdata)?;
    let found = crate::replaced::list(cdata)?;
    if found.is_empty() {
        return Err(format!(
            "nothing to delete: there is no copy set aside in {}",
            cdata.join(crate::replaced::DIR).display()
        )
        .into());
    }
    eprintln!("Copies of old stores set aside by a restore (they hold wrapped keys):");
    for p in &found {
        eprintln!("    {}", p.display());
    }
    eprint!("Delete them for good? Type yes: ");
    if answer()?.trim() != "yes" {
        return Err("nothing deleted (not confirmed)".into());
    }
    crate::replaced::remove_all(cdata)
}

/// `torngatd member reset`: [`reset`] (or [`reset_replaced`]), and what it removed.
pub(crate) fn run(data: &Path, controller: Option<&str>, replaced: bool) -> Res<()> {
    let cdata = crate::controller_dir(data)?;
    if replaced {
        for p in reset_replaced_in(data, &cdata, crate::read_line)? {
            println!("Deleted {}.", p.display());
        }
        return Ok(());
    }
    let r = reset_in(data, &cdata, controller, crate::read_line)?;

    if let Some((id, cluster, _)) = &r.section {
        println!(
            "Removed from node.json: membership of the store as member {id} of cluster {cluster}."
        );
    }
    for d in &r.wiped {
        println!("Removed {}.", d.display());
    }
    if let Some(c) = &r.dials {
        println!("This node is a plain node now; its agent dials the controller at {c}.");
    }
    for p in &r.replaced {
        println!(
            "Left as it is: {}, a copy of an old store set aside by a restore (`torngatd member \
             reset --replaced` deletes it).",
            p.display()
        );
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

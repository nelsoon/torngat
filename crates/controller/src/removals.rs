//! The leader's removal pass for the member roles (role removal): it ends the wait for a removed
//! member record by writing its cleared mark (`torngat_members::cleared`), from the store's own
//! facts and the node's own report.
//!
//! In each round of the controller's own loop on the confirmed leader (`housekeeping::run`,
//! started by [`crate::Controller::run_scheduler`], every 500 ms in `torngatd`): the member records and their marks are read
//! (one linearizable view of `platform/raft`); when every removed record has its mark, that is
//! all. Otherwise they are read again with the node records, in one linearizable view of both
//! prefixes (no read per record), and for each removed record without a mark
//! `torngat_members::removal::clears` decides from its node's record in that view:
//!
//! - `reported`: the node's stored report says `cleared` for this cluster at the record's id or
//!   above;
//! - `never_joined` (owner's decision Q23 a): no peer key was ever pinned for the record's id, and
//!   the node's report is there, holding nothing and clearing nothing.
//!
//! The node's report is read only from the node's own record, where `Register` stored it after
//! `identity::authenticate` and `validate()`: a node can end the wait only for its own records,
//! and only together with the record's id, which the controller holds itself. A report with a part
//! this release does not know ends nothing (owner's decision Q66 a).
//!
//! Each mark is written after a confirmation of the leadership, with "absent" as its precondition
//! (`torngat_members::cleared::mark`: two leaders leave one mark), never with an administrator's
//! key, and logged at info. A mark, a pin or a node record that cannot be read decides nothing for
//! that record, logged at warn once while it stays so ([`REFUSED`]). No timer ever writes a mark:
//! `failed` is computed for display only (`torngat_members::removal::member_state`).

use std::collections::BTreeMap;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::node::{Node, Role};
use torngat_members::cleared::{How, Mark};
use torngat_members::removal::{self, End, Removal};
use torngat_seam::record::Record;
use torngat_store::{Key, Kv, NodeId, Precondition, Store, StoreError};

use crate::membership::{ReconcileError, confirm};

/// The records for which nothing could be decided at the last completed pass, with why: logged
/// when new (or with another reason), the set replaced at each completed pass (as the membership
/// reconciler's refusals are).
static REFUSED: std::sync::Mutex<BTreeMap<NodeId, String>> = std::sync::Mutex::new(BTreeMap::new());

/// One pass (see the module's documentation), by the leader of the cluster `cluster` (`None`:
/// unknown, then only `never_joined` applies). The marks it wrote, with how.
pub async fn members_once(
    store: &Store,
    cluster: Option<&torngat_store::ClusterUid>,
    now: OffsetDateTime,
) -> Result<Vec<(NodeId, How)>, ReconcileError> {
    let raft = torngat_members::raft_prefix()?;
    let (rows, _) = store
        .read_prefixes(std::slice::from_ref(&raft))
        .await
        .map_err(crate::membership::not_leader)?;
    let members = torngat_members::Members::from_rows(rows);
    let waits = members
        .records()
        .any(|(id, r)| !r.is_current() && !matches!(members.cleared(id), Ok(Some(_))));
    if !waits {
        REFUSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        return Ok(Vec::new());
    }
    let nodes = crate::keys::nodes()?;
    let under = format!("{}/", nodes.as_str());
    let (rows, _) = store
        .read_prefixes(&[raft, nodes])
        .await
        .map_err(crate::membership::not_leader)?;
    let (node_rows, rows): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|(k, _)| k.as_str().starts_with(&under));
    let node_rows: BTreeMap<_, _> = node_rows.into_iter().collect();
    let members = torngat_members::Members::from_rows(rows);
    let uid = cluster.map(ToString::to_string);
    let mut written = Vec::new();
    let mut undecided = BTreeMap::new();
    for (id, record) in members.records() {
        if record.is_current() {
            continue;
        }
        match members.cleared(id) {
            Ok(Some(_)) => continue,
            Ok(None) => {}
            Err(e) => {
                undecided.insert(id, e.to_string());
                continue;
            }
        }
        let pinned = match members.pinned(id) {
            Ok(p) => p,
            Err(e) => {
                undecided.insert(id, e.to_string());
                continue;
            }
        };
        let node = match node_rows.get(&crate::keys::node(&record.node)?) {
            Some(v) => match serde_json::from_slice::<Node>(&v.value) {
                Ok(n) => n,
                Err(e) => {
                    undecided.insert(id, format!("its node record cannot be read: {e}"));
                    continue;
                }
            },
            // Its node record is gone: no report to read.
            None => continue,
        };
        let Some(how) = step_of_removal(id, record, pinned, &node.status, uid.as_deref()) else {
            continue;
        };
        confirm(store).await?;
        let (mark, wrote) = torngat_members::cleared::mark(store, id, &Mark::new(how, now)).await?;
        if wrote {
            tracing::info!(node = %record.node, member = id, how = ?mark.how,
                "removal of a member role over: cleared mark written");
            written.push((id, how));
        }
    }
    let mut last = REFUSED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (id, why) in &undecided {
        if last.get(id) != Some(why) {
            tracing::warn!(member = id, error = %why,
                "the removal of a member role cannot be decided: nothing is written for it");
        }
    }
    *last = undecided;
    Ok(written)
}

/// The step of a removal of a member role that `status`, a node's report as stored, takes: how
/// the leader's pass ends the wait for removed member `id` (its `record`, `pinned` as the pins
/// say, `cluster_uid` the store's) from it, or `None` (see `torngat_members::removal::clears`).
/// The one place the node's membership report is read for this: the removal pass
/// ([`members_once`]) calls it on the stored record, and `Register` calls it on the status it is
/// about to store and on the one stored, to exempt the write that takes the step from the node's
/// write budget (#158, owner's decisions Q319 a and Q329 a). Nothing else calls it
/// (`step_of_removal_has_two_callers`).
pub(crate) fn step_of_removal(
    id: NodeId,
    record: &torngat_members::Record,
    pinned: bool,
    status: &torngat_api::node::NodeStatus,
    cluster_uid: Option<&str>,
) -> Option<How> {
    torngat_members::removal::clears(id, record, pinned, status.membership.as_ref(), cluster_uid)
}

/// Whether `new`'s membership report differs from `stored`'s. When it does not,
/// [`step_of_removal`] answers the same for both, so no write of it takes a step: `Register` then
/// need not read the member records (#158, one linearizable read saved per status-changing
/// registration). A comparison only, decided by nothing else.
pub(crate) fn membership_report_changed(
    new: &torngat_api::node::NodeStatus,
    stored: &torngat_api::node::NodeStatus,
) -> bool {
    new.membership != stored.membership
}

// ---------- compute (#240 RR-6) ----------

/// What an instance released by a started force says when it waits nowhere (owner's decision
/// Q232 a: no new phase, `pending` with a fixed message).
pub const RELEASED_MESSAGE: &str = "stopped by the operator: its node was taken out of service";

/// What an instance taken off a node whose `compute` was removed says when it has disks: they
/// are on that node, and it waits for it (Q230 a).
pub const WAITS_MESSAGE: &str = "its disks are kept; it starts again when the node is back";

/// The nodes whose removal of `compute` could not be decided at the last completed pass, with
/// why: logged when new (or with another reason), as [`REFUSED`].
static COMPUTE_REFUSED: std::sync::Mutex<BTreeMap<Name, String>> =
    std::sync::Mutex::new(BTreeMap::new());

/// The instances that could not be written to be taken off their node, each logged at warn once.
static UNWRITABLE: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// What the compute pass did, for its callers and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputeStep {
    /// A removal opened (number), the role being absent with something on the node.
    Opened(Name, u64),
    /// A removal ended `cancelled`: the role is back and it had no force.
    Cancelled(Name, u64),
    /// An instance taken off the node (its key).
    TakenOff(Name, String),
    /// A due force started (the removal's number).
    Started(Name, u64),
    /// A removal ended, `done` or `forced`.
    Ended(Name, u64, End),
}

/// Wanted stopped and reported stopped at its current generation (the proof a delete uses): nothing of
/// it runs on its node.
pub(crate) fn stopped(i: &Instance) -> bool {
    i.metadata.delete_time.is_none()
        && i.spec.power_state == PowerState::Stopped
        && i.status.phase == InstancePhase::Stopped
        && i.status.observed_generation >= i.metadata.generation
}

/// An instance, as the compute pass reads it.
struct Held {
    key: Key,
    revision: u64,
    inst: Instance,
}

impl Held {
    /// It has disks (on its node: every volume is local, and an instance on a node has its
    /// volumes there).
    fn disks(&self) -> bool {
        self.inst.spec.boot_disk.is_some() || !self.inst.spec.disks.is_empty()
    }

    /// The instance as it is once taken off its node. One being deleted only loses its node (the
    /// delete pass then removes it, as for any instance without one); one wanted running is
    /// `pending` with the fixed message, one wanted stopped stays `stopped`; one with disks says
    /// it waits for its node. `forced`: by a started force (the message says the operator stopped
    /// it).
    fn released(&self, forced: bool) -> Instance {
        let mut i = self.inst.clone();
        // The name and the id together (#181).
        i.status.node = None;
        i.status.node_uid = None;
        i.status.parked = false;
        i.metadata.etag = None;
        if i.metadata.delete_time.is_some() {
            return i;
        }
        let running = i.spec.power_state == PowerState::Running;
        i.status.phase = if running {
            InstancePhase::Pending
        } else {
            InstancePhase::Stopped
        };
        let message = match (forced && running, self.disks()) {
            (true, true) => Some(format!("{RELEASED_MESSAGE}. {WAITS_MESSAGE}")),
            (true, false) => Some(RELEASED_MESSAGE.to_owned()),
            (false, true) => Some(WAITS_MESSAGE.to_owned()),
            (false, false) => i.status.message.take(),
        };
        i.status.message = message;
        i
    }
}

/// One pass of the leader over the removals of `compute` (#240 RR-6), at `now` (spec 4.6), in the
/// scheduling round (`sched::round`, through the scheduling caller's handle since #144 S2-4b). Reads
/// the node records and the removal records in one linearizable read and, when a node lacks
/// `compute`, the instances in a second one; then, for each node, after a confirmation of the
/// leadership before each write:
///
/// 1. opens a removal (number plus 1) where the role is absent, none is open, and an instance is
///    assigned to the node or the node reports its compute side not `off`, keeping instances or
///    unable to count them, of no removal or of another than the one that ended last (a repair:
///    a role taken away before this release, a restore, an instance placed by a pass that read
///    the roles before, or after an end); in one transaction conditioned on the node record as
///    read, so that no record is left for a node deleted meanwhile;
/// 2. ends one `cancelled` where the role is back and it has no force (a repair: the API gives
///    the role back and cancels in one write);
/// 3. takes off the node each instance wanted stopped and reported stopped at its current
///    generation, one compare-and-swap each; its volumes stay where they are;
/// 4. for an unstarted one, when the node reports that number with its compute side `off`,
///    takes off the node each instance being deleted that is still assigned to it (never started
///    there, or failed to start), so that its delete finishes (owner's decision Q268 a; no other
///    instance); then ends it `done` when no instance is assigned to the node (before a due force
///    starts: nothing is left to force);
/// 5. starts a due force: `force_started`, written once by compare-and-swap on the record as
///    read again (a change or a withdrawal that landed first wins);
/// 6. after a started force, only on the node's report `swept` of that removal's number (stored
///    by `Register` after `validate()`), takes every instance off the node, then ends it
///    `forced`.
///
/// Nothing is taken off a node that does not report (a silent node keeps its instances). A
/// record that cannot be read decides nothing for its node, nor does a node record that cannot
/// be read; an instance that does not decode may be on any node, and no removal ends, `done` or
/// `forced`, while one is there. `failed` is never written: it is computed for display.
pub async fn compute_once(
    kv: &impl Kv,
    now: OffsetDateTime,
) -> Result<Vec<ComputeStep>, ReconcileError> {
    let nodes_prefix = crate::keys::nodes()?;
    let removals_prefix = removal::removals_prefix()?;
    let (rows, _) = kv
        .read_prefixes(&[nodes_prefix.clone(), removals_prefix.clone()])
        .await
        .map_err(crate::membership::not_leader)?;
    let mut nodes = BTreeMap::new();
    let mut records = BTreeMap::new();
    for (k, v) in rows {
        if k.has_prefix(&nodes_prefix) {
            nodes.insert(k, v);
        } else if let Some(n) = removal::compute_node_of(&k) {
            records.insert(n, (v.revision, removal::decode_removal(&v.value)));
        }
    }
    let mut undecided = BTreeMap::new();
    let mut nodes: Vec<(Node, u64)> = nodes
        .into_iter()
        .filter_map(|(k, v)| match serde_json::from_slice::<Node>(&v.value) {
            Ok(n) => Some((n, v.revision)),
            Err(_) => {
                if let Some(name) = k
                    .as_str()
                    .rsplit('/')
                    .next()
                    .and_then(|s| Name::new(s).ok())
                {
                    undecided.insert(name, "its node record cannot be read".to_owned());
                }
                None
            }
        })
        .collect();
    // Only nodes without `compute`, and records not over, have anything to do.
    nodes.retain(|(n, _)| {
        !n.spec.roles.contains(&Role::Compute)
            || records
                .get(&n.metadata.name)
                .is_some_and(|(_, r)| r.as_ref().map_or(true, |r| !r.is_over()))
    });
    if nodes.is_empty() {
        finish_refused(undecided);
        return Ok(Vec::new());
    }
    let (instances, unreadable) = read_instances(kv, &nodes).await?;
    let mut steps = Vec::new();
    for (node, revision) in &nodes {
        let name = &node.metadata.name;
        let record = match records.remove(name) {
            None => None,
            Some((rev, Ok(r))) => Some((rev, r)),
            Some((_, Err(_))) => {
                undecided.insert(
                    name.clone(),
                    "its removal record of compute cannot be read".to_owned(),
                );
                continue;
            }
        };
        let held = instances.get(name).map(Vec::as_slice).unwrap_or_default();
        let at = Read {
            node,
            revision: *revision,
            record,
            held,
            unreadable,
        };
        match one_node(kv, at, now, &mut steps).await {
            Ok(None) => {}
            Ok(Some(why)) => {
                undecided.insert(name.clone(), why.to_owned());
            }
            Err(ReconcileError::NotLeader) => return Err(ReconcileError::NotLeader),
            Err(e) => {
                undecided.insert(name.clone(), e.to_string());
            }
        }
    }
    finish_refused(undecided);
    Ok(steps)
}

/// Logs each node newly undecided (or for another reason), and keeps the set until the next pass.
fn finish_refused(undecided: BTreeMap<Name, String>) {
    let mut last = COMPUTE_REFUSED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (node, why) in &undecided {
        if last.get(node) != Some(why) {
            tracing::warn!(%node, error = %why,
                "the removal of compute cannot be decided: nothing is written for it");
        }
    }
    *last = undecided;
}

/// The instances assigned to each of `nodes`, by the node's id (#181: one that only names the
/// node is on no node, and opens and holds no removal), and whether any instance does not decode
/// (it may be on any node). Read only when one of them lacks `compute`.
async fn read_instances(
    kv: &impl Kv,
    nodes: &[(Node, u64)],
) -> Result<(BTreeMap<Name, Vec<Held>>, bool), ReconcileError> {
    let mut by_node: BTreeMap<Name, Vec<Held>> = BTreeMap::new();
    if nodes
        .iter()
        .all(|(n, _)| n.spec.roles.contains(&Role::Compute))
    {
        return Ok((by_node, false));
    }
    let wanted: BTreeMap<&Name, uuid::Uuid> = nodes
        .iter()
        .map(|(n, _)| (&n.metadata.name, n.metadata.uid))
        .collect();
    let (rows, _) = kv
        .read_prefixes(&[crate::keys::all_instances()?])
        .await
        .map_err(crate::membership::not_leader)?;
    let mut unreadable = false;
    for (key, v) in rows {
        let Ok(inst) = Instance::decode(&key, &v.value) else {
            unreadable = true;
            continue;
        };
        let on = |n: &&Name| {
            wanted
                .get(n)
                .is_some_and(|u| inst.status.node_uid == Some(*u))
        };
        if let Some(n) = inst.status.node.clone().filter(|n| on(&n)) {
            by_node.entry(n).or_default().push(Held {
                key,
                revision: v.revision,
                inst,
            });
        }
    }
    Ok((by_node, unreadable))
}

/// What [`compute_once`] read of one node: its record and that record's revision, its removal
/// record of `compute` with its revision (`None`: none), the instances assigned to it, and
/// whether any instance does not decode (it may be on this node).
struct Read<'a> {
    node: &'a Node,
    revision: u64,
    record: Option<(u64, Removal)>,
    held: &'a [Held],
    unreadable: bool,
}

/// The steps of [`compute_once`] for one node. `Some(why)` when nothing can be decided for it.
async fn one_node(
    kv: &impl Kv,
    at: Read<'_>,
    now: OffsetDateTime,
    steps: &mut Vec<ComputeStep>,
) -> Result<Option<&'static str>, ReconcileError> {
    let Read {
        node,
        revision,
        record,
        held,
        unreadable,
    } = at;
    let name = &node.metadata.name;
    let report = node.status.compute.as_ref();
    let has_role = node.spec.roles.contains(&Role::Compute);
    let open = record.as_ref().map(|(_, r)| r).filter(|r| !r.is_over());
    if has_role {
        // 2. The role is back: a removal without a force is cancelled (the API does it in the
        // same write as the role; this repairs one left open).
        if let Some(r) = open
            && r.forced.is_none()
        {
            let number = r.number;
            confirm(kv).await?;
            let ended = removal::change(kv, name, Role::Compute, |last| {
                let l =
                    last.filter(|l| l.number == number && !l.is_over() && l.forced.is_none())?;
                Some(Removal {
                    ended: Some((now, End::Cancelled)),
                    ..l.clone()
                })
            })
            .await?;
            if ended.is_some_and(|e| {
                e.ended.is_some_and(|(_, h)| h == End::Cancelled) && e.number == number
            }) {
                tracing::info!(node = %name, number, "removal of compute cancelled: the role is back");
                steps.push(ComputeStep::Cancelled(name.clone(), number));
            }
        }
        return Ok(None);
    }
    // 1. Open one where something is still there (spec 4.6.1: an instance assigned, or a report
    // that is not `off`). A report of the removal that ended last is not one: it is that
    // removal's, stored before the node took its end (a `forced` end leaves it `held` with
    // `swept`); a report of another number, or of none, is. The limit: after an end, a stale
    // report of that number that is not `off` opens nothing unless an instance is assigned to
    // the node, so an instance still running there that the store no longer assigns to it is
    // not repaired by it. Nor is a report that keeps no instance (`instances: 0`, as a node that
    // still runs its guest paths after a `forced` end until its agent starts again without them):
    // only one that keeps instances, or cannot count them, is a reason (spec 4.6.1, narrowed).
    let last_number = record.as_ref().map(|(_, r)| r.number);
    let reports_held = report.is_some_and(|c| {
        c.state != torngat_api::node::ComputeState::Off
            && c.instances != Some(0)
            && (last_number.is_none() || c.removal != last_number)
    });
    let r = match open {
        Some(r) => r.clone(),
        None if !held.is_empty() || reports_held => {
            let last = record.as_ref().map(|(_, r)| r);
            let Some(number) = last.map_or(Some(1), |l| l.number.checked_add(1)) else {
                return Ok(Some("its removal numbers of compute are exhausted"));
            };
            let o = Removal::open(number, now);
            confirm(kv).await?;
            if !open_with_node(kv, node, revision, record.as_ref(), &o).await? {
                // Its node record or its removal record changed meanwhile: the next round.
                return Ok(None);
            }
            tracing::info!(node = %name, number, instances = held.len(),
                "removal of compute opened: the role is absent and the node still holds something");
            steps.push(ComputeStep::Opened(name.clone(), number));
            o
        }
        None => return Ok(None),
    };
    let number = r.number;
    // 3. Stopped instances leave the node.
    let to_free = held.iter().filter(|h| stopped(&h.inst));
    let why = "stopped instance taken off a node whose compute is being removed";
    let Some(taken) = take_all_off(kv, name, number, to_free, false, why, steps).await? else {
        // Changed meanwhile: the next round goes on from what is there.
        return Ok(None);
    };
    let mut left = held.len() - taken;
    let reported = report.and_then(|c| c.removal) == Some(number);
    if r.force_started.is_none() {
        let off = report.is_some_and(|c| c.state == torngat_api::node::ComputeState::Off);
        // 4. On the node's report `off` of this removal (it keeps no instance), instances being
        // deleted that are still assigned to it leave it, so that their deletes finish: one placed
        // there and never started, or that failed to start (owner's decision Q268 a). No other
        // instance is released so.
        if reported && off {
            let deleting = held
                .iter()
                .filter(|h| h.inst.metadata.delete_time.is_some());
            let why = "instance being deleted taken off a node that keeps none, its compute being \
                       removed";
            let Some(taken) = take_all_off(kv, name, number, deleting, false, why, steps).await?
            else {
                return Ok(None);
            };
            left -= taken;
        }
        // Done once nothing is assigned and the node reports this removal with nothing kept,
        // also with a force due (nothing is left for it). A force read from version 1 (no due
        // moment) cannot end so: it waits for a request or a withdrawal.
        let v1_force = r.forced.is_some() && r.force_at.is_none();
        if left == 0 && !unreadable && reported && off && !v1_force {
            end(kv, name, number, End::Done, now, steps).await?;
            return Ok(None);
        }
        // 5. A due force starts; what it releases waits for the node's report, at a later round.
        if r.force_due(now) {
            confirm(kv).await?;
            let started = removal::change(kv, name, Role::Compute, |last| {
                let l = last.filter(|l| l.number == number && l.force_due(now))?;
                Some(Removal {
                    force_started: Some(now),
                    ..l.clone()
                })
            })
            .await?;
            if let Some(s) = started.filter(|s| s.number == number && s.force_started == Some(now))
            {
                let by = s.by.map_or_else(|| "none".to_owned(), |f| f.to_string());
                tracing::info!(node = %name, number, %by,
                    "the force of a removal of compute started: the node stops every guest on it");
                steps.push(ComputeStep::Started(name.clone(), number));
            }
        }
        return Ok(None);
    }
    // 6. Only on the node's own report that it swept for this removal.
    if report.and_then(|c| c.swept) != Some(number) {
        return Ok(None);
    }
    let running = held.iter().filter(|h| !stopped(&h.inst));
    let why = "instance taken off a node after the force of its compute removal";
    if take_all_off(kv, name, number, running, true, why, steps)
        .await?
        .is_none()
    {
        // Changed meanwhile: the next round goes on from what is there.
        return Ok(None);
    }
    // An instance that does not decode may still be on the node: it ends nothing, as for `done`.
    if unreadable {
        return Ok(None);
    }
    end(kv, name, number, End::Forced, now, steps).await?;
    Ok(None)
}

/// Writes `open`, a new removal of `compute` on `node`, in one transaction conditioned on the node
/// record at `revision` (as read: still without the role, not deleted) and on the removal record
/// as read (`last`: at its revision, or absent). Whether it was written (`false`: one of them
/// changed meanwhile). An answer of unknown outcome is an error: the next round reads again.
async fn open_with_node(
    kv: &impl Kv,
    node: &Node,
    revision: u64,
    last: Option<&(u64, Removal)>,
    open: &Removal,
) -> Result<bool, ReconcileError> {
    use torngat_store::{Condition, Operation, Transaction};
    let name = &node.metadata.name;
    let key = removal::removal_key(name, Role::Compute)?;
    let value = removal::next_value(&key, last.map(|(_, r)| r), open)?;
    let record = match last {
        Some((rev, _)) => Condition::Revision {
            key: key.clone(),
            revision: *rev,
        },
        None => Condition::Absent { key: key.clone() },
    };
    let txn = Transaction::new(
        vec![
            Condition::Revision {
                key: crate::keys::node(name)?,
                revision,
            },
            record,
        ],
        vec![Operation::Put { key, value }],
    );
    match kv.transact(txn).await {
        Ok(_) => Ok(true),
        Err(StoreError::ConditionFailed { .. }) => Ok(false),
        Err(e) => Err(crate::membership::not_leader(e)),
    }
}

/// Takes each of `hs` off node `name` ([`take_off`]), each logged with `why` and listed in
/// `steps`, in order. How many (`None`: one changed meanwhile, and the rest waits for the next
/// round).
async fn take_all_off<'a>(
    kv: &impl Kv,
    name: &Name,
    number: u64,
    hs: impl Iterator<Item = &'a Held>,
    forced: bool,
    why: &str,
    steps: &mut Vec<ComputeStep>,
) -> Result<Option<usize>, ReconcileError> {
    let mut taken = 0;
    for h in hs {
        if !take_off(kv, h, forced).await? {
            return Ok(None);
        }
        taken += 1;
        tracing::info!(node = %name, number, instance = h.key.as_str(), "{why}");
        steps.push(ComputeStep::TakenOff(
            name.clone(),
            h.key.as_str().to_owned(),
        ));
    }
    Ok(Some(taken))
}

/// Takes instance `h` off its node ([`Held::released`]), after a confirmation of the leadership,
/// by compare-and-swap on the revision read. Whether it was written (`false`: it changed since,
/// for the next round).
async fn take_off(kv: &impl Kv, h: &Held, forced: bool) -> Result<bool, ReconcileError> {
    let Ok(value) = serde_json::to_vec(&h.released(forced)) else {
        let new = UNWRITABLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(h.key.as_str().to_owned());
        if new {
            tracing::warn!(
                instance = h.key.as_str(),
                "an instance cannot be written to be taken off its node: it stays there"
            );
        }
        return Ok(false);
    };
    confirm(kv).await?;
    match kv
        .put(h.key.clone(), value, Precondition::Revision(h.revision))
        .await
    {
        Ok(_) => Ok(true),
        Err(StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(crate::membership::not_leader(e)),
    }
}

/// Ends removal `number` of `compute` on `node` as `how`, after a confirmation of the leadership,
/// by compare-and-swap on the record as read again (it must still be that removal, open).
async fn end(
    kv: &impl Kv,
    node: &Name,
    number: u64,
    how: End,
    now: OffsetDateTime,
    steps: &mut Vec<ComputeStep>,
) -> Result<(), ReconcileError> {
    confirm(kv).await?;
    let ended = removal::change(kv, node, Role::Compute, |last| {
        let l = last.filter(|l| l.number == number && !l.is_over())?;
        Some(Removal {
            ended: Some((now, how)),
            ..l.clone()
        })
    })
    .await?;
    if ended.is_some_and(|e| e.number == number && e.ended == Some((now, how))) {
        tracing::info!(%node, number, how = ?how, "removal of compute over");
        steps.push(ComputeStep::Ended(node.clone(), number, how));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::sync::Arc;

    use serde_json::{Value, json};
    use time::Duration;
    use torngat_api::Scope;

    use super::*;
    use crate::Controller;
    use crate::node_index::tests::{n, store};

    fn at(s: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(s).unwrap()
    }

    fn project() -> Value {
        json!({"kind": "project", "org": "acme", "project": "web"})
    }

    fn scope() -> Scope {
        serde_json::from_value(project()).unwrap()
    }

    /// The record of node `name`: its roles and what it reports of its compute side.
    async fn node(s: &Store, name: &str, roles: &[&str], compute: Value) {
        let v = json!({
            "metadata": {"name": name, "scope": {"kind": "platform"}, "uid": crate::node_index::tests::node_uid(name), "generation": 1},
            "spec": {"roles": roles},
            "status": {"phase": "active", "compute": compute,
                       "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        s.put(
            crate::keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&v).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    }

    /// Instance `name` on `node`, wanted `power`, reported `phase` at `observed` (its generation
    /// is 2), with `extra` in its spec.
    async fn instance(
        s: &Store,
        name: &str,
        on: Option<&str>,
        power: &str,
        phase: &str,
        observed: u64,
        extra: Value,
    ) {
        let mut spec = json!({"vcpus": 1, "memory_mib": 64, "power_state": power});
        spec.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let v = json!({
            "metadata": {"name": name, "scope": project(), "uid": uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()), "generation": 2},
            "spec": spec,
            "status": {"node": on, "node_uid": on.map(crate::node_index::tests::node_uid),
                       "phase": phase, "observed_generation": observed},
        });
        s.put(
            crate::keys::instance(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&v).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    }

    async fn get_instance(s: &Store, name: &str) -> Instance {
        let k = crate::keys::instance(&scope(), &n(name)).unwrap();
        serde_json::from_slice(&s.get(&k).await.unwrap().unwrap().value).unwrap()
    }

    async fn record(s: &Store, node: &str) -> Option<Removal> {
        let k = removal::removal_key(&n(node), Role::Compute).unwrap();
        s.get(&k)
            .await
            .unwrap()
            .map(|v| removal::decode_removal(&v.value).unwrap())
    }

    /// Writes `r` by its steps: a removal is opened first when there is none.
    async fn write(s: &Store, node: &str, r: Removal) {
        if record(s, node).await.is_none() {
            let open = Removal::open(r.number, r.requested);
            removal::change(s, &n(node), Role::Compute, |_| Some(open.clone()))
                .await
                .unwrap();
        }
        removal::change(s, &n(node), Role::Compute, |_| Some(r.clone()))
            .await
            .unwrap();
    }

    /// A report of the node's compute side.
    fn report(state: &str, removal: Option<u64>, swept: Option<u64>) -> Value {
        json!({"state": state, "removal": removal, "swept": swept})
    }

    /// A removal opened at 0 whose force, asked at 10, is due at 70.
    fn waiting() -> Removal {
        Removal::open(1, at(0))
            .with_force(at(10), None, Duration::seconds(60))
            .unwrap()
    }

    fn taken(steps: &[ComputeStep]) -> usize {
        steps
            .iter()
            .filter(|s| matches!(s, ComputeStep::TakenOff(..)))
            .count()
    }

    /// The normal removal stops nothing (owner's decision Q228 a): a running instance stays on
    /// the node, before and after the 60 minutes, and while a force waits; when the force is due
    /// it starts, and the instance still stays until the node reports its sweep.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_compute_removal_stops_no_running_instance_before_its_force_starts() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        for now in [1, 3_601, 86_400] {
            let steps = compute_once(&s, at(now)).await.unwrap();
            assert!(steps.is_empty(), "{now}: {steps:?}");
        }
        write(&s, "n1", waiting()).await;
        assert!(compute_once(&s, at(69)).await.unwrap().is_empty());
        let steps = compute_once(&s, at(70)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Started(n("n1"), 1)]);
        assert!(compute_once(&s, at(71)).await.unwrap().is_empty());
        let vm = get_instance(&s, "vm").await;
        assert_eq!(
            (vm.status.node, vm.status.phase),
            (Some(n("n1")), InstancePhase::Running)
        );
        assert!(!record(&s, "n1").await.unwrap().is_over());
        s.shutdown().await.unwrap();
    }

    /// An instance wanted stopped and reported stopped at its current generation is taken off a
    /// node whose compute is being removed, its disks where they are; one whose `stopped` is of
    /// an older generation (a change not yet acted on) stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_instance_is_taken_off_a_node_whose_compute_is_being_removed() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        let disks = json!({"disks": [{"volume": "data"}]});
        instance(&s, "off", Some("n1"), "stopped", "stopped", 2, disks).await;
        instance(&s, "older", Some("n1"), "stopped", "stopped", 1, json!({})).await;
        let steps = compute_once(&s, at(1)).await.unwrap();
        assert_eq!(taken(&steps), 1, "{steps:?}");
        let off = get_instance(&s, "off").await;
        assert_eq!(
            (
                off.status.node,
                off.status.phase,
                off.status.message.as_deref()
            ),
            (None, InstancePhase::Stopped, Some(WAITS_MESSAGE))
        );
        assert_eq!(off.spec.disks.len(), 1, "its disks are its own");
        assert_eq!(get_instance(&s, "older").await.status.node, Some(n("n1")));
        s.shutdown().await.unwrap();
    }

    /// #145: an instance taken off its node is no longer parked there, so that nothing says of the next
    /// node that it holds no memory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_taken_off_its_node_is_not_parked() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        instance(&s, "off", Some("n1"), "stopped", "stopped", 2, json!({})).await;
        let mut off = get_instance(&s, "off").await;
        off.status.parked = true;
        let key = crate::keys::instance(&off.metadata.scope, &off.metadata.name).unwrap();
        let value = serde_json::to_vec(&off).unwrap();
        s.put(key, value, Precondition::None).await.unwrap();
        assert_eq!(taken(&compute_once(&s, at(1)).await.unwrap()), 1);
        let off = get_instance(&s, "off").await;
        assert_eq!((off.status.node, off.status.parked), (None, false));
        s.shutdown().await.unwrap();
    }

    /// `failed` is a display: a removal past its 60 minutes still ends `done` once no instance is
    /// on the node and the node reports that removal with nothing kept; not before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_compute_removal_still_ends_done_when_its_instances_go() {
        let (_dir, s) = store().await;
        let late = 2 * 3_600;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        assert!(compute_once(&s, at(late)).await.unwrap().is_empty());
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        let steps = compute_once(&s, at(late)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Ended(n("n1"), 1, End::Done)]);
        assert_eq!(
            record(&s, "n1").await.unwrap().ended,
            Some((at(late), End::Done))
        );
        s.shutdown().await.unwrap();
    }

    /// No clock forces a removal: without an administrator's request nothing starts, however
    /// long it waits, and nothing is taken off the node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_compute_removal_is_forced_without_an_administrators_request() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        for now in [3_601, 86_400 * 30] {
            assert!(compute_once(&s, at(now)).await.unwrap().is_empty());
        }
        let r = record(&s, "n1").await.unwrap();
        assert_eq!((r.forced, r.force_started), (None, None));
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        s.shutdown().await.unwrap();
    }

    /// The start is written once: two leaders' passes at once leave one start; a replica that
    /// does not lead (its confirmations refused: a leader just deposed) writes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_start_is_written_once_by_the_confirmed_leader() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        s.refuse_confirmations(true);
        let r = compute_once(&s, at(100)).await;
        assert!(matches!(r, Err(ReconcileError::NotLeader)), "{r:?}");
        assert_eq!(record(&s, "n1").await.unwrap().force_started, None);
        s.refuse_confirmations(false);
        let (a, b) = tokio::join!(compute_once(&s, at(100)), compute_once(&s, at(101)));
        let started: Vec<_> = a
            .unwrap()
            .into_iter()
            .chain(b.unwrap())
            .filter(|s| matches!(s, ComputeStep::Started(..)))
            .collect();
        assert_eq!(started.len(), 1, "{started:?}");
        let r = record(&s, "n1").await.unwrap();
        assert!(matches!(r.force_started, Some(t) if t == at(100) || t == at(101)));
        assert!(compute_once(&s, at(200)).await.unwrap().is_empty());
        assert_eq!(record(&s, "n1").await.unwrap(), r, "no second start");
        s.shutdown().await.unwrap();
    }

    /// After a started force, instances are taken off the node only on the node's report that it
    /// swept for that removal; then the removal ends `forced`, written last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_forced_removal_takes_instances_off_only_after_the_nodes_report() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        assert!(compute_once(&s, at(200)).await.unwrap().is_empty());
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        let steps = compute_once(&s, at(300)).await.unwrap();
        assert_eq!(taken(&steps), 1, "{steps:?}");
        assert_eq!(
            steps.last(),
            Some(&ComputeStep::Ended(n("n1"), 1, End::Forced))
        );
        let vm = get_instance(&s, "vm").await;
        assert_eq!(
            (
                vm.status.node,
                vm.status.phase,
                vm.status.message.as_deref()
            ),
            (None, InstancePhase::Pending, Some(RELEASED_MESSAGE))
        );
        assert_eq!(
            record(&s, "n1").await.unwrap().ended,
            Some((at(300), End::Forced))
        );
        s.shutdown().await.unwrap();
    }

    /// A report bound to another removal ends nothing: `swept` of an earlier number releases no
    /// instance, and `off` with an earlier number ends no removal `done`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_report_of_an_earlier_removal_ends_nothing() {
        let (_dir, s) = store().await;
        let opened = Removal::open(1, at(0));
        write(
            &s,
            "n1",
            Removal {
                ended: Some((at(1), End::Done)),
                ..opened
            },
        )
        .await;
        write(&s, "n1", Removal::open(2, at(2))).await;
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        assert!(compute_once(&s, at(10)).await.unwrap().is_empty());
        let r = Removal::open(2, at(2))
            .with_force(at(3), None, Duration::ZERO)
            .unwrap();
        write(&s, "n1", r).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        node(&s, "n1", &[], report("held", Some(2), Some(1))).await;
        let steps = compute_once(&s, at(20)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Started(n("n1"), 2)]);
        assert!(compute_once(&s, at(30)).await.unwrap().is_empty());
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        assert!(!record(&s, "n1").await.unwrap().is_over());
        s.shutdown().await.unwrap();
    }

    /// A report that was dropped (it failed `validate()`, so the controller stored none, owner's
    /// decision Q262 a) is not swept: a good `swept` stored before is never carried across the
    /// drop, and the instances stay on the node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_report_is_not_swept() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        // A good `swept: 1` is stored, then a bad report is dropped: none is stored, before the
        // leader's next round.
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        node(&s, "n1", &[], Value::Null).await;
        for now in [200, 86_400] {
            assert!(compute_once(&s, at(now)).await.unwrap().is_empty());
        }
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        assert!(!record(&s, "n1").await.unwrap().is_over());
        s.shutdown().await.unwrap();
    }

    /// A node that does not report (or reports nothing of its sweep) keeps its instances, even
    /// long after its force started: nothing is ever taken off a silent node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_node_s_instances_are_never_taken_off() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], Value::Null).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        let steps = compute_once(&s, at(100)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Started(n("n1"), 1)]);
        for now in [3_600, 86_400 * 7] {
            assert!(compute_once(&s, at(now)).await.unwrap().is_empty());
        }
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        s.shutdown().await.unwrap();
    }

    /// The forced removal of a node with an instance without volumes and one with a volume on
    /// the node: the first is placed on another node by the scheduler; the second waits, says
    /// why, keeps its volume attached; nothing is deleted, no volume record is written, no key
    /// record is written; given `compute` back, the node gets the waiting instance again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_a_force_instances_restart_elsewhere_or_wait_for_their_node() {
        let (_dir, s) = store().await;
        let ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        node(&s, "n2", &["compute"], report("active", None, None)).await;
        ctl.live.touch_at(
            crate::node_index::tests::node_uid("n1"),
            std::time::Instant::now(),
        );
        ctl.live.touch_at(
            crate::node_index::tests::node_uid("n2"),
            std::time::Instant::now(),
        );
        // A volume ready on a pool of n1, attached to `app`.
        let pool_uid = uuid::Uuid::now_v7();
        let pool = json!({
            "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": pool_uid, "generation": 1},
            "spec": {"node": "n1", "driver": "lvm", "source": "data"},
            "status": {"claimed": true, "ready": true,
                       "node_uid": crate::node_index::tests::node_uid("n1")},
        });
        s.put(
            crate::keys::storage_pool(&n("p1")).unwrap(),
            serde_json::to_vec(&pool).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        let app_uid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"app");
        let volume = json!({
            "metadata": {"name": "data", "scope": project(), "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"volume_type": "fast", "size_gib": 1},
            "status": {"phase": "ready", "pool": {"name": "p1", "uid": pool_uid}, "attached_to": app_uid},
        });
        let vkey = crate::keys::volume(&scope(), &n("data")).unwrap();
        s.put(
            vkey.clone(),
            serde_json::to_vec(&volume).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        instance(&s, "web", Some("n1"), "running", "running", 2, json!({})).await;
        let disks = json!({"disks": [{"volume": "data"}]});
        instance(&s, "app", Some("n1"), "running", "running", 2, disks).await;
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        let all = || async {
            let (rows, _) = s
                .read_prefixes(&[
                    crate::keys::all_instances().unwrap(),
                    crate::keys::all_volumes().unwrap(),
                    crate::keys::storage_pools().unwrap(),
                    crate::keys::nodes().unwrap(),
                    crate::keys::all_keys().unwrap(),
                    crate::keys::volume_keys().unwrap(),
                    removal::removals_prefix().unwrap(),
                ])
                .await
                .unwrap();
            rows.into_iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.value))
                .collect::<BTreeMap<_, _>>()
        };
        let before = all().await;
        let steps = compute_once(&s, at(200)).await.unwrap();
        assert_eq!(taken(&steps), 2, "{steps:?}");
        let after = all().await;
        // Nothing deleted; only the two instances and the removal record changed.
        assert_eq!(
            before.keys().collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>()
        );
        let changed: Vec<_> = after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .collect();
        assert_eq!(
            changed,
            vec![
                crate::keys::instance(&scope(), &n("app"))
                    .unwrap()
                    .as_str()
                    .to_owned(),
                crate::keys::instance(&scope(), &n("web"))
                    .unwrap()
                    .as_str()
                    .to_owned(),
                "platform/roleremovals/n1/compute".to_owned(),
            ]
        );
        let app = get_instance(&s, "app").await;
        assert_eq!(app.status.phase, InstancePhase::Pending);
        assert_eq!(
            app.status.message.as_deref(),
            Some(format!("{RELEASED_MESSAGE}. {WAITS_MESSAGE}").as_str())
        );
        // A round of the controller's passes: `web` goes to n2, `app` waits, its message kept.
        let world = crate::disks::disks_once(&ctl.sched).await.unwrap().0;
        crate::scheduler::schedule_once(&ctl.sched, world.as_ref())
            .await
            .unwrap();
        assert_eq!(get_instance(&s, "web").await.status.node, Some(n("n2")));
        let app = get_instance(&s, "app").await;
        assert_eq!(app.status.node, None);
        assert!(
            app.status
                .message
                .as_deref()
                .unwrap()
                .contains(WAITS_MESSAGE),
            "{app:?}"
        );
        let v: torngat_api::storage::Volume =
            serde_json::from_slice(&s.get(&vkey).await.unwrap().unwrap().value).unwrap();
        assert_eq!(
            v.status.attached_to,
            Some(app_uid),
            "its volume stays its own"
        );
        // `compute` given back to n1: `app` is placed there again.
        node(&s, "n1", &["compute"], report("active", None, None)).await;
        let world = crate::disks::disks_once(&ctl.sched).await.unwrap().0;
        crate::scheduler::schedule_once(&ctl.sched, world.as_ref())
            .await
            .unwrap();
        assert_eq!(get_instance(&s, "app").await.status.node, Some(n("n1")));
        s.shutdown().await.unwrap();
    }

    /// Repairs: a node whose role is absent with an instance on it and no record gets one opened
    /// (a role taken away before this release); one whose role is back has its removal without a
    /// force cancelled; one with a force is left for the administrator.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pass_opens_and_cancels_what_the_api_did_not() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], Value::Null).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        let steps = compute_once(&s, at(5)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Opened(n("n1"), 1)]);
        assert_eq!(record(&s, "n1").await, Some(Removal::open(1, at(5))));
        node(&s, "n1", &["compute"], Value::Null).await;
        let steps = compute_once(&s, at(6)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Cancelled(n("n1"), 1)]);
        node(&s, "n1", &[], Value::Null).await;
        let steps = compute_once(&s, at(7)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Opened(n("n1"), 2)]);
        write(
            &s,
            "n1",
            Removal::open(2, at(7))
                .with_force(at(8), None, Duration::hours(1))
                .unwrap(),
        )
        .await;
        node(&s, "n1", &["compute"], Value::Null).await;
        assert!(compute_once(&s, at(9)).await.unwrap().is_empty());
        assert!(record(&s, "n1").await.unwrap().force_waits());
        s.shutdown().await.unwrap();
    }

    /// Writes `vm`'s `node_uid` as `uid` (#181: what an instance placed on another node of the
    /// name, since removed, holds).
    async fn on_uid(s: &Store, uid: Option<uuid::Uuid>) {
        let key = crate::keys::instance(&scope(), &n("vm")).unwrap();
        let mut v: Value =
            serde_json::from_slice(&s.get(&key).await.unwrap().unwrap().value).unwrap();
        v["status"]["node_uid"] = json!(uid);
        s.put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
            .await
            .unwrap();
    }

    /// #181: an instance whose `node_uid` is not the id of its node's record (placed on another
    /// node of the name, or written before node ids) is on no node: it opens no removal of
    /// compute, and holds none open (the removal ends `done` with it there). The control: the
    /// same instance with the node's id opens one and holds it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_on_no_node_opens_and_holds_no_removal_of_compute() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], Value::Null).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        for stale in [Some(uuid::Uuid::now_v7()), None] {
            on_uid(&s, stale).await;
            assert!(
                compute_once(&s, at(5)).await.unwrap().is_empty(),
                "{stale:?}"
            );
            assert_eq!(record(&s, "n1").await, None);
        }
        // Held open: the node reports the removal `off`, and the force is due.
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        write(&s, "n1", waiting()).await;
        on_uid(&s, Some(uuid::Uuid::now_v7())).await;
        let steps = compute_once(&s, at(100)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Ended(n("n1"), 1, End::Done)]);
        // The control, on another node of its own id.
        node(&s, "n2", &[], Value::Null).await;
        instance(&s, "vm", Some("n2"), "running", "running", 2, json!({})).await;
        let steps = compute_once(&s, at(101)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Opened(n("n2"), 1)]);
        s.shutdown().await.unwrap();
    }

    /// #181: whatever takes an instance off its node clears its `node_uid` in the same write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_taken_off_its_node_loses_its_node_uid() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        instance(&s, "vm", Some("n1"), "stopped", "stopped", 2, json!({})).await;
        assert!(get_instance(&s, "vm").await.status.node_uid.is_some());
        let steps = compute_once(&s, at(1)).await.unwrap();
        assert_eq!(taken(&steps), 1, "{steps:?}");
        let vm = get_instance(&s, "vm").await;
        assert_eq!((vm.status.node, vm.status.node_uid), (None, None));
        s.shutdown().await.unwrap();
    }

    /// A due force with nothing left to force: the removal ends `done` (the node reports that
    /// removal `off` and no instance is assigned), and the force never starts (step 4 before 5).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_due_force_with_nothing_left_ends_done() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        write(&s, "n1", waiting()).await;
        let steps = compute_once(&s, at(100)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Ended(n("n1"), 1, End::Done)]);
        let r = record(&s, "n1").await.unwrap();
        assert_eq!(
            (r.force_started, r.ended),
            (None, Some((at(100), End::Done)))
        );
        s.shutdown().await.unwrap();
    }

    /// A node whose report is not `off` after its removal ended gets a new one (spec 4.6.1): the
    /// record that ended does not stop the repair.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_report_that_is_not_off_opens_a_removal_after_one_ended() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", None, None)).await;
        write(
            &s,
            "n1",
            Removal {
                ended: Some((at(1), End::Done)),
                ..Removal::open(1, at(0))
            },
        )
        .await;
        let steps = compute_once(&s, at(5)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Opened(n("n1"), 2)]);
        assert_eq!(record(&s, "n1").await, Some(Removal::open(2, at(5))));
        s.shutdown().await.unwrap();
    }

    /// The repair's open is conditioned on the node record as read: a node record deleted (or
    /// changed) since gets no removal record, so none is left for a node that is gone; as read,
    /// it is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_is_never_opened_for_a_node_deleted_meanwhile() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", None, None)).await;
        let key = crate::keys::node(&n("n1")).unwrap();
        let read = s.get(&key).await.unwrap().unwrap();
        let rec: Node = serde_json::from_slice(&read.value).unwrap();
        let open = Removal::open(1, at(1));
        s.delete(key.clone(), Precondition::None).await.unwrap();
        assert!(
            !open_with_node(&s, &rec, read.revision, None, &open)
                .await
                .unwrap()
        );
        assert_eq!(record(&s, "n1").await, None);
        node(&s, "n1", &[], report("held", None, None)).await;
        let read = s.get(&key).await.unwrap().unwrap();
        assert!(
            open_with_node(&s, &rec, read.revision, None, &open)
                .await
                .unwrap()
        );
        assert_eq!(record(&s, "n1").await, Some(open));
        s.shutdown().await.unwrap();
    }

    /// An instance that does not decode may be on the node: after a started force and the node's
    /// `swept`, the instances that decode are taken off, but the removal does not end `forced`
    /// while one does not decode (as it does not end `done`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_undecodable_instance_ends_no_forced_removal() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        s.put(
            crate::keys::instance(&scope(), &n("bad")).unwrap(),
            b"not json".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        let steps = compute_once(&s, at(200)).await.unwrap();
        assert_eq!(taken(&steps), 1, "{steps:?}");
        assert!(!record(&s, "n1").await.unwrap().is_over());
        s.shutdown().await.unwrap();
    }

    /// Removal numbers that cannot grow decide nothing, with that reason (not "cannot be read").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exhausted_removal_numbers_open_nothing_and_say_why() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", None, None)).await;
        let key = crate::keys::node(&n("n1")).unwrap();
        let v = s.get(&key).await.unwrap().unwrap();
        let rec: Node = serde_json::from_slice(&v.value).unwrap();
        let last = Removal {
            ended: Some((at(1), End::Done)),
            ..Removal::open(u64::MAX, at(0))
        };
        let mut steps = Vec::new();
        let at_read = Read {
            node: &rec,
            revision: v.revision,
            record: Some((1, last)),
            held: &[],
            unreadable: false,
        };
        let why = one_node(&s, at_read, at(5), &mut steps).await.unwrap();
        assert_eq!(why, Some("its removal numbers of compute are exhausted"));
        assert!(steps.is_empty());
        s.shutdown().await.unwrap();
    }

    /// A compute state a later release adds (here `draining`, read as `unknown`) decides nothing
    /// by itself: with `removal` and `swept` of the removal, a normal removal never ends `done`
    /// on it (only `off` ends one); after a started force it releases the instances, since
    /// `swept` does, not the state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_compute_state_ends_no_removal_and_swept_still_releases() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("draining", Some(1), Some(1))).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        for now in [10, 86_400] {
            assert!(compute_once(&s, at(now)).await.unwrap().is_empty());
        }
        assert!(!record(&s, "n1").await.unwrap().is_over());
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(
            &s,
            "n1",
            Removal::open(1, at(0))
                .with_force(at(86_400), None, Duration::ZERO)
                .unwrap(),
        )
        .await;
        let steps = compute_once(&s, at(86_401)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Started(n("n1"), 1)]);
        let steps = compute_once(&s, at(86_402)).await.unwrap();
        assert_eq!(taken(&steps), 1, "{steps:?}");
        assert_eq!(
            steps.last(),
            Some(&ComputeStep::Ended(n("n1"), 1, End::Forced))
        );
        s.shutdown().await.unwrap();
    }

    /// The node's report of the removal that just ended is not a reason for another: after a
    /// `forced` end (its report still `held`, `swept` of that number) an empty node gets no
    /// removal 2, at the next passes. A report of no number, or of another, still opens one (spec 4.6.1:
    /// `a_report_that_is_not_off_opens_a_removal_after_one_ended`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_report_of_the_removal_that_ended_opens_no_other() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        let steps = compute_once(&s, at(200)).await.unwrap();
        assert_eq!(
            steps.last(),
            Some(&ComputeStep::Ended(n("n1"), 1, End::Forced))
        );
        for now in [300, 400] {
            let steps = compute_once(&s, at(now)).await.unwrap();
            assert!(steps.is_empty(), "{steps:?}");
        }
        assert_eq!(record(&s, "n1").await.unwrap().number, 1);
        s.shutdown().await.unwrap();
    }

    /// The same after a `done` end: a report of that number not `off` since (as one stored late)
    /// opens no removal 2 on an empty node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_report_of_a_removal_done_opens_no_other() {
        let (_dir, s) = store().await;
        node(&s, "n2", &[], report("off", Some(1), None)).await;
        write(&s, "n2", Removal::open(1, at(0))).await;
        let steps = compute_once(&s, at(500)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Ended(n("n2"), 1, End::Done)]);
        node(&s, "n2", &[], report("held", Some(1), None)).await;
        for now in [600, 700] {
            let steps = compute_once(&s, at(now)).await.unwrap();
            assert!(steps.is_empty(), "{steps:?}");
        }
        assert_eq!(record(&s, "n2").await.unwrap().number, 1);
        s.shutdown().await.unwrap();
    }

    /// Instance `name` on `on`, being deleted (wanted running, never started there: `scheduled`).
    async fn deleting(s: &Store, name: &str, on: &str) {
        instance(s, name, Some(on), "running", "scheduled", 0, json!({})).await;
        let key = crate::keys::instance(&scope(), &n(name)).unwrap();
        let mut v: Value =
            serde_json::from_slice(&s.get(&key).await.unwrap().unwrap().value).unwrap();
        v["metadata"]["delete_time"] = json!("1970-01-01T00:00:00Z");
        s.put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
            .await
            .unwrap();
    }

    /// Owner's decision Q268 a: on the node's report `off` of the removal, an instance being
    /// deleted that is still assigned to the node (placed there and never started, or one that
    /// failed to start) is taken off it, so that its delete finishes; then the removal ends
    /// `done`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deleting_instance_never_started_is_taken_off_on_off() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        deleting(&s, "vm", "n1").await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        let steps = compute_once(&s, at(10)).await.unwrap();
        assert_eq!(
            steps,
            vec![
                ComputeStep::TakenOff(
                    n("n1"),
                    crate::keys::instance(&scope(), &n("vm"))
                        .unwrap()
                        .as_str()
                        .to_owned()
                ),
                ComputeStep::Ended(n("n1"), 1, End::Done),
            ]
        );
        let vm = get_instance(&s, "vm").await;
        assert_eq!(vm.status.node, None);
        assert!(vm.metadata.delete_time.is_some(), "still being deleted");
        s.shutdown().await.unwrap();
    }

    /// Only a deleting instance is taken off on `off` (option b was not chosen): one that is not
    /// being deleted stays assigned, and the removal stays open. A report of another number, a
    /// report that is not `off`, or no report, releases nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn off_releases_only_deleting_instances_and_only_for_its_number() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("off", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "scheduled", 0, json!({})).await;
        write(&s, "n1", Removal::open(1, at(0))).await;
        assert!(compute_once(&s, at(10)).await.unwrap().is_empty());
        assert_eq!(get_instance(&s, "vm").await.status.node, Some(n("n1")));
        assert!(!record(&s, "n1").await.unwrap().is_over());

        for (name, r) in [
            ("n2", Some(report("off", Some(7), None))),
            ("n3", Some(report("held", Some(1), None))),
            ("n4", None),
        ] {
            node(&s, name, &[], r.unwrap_or(Value::Null)).await;
            let vm = format!("vm-{name}");
            deleting(&s, &vm, name).await;
            write(&s, name, Removal::open(1, at(0))).await;
            let steps = compute_once(&s, at(20)).await.unwrap();
            assert!(steps.is_empty(), "{name}: {steps:?}");
            assert_eq!(get_instance(&s, &vm).await.status.node, Some(n(name)));
        }
        s.shutdown().await.unwrap();
    }

    /// After a `forced` end the node is told roles with no removal; until its agent starts again
    /// without guest paths it reports `held`, of no removal, keeping 0 instances. That report
    /// opens nothing: only a report that keeps instances, or cannot count them, is a reason to
    /// open one (spec 4.6.1, narrowed).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_report_that_keeps_no_instance_opens_nothing_after_a_forced_end() {
        let (_dir, s) = store().await;
        node(&s, "n1", &[], report("held", Some(1), None)).await;
        instance(&s, "vm", Some("n1"), "running", "running", 2, json!({})).await;
        write(&s, "n1", waiting()).await;
        compute_once(&s, at(100)).await.unwrap();
        node(&s, "n1", &[], report("held", Some(1), Some(1))).await;
        let steps = compute_once(&s, at(200)).await.unwrap();
        assert_eq!(
            steps.last(),
            Some(&ComputeStep::Ended(n("n1"), 1, End::Forced))
        );
        let guest_paths_left = json!({"state": "held", "instances": 0});
        node(&s, "n1", &[], guest_paths_left).await;
        for now in [300, 400] {
            let steps = compute_once(&s, at(now)).await.unwrap();
            assert!(steps.is_empty(), "{steps:?}");
        }
        assert_eq!(record(&s, "n1").await.unwrap().number, 1);
        // One that keeps an instance still opens the next (spec 4.6.1).
        node(&s, "n1", &[], json!({"state": "held", "instances": 1})).await;
        let steps = compute_once(&s, at(500)).await.unwrap();
        assert_eq!(steps, vec![ComputeStep::Opened(n("n1"), 2)]);
        s.shutdown().await.unwrap();
    }
}

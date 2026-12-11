//! The leader's removal pass for the member roles (role removal): it ends the wait for a removed
//! member record by writing its cleared mark (`torngat_members::cleared`), from the store's own
//! facts and the node's own report.
//!
//! In each round of the scheduler on the confirmed leader ([`crate::Controller::run_scheduler`],
//! early in the round, every 500 ms in `torngatd`): the member records and their marks are read
//! once (one linearizable view); for each removed record without a mark, its node record is read
//! and `torngat_members::removal::clears` decides:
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
use torngat_api::node::Node;
use torngat_members::cleared::{How, Mark};
use torngat_store::{NodeId, Store};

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
    let uid = cluster.map(ToString::to_string);
    let members = torngat_members::read(store).await?;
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
        let node = match store.get(&crate::keys::node(&record.node)?).await? {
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
        let report = node.status.membership.as_ref();
        let Some(how) =
            torngat_members::removal::clears(id, record, pinned, report, uid.as_deref())
        else {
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

//! The rule on what the serving program ([`Caller::Serving`]) and the scheduling program
//! ([`Caller::Scheduling`]) write of a node's record (#571), checked by the controller program beside
//! the caller's lists.
//!
//! The members of the store follow the roles and the peer address in that record. So neither makes or
//! removes a node; each writes one again only on the revision that it read, and the record it writes is
//! the one stored with a new `update_time` and the fields of the status that are the caller's, byte for
//! byte as this release writes it: for the serving program what the node reports of itself
//! ([`reported`]), for the scheduling program whether the leader hears it ([`heard`]). The roles, the
//! address, the labels, the target version and the mark of a removal are the operators' API's.
//!
//! What a node reports is the serving program's word: whether the node said it is not checked here.

use torngat_api::node::{Node, NodePhase, NodeStatus};
use torngat_store::{Store, StoreError};

use crate::customers_write::{On, Written, held};
use crate::{Caller, List};

/// The nodes' records.
const NODES: List = List {
    allowed: &["platform/nodes"],
    but: &[],
};

/// Checks each of `caller`'s `writes` that is of a node's record, on what is stored at the revision it
/// names: at another one the answer is that the condition failed, and nothing is sent.
pub(crate) async fn check(
    caller: Caller,
    store: &Store,
    writes: &[Written<'_>],
) -> Result<(), StoreError> {
    let status: fn(&NodeStatus, NodeStatus) -> NodeStatus = match caller {
        Caller::Serving => reported,
        Caller::Scheduling => heard,
        // The one writes none (its list), the other all of them.
        Caller::Tenant | Caller::Platform => return Ok(()),
    };
    for w in writes.iter().filter(|w| NODES.holds_key(w.key.as_str())) {
        let key = w.key.as_str();
        let refused = |why: &str| {
            tracing::warn!(?caller, key, why, "a write of a node's record was refused");
            StoreError::Refused(format!("{caller:?} may not write {key} so: {why}"))
        };
        let (Some(value), Some(On::Revision(revision, position))) = (w.value, &w.on) else {
            return Err(refused("condition"));
        };
        let stored = held(store, w.key, *revision, *position).await?;
        let node = |bytes| serde_json::from_slice::<Node>(bytes).map_err(|_| refused("record"));
        let (mut node, new) = (node(&stored.value)?, node(value)?);
        node.metadata.update_time = new.metadata.update_time;
        node.status = status(&node.status, new.status);
        if !serde_json::to_vec(&node).is_ok_and(|may| may == value) {
            return Err(refused("more than the caller's fields"));
        }
    }
    Ok(())
}

/// The status that the serving program may store for a node whose status is `was`, when it writes
/// `now`. Each field is named: a new one is not built until somebody says whose it is.
fn reported(was: &NodeStatus, now: NodeStatus) -> NodeStatus {
    NodeStatus {
        // A node that reports for the first time is active. What else becomes of it, its removal
        // above all, the operators' API says.
        phase: match was.phase {
            NodePhase::Provisioning | NodePhase::Joining if now.phase == NodePhase::Active => {
                NodePhase::Active
            }
            phase => phase,
        },
        // What the node says of itself.
        agent_version: now.agent_version,
        peer_protocol: now.peer_protocol,
        control_protocol: now.control_protocol,
        inventory: now.inventory,
        held_certificate_expire_time: now.held_certificate_expire_time,
        // decides-nothing: begin (let through as it is)
        host: now.host,
        // decides-nothing: end
        controller_keys: now.controller_keys,
        runs_controller: now.runs_controller,
        controller_refusal: now.controller_refusal,
        member_fault: now.member_fault,
        membership: now.membership,
        compute: now.compute,
        // What the serving program says of the report: when, from where, and that it came.
        member_fault_since: now.member_fault_since,
        membership_time: now.membership_time,
        compute_since: now.compute_since,
        control_address: now.control_address,
        reachability: now.reachability,
        // Of other records, added when a node is shown, and stored by nobody.
        certificate: None,
        member: None,
        member_error: None,
        boot: None,
        role_removals: Vec::new(),
        roles: Vec::new(),
        scheduler: None,
    }
}

/// The same for the scheduling program: whether the leader hears the node.
fn heard(was: &NodeStatus, now: NodeStatus) -> NodeStatus {
    NodeStatus {
        reachability: now.reachability,
        ..was.clone()
    }
}

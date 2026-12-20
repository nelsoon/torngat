//! Stored references to a node (#181, owner's decisions of 2026-12-05 and Q182 a, Q183 a): an
//! instance's, an image's, a storage pool's or a host network's node is its node name and that
//! node's unique id (`node_uid`), copied from the node's record when the object was placed or
//! made. The id decides: the object is on the node only while the node's record under that name
//! holds that id. A node replaced by another of the same name is another node and inherits
//! nothing. A reference without an id (an object of an earlier release), or whose id no record of
//! that name holds (its node was removed), is on no node: no node is sent it, no node may report
//! on it or get its key, and its status says why ([`why_on_no_node`]).

use std::collections::BTreeMap;

use torngat_api::Name;
use torngat_api::node::Node;
use torngat_seam::{Fence, Seam};
use torngat_store::{Condition, Key, Kv, LeadToken, Operation, StoreError, Transaction};
use uuid::Uuid;

use crate::keys;
use crate::scheduler::{ScheduleError, list_all};

/// Shown in the status of an object whose node is gone.
pub(crate) const GONE: &str =
    "placed on a node that no longer exists: delete it and create it again";

/// Shown in the status of an object of an earlier release, which names its node by name only.
pub(crate) const NO_NODE_ID: &str = "has no node id: delete it and create it again";

/// Why a reference with `node_uid` is on no node, the node record of its name holding `current`
/// (`None`: there is none, or it does not decode); `None` while it is on its node.
pub(crate) fn why_on_no_node(
    node_uid: Option<Uuid>,
    current: Option<Uuid>,
) -> Option<&'static str> {
    match node_uid {
        None => Some(NO_NODE_ID),
        Some(u) if Some(u) == current => None,
        Some(_) => Some(GONE),
    }
}

/// Whether a reference (`node`, `node_uid`) is to the node whose record is `name` with `uid`.
pub(crate) fn is_on(node: Option<&Name>, node_uid: Option<Uuid>, on: (&Name, Uuid)) -> bool {
    node_uid == Some(on.1) && node == Some(on.0)
}

/// The unique id of every node record, by node name: [`node_name`], as everywhere. `Err` for a
/// record that does not decode: unreadable, not gone ([`off`]).
pub(crate) type NodeUids = BTreeMap<Name, Result<Uuid, ()>>;

/// The node name a key under `platform/nodes` stores: its last segment. The key decides, not the
/// record's own `metadata.name`, wherever a node is looked up by name.
pub(crate) fn node_name(key: &Key) -> Option<Name> {
    Name::new(key.as_str().rsplit('/').next()?).ok()
}

/// Every node record's id ([`NodeUids`]).
pub(crate) async fn node_uids(kv: &impl Kv) -> Result<NodeUids, ScheduleError> {
    Ok(list_all(kv, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(k, v)| {
            let uid = serde_json::from_slice::<Node>(&v.value).map(|n| n.metadata.uid);
            Some((node_name(&k)?, uid.map_err(drop)))
        })
        .collect())
}

/// Why a reference (`node`, `node_uid`) is on no node, from `nodes` ([`why_on_no_node`]):
/// `Ok(None)` while it is on its node, `Err` while the record of `node` does not decode, from
/// which nothing is decided (the reference is neither on its node nor gone).
pub(crate) fn off(
    nodes: &NodeUids,
    node: &Name,
    node_uid: Option<Uuid>,
) -> Result<Option<&'static str>, ()> {
    match nodes.get(node) {
        Some(Err(())) => Err(()),
        Some(Ok(u)) => Ok(why_on_no_node(node_uid, Some(*u))),
        None => Ok(why_on_no_node(node_uid, None)),
    }
}

/// The unique id of the node record of `name`, if it has one that decodes (the tests' oracles of
/// the node index).
#[cfg(test)]
pub(crate) async fn node_uid(kv: &impl Kv, name: &Name) -> Result<Option<Uuid>, ScheduleError> {
    Ok(kv
        .get(&keys::node(name)?)
        .await?
        .and_then(|v| serde_json::from_slice::<Node>(&v.value).ok())
        .map(|n| n.metadata.uid))
}

/// What a guarded placement's write did ([`place`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placed {
    Done,
    /// The node's record changed since it was read (a report, its reachability, a role, its
    /// removal's mark, or another node under the name): nothing was written.
    NodeChanged,
    /// The object changed since it was read (with the node's record or not): nothing was written.
    ObjectChanged,
}

/// Puts `value` at `key`, an object placed on the node `node`, in one store transaction (#181,
/// owner's decision Q182 a): on the condition that the node's record is still at `node_rev`, the
/// revision at which it was read fit to take the object, and the object still at `rev`. So a
/// placement and a removal of the node exclude each other: the removal first marks the record (a
/// write, so a placement that read it before fails here), checks again what is on the node, then
/// deletes it in one write.
pub(crate) async fn place(
    kv: &impl Kv,
    node: &Name,
    node_rev: u64,
    at: (Key, u64),
    value: Vec<u8>,
) -> Result<Placed, ScheduleError> {
    let txn = guarded(keys::node(node)?, node_rev, at, value);
    placed(kv.transact(txn).await)
}

/// [`place`] pinned to `lead` ([`Seam::transact_in`], #157 PR B1, owner's decision Q340 a): the
/// write lands in that lead or never; under any other lead it is refused with
/// [`StoreError::NotLeader`] before anything is appended. Behind the scheduling caller's fence
/// with `fence`, its run and its view (#144 S2-4b, owner's decision Q402 a): refused
/// ([`StoreError::Refused`]) unless that pair's barrier is the last one taken. The scheduler's
/// placements of instances.
pub(crate) async fn place_in(
    seam: &Seam,
    lead: &LeadToken,
    fence: Fence,
    node: &Name,
    node_rev: u64,
    at: (Key, u64),
    value: Vec<u8>,
) -> Result<Placed, ScheduleError> {
    let txn = guarded(keys::node(node)?, node_rev, at, value);
    placed(seam.transact_in(lead, fence, txn).await)
}

/// The transaction of [`place`]: `value` at `key`, on the condition that the node's record (at
/// `node`) is at `node_rev` and the object at `rev`.
fn guarded(node: Key, node_rev: u64, (key, rev): (Key, u64), value: Vec<u8>) -> Transaction {
    Transaction::new(
        vec![
            Condition::Revision {
                key: node,
                revision: node_rev,
            },
            Condition::Revision {
                key: key.clone(),
                revision: rev,
            },
        ],
        vec![Operation::Put { key, value }],
    )
}

/// What the store's answer to [`guarded`] says.
fn placed(answer: Result<u64, StoreError>) -> Result<Placed, ScheduleError> {
    match answer {
        Ok(_) => Ok(Placed::Done),
        Err(StoreError::ConditionFailed { failed }) if failed.iter().any(|f| f.position == 1) => {
            Ok(Placed::ObjectChanged)
        }
        Err(StoreError::ConditionFailed { .. }) => Ok(Placed::NodeChanged),
        Err(e) => Err(e.into()),
    }
}

/// The node record of `name` and its revision, as stored now (`None`: none, or one that does not
/// decode): for a placement whose node changed, read again before its one more try.
pub(crate) async fn read_node(
    kv: &impl Kv,
    name: &Name,
) -> Result<Option<(Node, u64)>, ScheduleError> {
    Ok(kv.get(&keys::node(name)?).await?.and_then(|v| {
        let mut n = serde_json::from_slice::<Node>(&v.value).ok()?;
        // Named by its key, as everywhere ([`node_name`]).
        n.metadata.name = name.clone();
        Some((n, v.revision))
    }))
}

#[cfg(test)]
mod tests;

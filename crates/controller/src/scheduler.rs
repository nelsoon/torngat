//! Minimal scheduler: place each pending, desired-running instance on the live compute node with
//! the most free memory that can fit it, and where its volumes are or fit. Topology-aware placement
//! (claims, NUMA) comes later. An instance being deleted is never placed nor moved, and counts on
//! its node until it is removed.

use std::collections::HashMap;

use torngat_api::Name;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::node::{Node, NodePhase, Role};
use torngat_store::{MAX_LIST, Precondition, StoreError};

use crate::disks::{self, World};
use crate::{Controller, keys};

#[derive(Debug, thiserror::Error)]
pub enum ScheduleError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] torngat_store::KeyError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Reads every object under a prefix, page by page.
pub(crate) async fn list_all(
    store: &torngat_store::Store,
    prefix: &torngat_store::Prefix,
) -> Result<Vec<(torngat_store::Key, torngat_store::Versioned)>, StoreError> {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = store.list(prefix, after.as_ref(), MAX_LIST).await?;
        let full = page.len() == MAX_LIST;
        after = page.last().map(|(k, _)| k.clone());
        out.extend(page);
        if !full {
            return Ok(out);
        }
    }
}

fn node_memory_mib(n: &Node) -> u64 {
    n.status
        .inventory
        .numa_nodes
        .iter()
        .map(|z| z.memory_bytes / (1024 * 1024))
        .sum()
}

/// Most instances on one node: what a node holds of one kind (`torngat_proto::sync`). A node
/// that is full gets no more, so that it never refuses what it is sent.
pub const MAX_INSTANCES_PER_NODE: usize = torngat_proto::sync::MAX_OBJECTS_PER_KIND;

/// One scheduling pass. Returns the number of instances placed. `world` is what the disks pass
/// read; without it (an object that does not decode), instances with disks wait.
pub async fn schedule_once(
    ctl: &Controller,
    world: Option<&World>,
) -> Result<usize, ScheduleError> {
    schedule_with(ctl, world, MAX_INSTANCES_PER_NODE).await
}

/// [`schedule_once`] with at most `max_per_node` instances on a node.
async fn schedule_with(
    ctl: &Controller,
    world: Option<&World>,
    max_per_node: usize,
) -> Result<usize, ScheduleError> {
    let nodes: Vec<Node> = list_all(&ctl.store, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v.value).ok())
        .collect();
    let instances = list_all(&ctl.store, &keys::all_instances()?).await?;

    // Memory already committed per node, and how many instances each holds. An instance that
    // does not decode may be on any node: it is not counted (a full node then refuses one, which
    // its operator sees).
    let mut used: HashMap<Name, u64> = HashMap::new();
    let mut count: HashMap<Name, usize> = HashMap::new();
    let mut pending = Vec::new();
    for (k, v) in instances {
        let Ok(i) = serde_json::from_slice::<Instance>(&v.value) else {
            continue;
        };
        // One being deleted counts on its node until it is removed, and is never placed.
        match &i.status.node {
            Some(n) => {
                *used.entry(n.clone()).or_default() += i.spec.memory_mib;
                *count.entry(n.clone()).or_default() += 1;
            }
            None if i.spec.power_state == PowerState::Running
                && i.metadata.delete_time.is_none() =>
            {
                pending.push((k, v.revision, i));
            }
            None => {}
        }
    }

    let mut placed = 0;
    for (key, rev, mut inst) in pending {
        let no_disks = inst.spec.boot_disk.is_none() && inst.spec.disks.is_empty();
        let needs = match world {
            _ if no_disks => disks::Needs::default(),
            None => continue,
            Some(w) => match disks::needs(w, &inst) {
                Ok(n) => n,
                Err(problem) => {
                    disks::tell(ctl, &inst, &problem).await?;
                    continue;
                }
            },
        };
        let best = nodes
            .iter()
            .filter(|n| {
                n.spec.roles.contains(&Role::Compute)
                    && !n.spec.unschedulable
                    && n.status.phase == NodePhase::Active
                    && ctl.live.is_live(&n.metadata.name)
                    && count.get(&n.metadata.name).copied().unwrap_or(0) < max_per_node
                    && needs.node.as_ref().is_none_or(|x| *x == n.metadata.name)
                    && (needs.pending.is_empty()
                        || world.is_some_and(|w| disks::fits(w, &n.metadata.name, &needs.pending)))
            })
            .filter_map(|n| {
                let free = node_memory_mib(n)
                    .saturating_sub(used.get(&n.metadata.name).copied().unwrap_or(0));
                (free >= inst.spec.memory_mib).then_some((free, &n.metadata.name))
            })
            .max_by_key(|(free, _)| *free);
        let Some((_, node)) = best else {
            continue;
        };
        // Its volumes first: an instance on a node always has them there.
        if let (Some(w), false) = (world, no_disks)
            && let Err(problem) = disks::attach_all(ctl, w, &inst, node).await
        {
            disks::tell(ctl, &inst, &problem).await?;
            continue;
        }
        inst.status.node = Some(node.clone());
        inst.status.phase = InstancePhase::Scheduled;
        inst.metadata.etag = None;
        match ctl
            .store
            .put(key, serde_json::to_vec(&inst)?, Precondition::Revision(rev))
            .await
        {
            Ok(_) => {
                *used.entry(node.clone()).or_default() += inst.spec.memory_mib;
                *count.entry(node.clone()).or_default() += 1;
                placed += 1;
            }
            // Changed concurrently (user update or delete): next pass will see it.
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(placed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::node_index::tests::{instance, n, store};

    /// A node holds at most so many instances: a full node gets no more, the others wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_node_gets_no_more_instances() {
        let (_dir, store) = store().await;
        let ctl = Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let node = json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&n("n1"));
        for name in ["a", "b", "c"] {
            store
                .put(
                    crate::node_index::tests::ikey(name),
                    instance(name, None, &[]),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        assert_eq!(schedule_with(&ctl, None, 2).await.unwrap(), 2);
        assert_eq!(schedule_with(&ctl, None, 2).await.unwrap(), 0, "full");
        assert_eq!(schedule_with(&ctl, None, 3).await.unwrap(), 1);
        store.shutdown().await.unwrap();
    }

    /// An instance being deleted is never placed, and one on a node counts there until it is
    /// removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deleting_instance_is_never_placed_and_counts_on_its_node() {
        let (_dir, store) = store().await;
        let ctl = Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let node = json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&n("n1"));
        let deleting = |name: &str, node: Option<&str>| {
            let mut v: serde_json::Value =
                serde_json::from_slice(&instance(name, node, &[])).unwrap();
            v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
            serde_json::to_vec(&v).unwrap()
        };
        let ikey = crate::node_index::tests::ikey;
        for (name, node) in [("on", Some("n1")), ("nowhere", None)] {
            store
                .put(ikey(name), deleting(name, node), Precondition::None)
                .await
                .unwrap();
        }
        assert_eq!(schedule_with(&ctl, None, 2).await.unwrap(), 0, "not placed");
        let nowhere = store.get(&ikey("nowhere")).await.unwrap().unwrap();
        let nowhere: Instance = serde_json::from_slice(&nowhere.value).unwrap();
        assert_eq!(nowhere.status.node, None);
        // n1 holds one of two: one more fits, not two.
        for name in ["a", "b"] {
            store
                .put(ikey(name), instance(name, None, &[]), Precondition::None)
                .await
                .unwrap();
        }
        assert_eq!(schedule_with(&ctl, None, 2).await.unwrap(), 1);
        store.shutdown().await.unwrap();
    }
}

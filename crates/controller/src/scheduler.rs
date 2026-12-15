//! Minimal scheduler: place each pending, desired-running instance on the live compute node with
//! the most free memory that can fit it, and where its volumes are or fit. Topology-aware placement
//! (claims, NUMA) comes later. An instance being deleted is never placed nor moved, and counts on
//! its node until it is removed.

use std::collections::{HashMap, HashSet};

use torngat_api::Name;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::node::Node;
use torngat_store::{MAX_LIST, StoreError, Versioned};
use uuid::Uuid;

use crate::disks::{self, World};
use crate::node_refs::{self, Placed};
use crate::{Controller, keys};

mod decide;
use decide::Candidates;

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
    let nodes = read_nodes(ctl).await?;
    schedule_from(ctl, nodes, world, max_per_node).await
}

/// Each node record with the revision it was read at: a placement is written on the condition
/// that its node's record is still at that revision (#181, owner's decision Q182 a). Named by its
/// key ([`crate::node_refs::node_name`]), as everywhere a node is looked up by name.
async fn read_nodes(ctl: &Controller) -> Result<Vec<(Node, u64)>, ScheduleError> {
    Ok(list_all(&ctl.store, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(k, v)| decode_node(&k, &v))
        .collect())
}

/// The node of a record and the revision it was read at; none for a record that does not decode.
fn decode_node(key: &torngat_store::Key, v: &Versioned) -> Option<(Node, u64)> {
    let mut n: Node = serde_json::from_slice(&v.value).ok()?;
    n.metadata.name = crate::node_refs::node_name(key)?;
    Some((n, v.revision))
}

/// The pass of [`schedule_with`] from `nodes`, as [`read_nodes`] read them (a test gives it a
/// reading older than a write made since).
async fn schedule_from(
    ctl: &Controller,
    nodes: Vec<(Node, u64)>,
    world: Option<&World>,
    max_per_node: usize,
) -> Result<usize, ScheduleError> {
    let instances = list_all(&ctl.store, &keys::all_instances()?).await?;
    let Tally {
        used,
        count,
        pending,
    } = tally(&nodes, instances);
    // Who is live, asked once for the pass: the decision core takes it as data.
    let live: HashSet<Uuid> = nodes
        .iter()
        .map(|(n, _)| n.metadata.uid)
        .filter(|u| ctl.live.is_live(*u))
        .collect();
    let mut cands = Candidates::new(&nodes, used, count, &live, max_per_node);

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
        // What the instance's volumes ask of node `n`, beyond what the core decides.
        let volumes_ok = |n: &Node| -> bool {
            let (name, uid) = (&n.metadata.name, n.metadata.uid);
            needs
                .node
                .as_ref()
                .is_none_or(|(x, u)| (x, *u) == (name, uid))
                && (needs.pending.is_empty()
                    || world.is_some_and(|w| disks::fits(w, (name, uid), &needs.pending)))
        };
        let Some(pos) = cands.best(inst.spec.memory_mib, |p| volumes_ok(&nodes[p].0)) else {
            continue;
        };
        let (node, mut node_rev) = (&nodes[pos].0, nodes[pos].1);
        let (name, uid) = (&node.metadata.name, node.metadata.uid);
        // Its volumes first: an instance on a node always has them there.
        if let (Some(w), false) = (world, no_disks)
            && let Err(problem) = disks::attach_all(ctl, w, &inst, (name, uid)).await
        {
            disks::tell(ctl, &inst, &problem).await?;
            continue;
        }
        inst.status.node = Some(name.clone());
        inst.status.node_uid = Some(uid);
        inst.status.phase = InstancePhase::Scheduled;
        inst.metadata.etag = None;
        let value = serde_json::to_vec(&inst)?;
        // On the condition that the node's record is as read (#181, Q182 a). Only the record
        // changed (a report, its reachability): read again and, still the same node and still
        // fit, tried once more in this pass; otherwise the next pass places it again.
        for again in [true, false] {
            match node_refs::place(
                &ctl.store,
                name,
                node_rev,
                (key.clone(), rev),
                value.clone(),
            )
            .await?
            {
                Placed::Done => {
                    cands.assume(pos, inst.spec.memory_mib);
                    placed += 1;
                    break;
                }
                Placed::NodeChanged if again => match node_refs::read_node(&ctl.store, name).await?
                {
                    Some((n, r))
                        if n.metadata.uid == uid
                            && cands.takes_now(&n, ctl.live.is_live(uid), inst.spec.memory_mib)
                            && volumes_ok(&n) =>
                    {
                        node_rev = r;
                    }
                    _ => break,
                },
                // Changed concurrently (user update or delete; or the node, twice): next pass
                // will see it.
                Placed::NodeChanged | Placed::ObjectChanged => break,
            }
        }
    }
    Ok(placed)
}

/// What the instances of a pass say, before any placement.
struct Tally {
    /// Memory committed per node id, and how many instances each holds.
    used: HashMap<Uuid, u64>,
    count: HashMap<Uuid, usize>,
    /// The instances to place, in key order, with their revision.
    pending: Vec<(torngat_store::Key, u64, Instance)>,
}

/// Counts what is on each node, by the node's id (#181): an instance on no node counts on none.
/// An instance that does not decode may be on any node: it is not counted (a full node then
/// refuses one, which its operator sees).
fn tally(nodes: &[(Node, u64)], instances: Vec<(torngat_store::Key, Versioned)>) -> Tally {
    let uids: HashMap<&Name, Uuid> = nodes
        .iter()
        .map(|(n, _)| (&n.metadata.name, n.metadata.uid))
        .collect();
    let mut t = Tally {
        used: HashMap::new(),
        count: HashMap::new(),
        pending: Vec::new(),
    };
    for (k, v) in instances {
        let Ok(i) = serde_json::from_slice::<Instance>(&v.value) else {
            continue;
        };
        // One being deleted counts on its node until it is removed, and is never placed. One on
        // no node is neither counted nor placed again: its status says why (the disks pass).
        match &i.status.node {
            Some(n) => {
                if let Some(u) = i.status.node_uid.filter(|u| uids.get(n) == Some(u)) {
                    *t.used.entry(u).or_default() += i.spec.memory_mib;
                    *t.count.entry(u).or_default() += 1;
                }
            }
            None if i.spec.power_state == PowerState::Running
                && i.metadata.delete_time.is_none() =>
            {
                t.pending.push((k, v.revision, i));
            }
            None => {}
        }
    }
    t
}

#[cfg(test)]
mod oracle;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use serde_json::json;
    use torngat_api::node::NodePhase;
    use torngat_store::Precondition;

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
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid("n1"), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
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
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid("n1"), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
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

    /// Puts node `name` with `spec`, active, live and with room, as the controller has it.
    async fn put_node(ctl: &Controller, name: &str, spec: serde_json::Value) {
        put_node_reporting(ctl, name, spec, json!({"state": "active"})).await;
    }

    /// [`put_node`], the node reporting `compute` of its compute side (`null`: nothing).
    async fn put_node_reporting(
        ctl: &Controller,
        name: &str,
        spec: serde_json::Value,
        compute: serde_json::Value,
    ) {
        let node = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid(name), "generation": 1},
            "spec": spec,
            "status": {"phase": "active", "compute": compute, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        ctl.store
            .put(
                keys::node(&n(name)).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        ctl.live.touch(&crate::node_index::tests::caller(name));
    }

    async fn controller() -> (tempfile::TempDir, Controller) {
        let (dir, store) = store().await;
        let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        (dir, Controller::new(store, key))
    }

    async fn put_instance(ctl: &Controller, name: &str, value: Vec<u8>) {
        let key = crate::node_index::tests::ikey(name);
        ctl.store.put(key, value, Precondition::None).await.unwrap();
    }

    /// The node instance `name` is on.
    async fn on(ctl: &Controller, name: &str) -> Option<Name> {
        let key = crate::node_index::tests::ikey(name);
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Instance>(&v.value)
            .unwrap()
            .status
            .node
    }

    /// #167 PR 5: a node made `ineligible` gets no new instance, and the instance it has stays on
    /// it; opened again, it takes the one that waited.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ineligible_node_gets_no_new_instance_and_keeps_its_own() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "placement": "ineligible"});
        put_node(&ctl, "n1", closed).await;
        put_instance(&ctl, "kept", instance("kept", Some("n1"), &[])).await;
        put_instance(&ctl, "new", instance("new", None, &[])).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "new").await, None);
        assert_eq!(on(&ctl, "kept").await, Some(n("n1")));
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "new").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: `compute` made `ineligible` on a node gets it no new instance; another node whose
    /// `compute` is eligible takes it. (Image imports still go to the node: `tests/images.rs`
    /// `an_ineligible_compute_role_still_gets_imports`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ineligible_compute_role_gets_no_new_instance() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}});
        put_node(&ctl, "n1", closed).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n2")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: a node record that cannot be read (here a placement word this release does not
    /// know, as a later release could write) closes its node: no new instance goes there. The same
    /// node, readable, takes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_whose_record_cannot_be_read_gets_no_instance() {
        let (_dir, ctl) = controller().await;
        let unknown = json!({"roles": ["compute"], "placement": "draining"});
        put_node(&ctl, "n1", unknown).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5: a node whose record is gone (the live table still knows it) gets no new
    /// instance; its record put back, it takes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_with_no_record_gets_no_instance() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        let key = keys::node(&n("n1")).unwrap();
        ctl.store.delete(key, Precondition::None).await.unwrap();
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #167 PR 5 (case 29): an instance of an `ineligible` node that its owner starts again stays
    /// on that node: the scheduler places only instances that have none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_started_again_stays_on_its_ineligible_node() {
        let (_dir, ctl) = controller().await;
        let closed = json!({"roles": ["compute"], "placement": "ineligible",
            "role_placement": {"compute": "ineligible"}});
        put_node(&ctl, "n1", closed).await;
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        // Stopped on n1, then wanted running again.
        let mut v: serde_json::Value =
            serde_json::from_slice(&instance("vm", Some("n1"), &[])).unwrap();
        v["status"]["phase"] = json!("stopped");
        v["spec"]["power_state"] = json!("running");
        put_instance(&ctl, "vm", serde_json::to_vec(&v).unwrap()).await;
        assert_eq!(schedule_once(&ctl, None).await.unwrap(), 0);
        assert_eq!(on(&ctl, "vm").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// Whether one pass places a new instance on `n1`, which holds `compute`, is live and has room,
    /// and reports `compute` (`null`: nothing). The pass never writes the node record: its stored
    /// value and revision are the same after it, and a pass that places nothing writes nothing at
    /// all (the derived placement is computed, never written).
    async fn places(compute: serde_json::Value) -> bool {
        let (_dir, ctl) = controller().await;
        put_node_reporting(&ctl, "n1", json!({"roles": ["compute"]}), compute).await;
        put_instance(&ctl, "vm", instance("vm", None, &[])).await;
        let key = keys::node(&n("n1")).unwrap();
        let before = ctl.store.get(&key).await.unwrap().unwrap();
        let writes = ctl.store.op_counts().1;
        let placed = schedule_once(&ctl, None).await.unwrap() == 1;
        let after = ctl.store.get(&key).await.unwrap().unwrap();
        assert_eq!(
            (after.revision, &after.value),
            (before.revision, &before.value)
        );
        assert_eq!(ctl.store.op_counts().1 - writes, u64::from(placed));
        assert_eq!(on(&ctl, "vm").await.is_some(), placed);
        ctl.store.shutdown().await.unwrap();
        placed
    }

    /// The compute report `active` with `error`.
    fn erring(error: &str) -> serde_json::Value {
        json!({"state": "active", "error": error})
    }

    /// The node record `n1` holding `compute` and reporting `compute`, as the scheduler reads it.
    fn compute_node(compute: serde_json::Value) -> Node {
        serde_json::from_value(json!({
            "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active", "compute": compute},
        }))
        .unwrap()
    }

    /// #167 PR 6 (cases 34, 55): `compute` given and not `ready` yet, its report absent, `off` or
    /// `held`: nothing is placed; `active`, it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_placed_on_a_compute_role_that_is_starting() {
        for report in [
            serde_json::Value::Null,
            json!({"state": "off", "instances": 0}),
            json!({"state": "held", "instances": 0}),
        ] {
            assert!(!places(report.clone()).await, "{report}");
        }
        assert!(places(json!({"state": "active", "instances": 0})).await);
    }

    /// #167 PR 6, the derived placement: the scheduler places by one function of `api/` on the
    /// node record (`Node::takes_instances`), only on a `ready` role, and a pass writes nothing
    /// on the node record ([`places`]).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_derived_placement_is_never_written() {
        for (report, ready) in [
            (json!({"state": "active"}), true),
            (serde_json::Value::Null, false),
            (erring("no_acceleration"), false),
            (json!({"state": "draining"}), false),
        ] {
            assert_eq!(compute_node(report.clone()).takes_instances(), ready);
            assert_eq!(places(report.clone()).await, ready, "{report}");
        }
    }

    /// #167 PR 6 (owner's decision Q255 b, cases 33, 35): a node that reports no hardware
    /// acceleration gets no new instance; once its report loses the error, it does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_instance_is_placed_on_a_node_that_reports_no_acceleration() {
        assert!(!places(erring(torngat_api::node::COMPUTE_ERROR_NO_ACCELERATION)).await);
        assert!(places(json!({"state": "active"})).await);
    }

    /// #167 PR 6 (case 36): an error token this release does not know closes the node too, and is
    /// shown as it came.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_error_token_of_a_later_release_closes_and_is_shown() {
        assert!(!places(erring("no_iommu2")).await);
        let h = compute_node(erring("no_iommu2"))
            .health_of(torngat_api::node::Role::Compute)
            .unwrap();
        assert_eq!(h.state, torngat_api::node::HealthState::Error);
        assert_eq!(h.reason.as_deref(), Some("no_iommu2"));
    }

    /// #167 PR 6 (case 38): a compute state of a later release (read as `unknown`) closes the node
    /// to new instances and releases nothing: a removal of `compute` it reports for does not end
    /// on it (only `off` ends one `done`; RR-6's own test,
    /// `a_later_compute_state_ends_no_removal_and_swept_still_releases`, has the rest).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_compute_state_closes_and_releases_nothing() {
        use torngat_api::node::Role;
        use torngat_members::removal;
        assert!(!places(json!({"state": "draining"})).await);
        let (_dir, ctl) = controller().await;
        let later = json!({"state": "draining", "instances": 0, "removal": 1});
        put_node_reporting(&ctl, "n2", json!({"roles": []}), later).await;
        let now = time::OffsetDateTime::now_utc();
        let open = removal::Removal::open(1, now);
        removal::change(&ctl.store, &n("n2"), Role::Compute, |_| Some(open.clone()))
            .await
            .unwrap();
        let steps = crate::removals::compute_once(&ctl.store, now + time::Duration::days(2))
            .await
            .unwrap();
        assert!(steps.is_empty(), "{steps:?}");
        let key = removal::removal_key(&n("n2"), Role::Compute).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        assert!(!removal::decode_removal(&v.value).unwrap().is_over());
        ctl.store.shutdown().await.unwrap();
    }

    /// The node instance `name` is on, by its id (#181).
    async fn on_uid(ctl: &Controller, name: &str) -> Option<uuid::Uuid> {
        let key = crate::node_index::tests::ikey(name);
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Instance>(&v.value)
            .unwrap()
            .status
            .node_uid
    }

    /// #181: a pass reads the nodes once and each placement is written on the condition that its
    /// node's record is still as read. `compute` taken away since (the record written), a pass
    /// from the older reading places nothing there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_placed_from_a_reading_older_than_the_loss_of_compute() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(&ctl).await.unwrap();
        put_node(&ctl, "n1", json!({"roles": []})).await;
        assert_eq!(schedule_from(&ctl, read, None, 2).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        assert_eq!(on_uid(&ctl, "a").await, None);
        ctl.store.shutdown().await.unwrap();
    }

    /// #181: a placement and a node's removal exclude each other. The removal marks the record
    /// first; a pass that read the node before the mark places nothing on it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placement_racing_a_removal_is_refused() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(&ctl).await.unwrap();
        let key = keys::node(&n("n1")).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        let mut node: Node = serde_json::from_slice(&v.value).unwrap();
        node.status.phase = NodePhase::Decommissioned;
        ctl.store
            .put(
                key,
                serde_json::to_vec(&node).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        assert_eq!(schedule_from(&ctl, read, None, 2).await.unwrap(), 0);
        assert_eq!(on(&ctl, "a").await, None);
        ctl.store.shutdown().await.unwrap();
    }

    /// #181: a node's record rewritten by its report alone (same node, still fit) fails the
    /// placement's condition; the pass reads the node again and places in the same pass, with the
    /// node's id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placement_is_tried_again_when_its_node_only_reported() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(&ctl).await.unwrap();
        put_node_reporting(
            &ctl,
            "n1",
            json!({"roles": ["compute"]}),
            json!({"state": "active", "instances": 0}),
        )
        .await;
        assert_eq!(schedule_from(&ctl, read, None, 2).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        assert_eq!(
            on_uid(&ctl, "a").await,
            Some(crate::node_index::tests::node_uid("n1"))
        );
        ctl.store.shutdown().await.unwrap();
    }
}

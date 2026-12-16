//! Minimal scheduler: place each pending, desired-running instance on the live compute node with
//! the most free memory that can fit it, and where its volumes are or fit. Topology-aware placement
//! (claims, NUMA) comes later. An instance being deleted is never placed nor moved, and counts on
//! its node until it is removed.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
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
    /// The task of a placement's write did not end (a panic): its outcome is unknown.
    #[error("a placement's write did not end: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Reads every object under a prefix, page by page.
pub(crate) async fn list_all(
    store: &impl torngat_store::Kv,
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

/// Most placements written and not answered yet on a controller (#157, owner's decision Q297 a+):
/// the store groups writes made together into one disk sync, so a pass no longer waits for each.
/// The lab run of #157 picks the value.
const WINDOW: usize = 64;

/// A controller's placement writes not answered yet, across passes: each holds one of
/// [`WINDOW`] permits until its store call ends. A pass waits for all of them before it reads the
/// instances, so that it counts on each node what the earlier passes placed there, also those of
/// a pass stopped with writes in flight (whose writes are left to end, not stopped: one stopped
/// could still land after the next pass read, and that pass would count its room as free).
///
/// Limit: a write whose store call ended with an unknown outcome (`Unavailable` when the store
/// does not commit within its write timeout, or `Closed`, `Raft`, `Io`) has given its permit back
/// and can still commit after the next pass read the instances: that pass counts its room as
/// free, and a node can get more than its memory or its count. Up to [`WINDOW`] writes can be in
/// that state (one before #157). #157 PR B closes it: the room stays assumed until the view has
/// applied the write's revision, and the view is rebuilt after a barrier write.
///
/// The wait holds the whole leader round. A write's permit is held for its store write (at most
/// the store's write timeout) and, after a first try refused because its node's record changed,
/// for the read of that record again (at most the store's read timeout), so the wait is at most
/// the write timeout plus the read timeout.
#[derive(Debug, Clone)]
pub(crate) struct Placing(Arc<Semaphore>);

impl Default for Placing {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(WINDOW)))
    }
}

impl Placing {
    /// Once every write taken before is answered.
    async fn answered(&self) {
        // Never closed: an error cannot happen, and would only mean there is nothing to wait for.
        let _all = self.0.acquire_many(WINDOW as u32).await;
    }

    /// A place for one more write, once there is one.
    async fn permit(&self) -> Option<OwnedSemaphorePermit> {
        self.0.clone().acquire_owned().await.ok()
    }
}

/// The pass of [`schedule_with`] from `nodes`, as [`read_nodes`] read them (a test gives it a
/// reading older than a write made since).
///
/// Memory decides where, the store decides whether (#157): a placement counts on its node from
/// its decision on ([`Candidates::assume`]), its write goes out at once, and the next instance is
/// decided while it is in flight, up to [`WINDOW`] of them. Each write is still the one guarded
/// transaction of [`node_refs::place`], so a placement and a node's removal exclude each other
/// however many are in flight. A write refused gives its room back ([`Candidates::release`]). A
/// replica that no longer takes itself for the leader decides no more; what it wrote lands under
/// its conditions, or not at all. A store error ends the pass once the writes in flight are
/// answered. A pass stopped (its task aborted) leaves its writes to be answered ([`Placing`]);
/// each instance is placed once or not at all, and the next pass reads them once they are. Limit
/// ([`Placing`]): a write answered with an unknown outcome can still land after the next pass
/// read, which then counts its room as free; #157 PR B closes it.
async fn schedule_from(
    ctl: &Controller,
    nodes: Vec<(Node, u64)>,
    world: Option<&World>,
    max_per_node: usize,
) -> Result<usize, ScheduleError> {
    // `world` (the disks pass's reading) was read before this wait. The wait does not make it
    // staler for what it is used for here: the writes waited for change instance records only,
    // and the pass reads only volumes, pools and types from `world`.
    ctl.placing.answered().await;
    let instances = list_all(&ctl.store, &keys::all_instances()?).await?;
    let Tally {
        used,
        count,
        pending,
    } = tally(&nodes, instances);
    let mut burst = Burst {
        ctl,
        nodes: &nodes,
        world,
        cands: Candidates::new(&nodes, used, count, max_per_node),
        writes: JoinSet::new(),
        placed: 0,
        failed: None,
    };
    for (key, rev, mut inst) in pending {
        while burst.writes.len() >= WINDOW {
            burst.settle().await;
        }
        if burst.failed.is_some() || !ctl.store.believes_leader() {
            break;
        }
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
        let mem = inst.spec.memory_mib;
        let Some(pos) = burst.cands.best(mem, |p| {
            // Liveness is asked now, for this decision, and not kept from before.
            ctl.live.is_live(nodes[p].0.metadata.uid) && volumes_ok(world, &needs, &nodes[p].0)
        }) else {
            continue;
        };
        let (node, node_rev) = (&nodes[pos].0, nodes[pos].1);
        let (name, uid) = (&node.metadata.name, node.metadata.uid);
        // Its volumes first: an instance on a node always has them there. `attach_all` is awaited
        // here, one instance at a time (#157, owner's decision Q300 a); the placement write that
        // follows goes into the window like any other, so one instance's placement may still be
        // in flight while the next instance's `attach_all` runs.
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
        burst.cands.assume(pos, mem);
        let w = Write {
            pos,
            mem,
            key,
            rev,
            value,
            needs,
            again: true,
        };
        burst.write(node_rev, w).await;
    }
    while !burst.writes.is_empty() {
        burst.settle().await;
    }
    match burst.failed.take() {
        Some(e) => Err(e),
        None => Ok(burst.placed),
    }
}

/// Whether what an instance's volumes ask (`needs`) allows node `n`, beyond what the core decides.
fn volumes_ok(world: Option<&World>, needs: &disks::Needs, n: &Node) -> bool {
    let (name, uid) = (&n.metadata.name, n.metadata.uid);
    needs
        .node
        .as_ref()
        .is_none_or(|(x, u)| (x, *u) == (name, uid))
        && (needs.pending.is_empty()
            || world.is_some_and(|w| disks::fits(w, (name, uid), &needs.pending)))
}

/// A placement decided and counted on its node, its write in flight.
struct Write {
    /// Its node, by position in the pass's reading.
    pos: usize,
    /// The instance's memory, MiB, as counted on the node.
    mem: u64,
    /// The instance, the revision it was read at, and its value placed.
    key: torngat_store::Key,
    rev: u64,
    value: Vec<u8>,
    needs: disks::Needs,
    /// Whether "node changed" may be tried once more.
    again: bool,
}

/// What a placement's write gave.
enum Answer {
    Placed(Placed),
    /// The node's record changed: the record of its name, read again (none: gone, or it does not
    /// decode).
    NodeRead(Option<Box<(Node, u64)>>),
}

/// The placements of one pass, and their writes in flight.
struct Burst<'a> {
    ctl: &'a Controller,
    nodes: &'a [(Node, u64)],
    world: Option<&'a World>,
    cands: Candidates,
    /// Left to end if the pass is dropped ([`Placing`]).
    writes: JoinSet<(Write, Result<Answer, ScheduleError>)>,
    placed: usize,
    /// The first error: nothing more is decided.
    failed: Option<ScheduleError>,
}

impl Drop for Burst<'_> {
    fn drop(&mut self) {
        self.writes.detach_all();
    }
}

impl Burst<'_> {
    /// Sends `w`'s write, once the controller has fewer than [`WINDOW`] in flight, on the
    /// condition that its node's record is still at `node_rev` (#181, Q182 a); a first try whose
    /// node's record changed reads that record again.
    async fn write(&mut self, node_rev: u64, w: Write) {
        let permit = self.ctl.placing.permit().await;
        let store = self.ctl.store.clone();
        let name = self.nodes[w.pos].0.metadata.name.clone();
        self.writes.spawn(async move {
            let _permit = permit;
            let at = (w.key.clone(), w.rev);
            let answer = match node_refs::place(&store, &name, node_rev, at, w.value.clone()).await
            {
                Ok(Placed::NodeChanged) if w.again => node_refs::read_node(&store, &name)
                    .await
                    .map(|read| Answer::NodeRead(read.map(Box::new))),
                placed => placed.map(Answer::Placed),
            };
            (w, answer)
        });
    }

    /// Takes the next answer. Only the node's record changed (a report, its reachability), and
    /// still the same node and still fit: tried once more in this pass. Otherwise the room is given
    /// back, and the next pass sees the instance again (changed by its user, or still pending).
    async fn settle(&mut self) {
        let Some(joined) = self.writes.join_next().await else {
            return;
        };
        let (w, answer) = match joined {
            Ok(done) => done,
            Err(e) => {
                self.failed.get_or_insert(e.into());
                return;
            }
        };
        let read = match answer {
            Ok(Answer::Placed(Placed::Done)) => {
                self.placed += 1;
                return;
            }
            Ok(Answer::NodeRead(read)) => read.map(|b| *b),
            Ok(Answer::Placed(_)) => None,
            Err(e) => {
                self.failed.get_or_insert(e);
                None
            }
        };
        self.cands.release(w.pos, w.mem);
        let uid = self.nodes[w.pos].0.metadata.uid;
        if let Some((n, r)) = read
            && self.failed.is_none()
            && n.metadata.uid == uid
            && self.cands.takes_now(&n, self.ctl.live.is_live(uid), w.mem)
            && volumes_ok(self.world, &w.needs, &n)
        {
            self.cands.assume(w.pos, w.mem);
            self.write(r, Write { again: false, ..w }).await;
        }
    }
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

    /// [`controller`], its store's reads and writes answered within 60 s: a test may hold the
    /// apply for longer than the store's read or write timeout.
    async fn patient_controller() -> (tempfile::TempDir, Controller) {
        let (dir, store) = store().await;
        let long = std::time::Duration::from_secs(60);
        let store = store.with_timeouts(long, long);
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

    /// Waits until the store was asked `writes` writes in all (refused ones included), before
    /// `by`. Whether it was.
    async fn until_writes(
        store: &torngat_store::Store,
        writes: u64,
        by: tokio::time::Instant,
    ) -> bool {
        while store.op_counts().1 < writes {
            if tokio::time::Instant::now() >= by {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        true
    }

    /// #157: a pass sends its placements without waiting for each answer. With the store's apply
    /// held, all three are written before the first is answered; once it goes on, all three are
    /// placed, one write each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn placements_are_written_before_the_first_is_answered() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        for name in ["a", "b", "c"] {
            put_instance(&ctl, name, instance(name, None, &[])).await;
        }
        let read = read_nodes(&ctl).await.unwrap();
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        ctl.store.stall_apply_until(held).unwrap();
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(&ctl, read, None, 1000).await.unwrap() }
        });
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 3, by).await,
            "{} of 3 placements written while none is answered",
            ctl.store.op_counts().1 - writes
        );
        assert!(!pass.is_finished(), "answered while the apply was held");
        assert_eq!(pass.await.unwrap(), 3);
        assert_eq!(ctl.store.op_counts().1 - writes, 3);
        for name in ["a", "b", "c"] {
            assert_eq!(on(&ctl, name).await, Some(n("n1")), "{name}");
        }
        ctl.store.shutdown().await.unwrap();
    }

    /// #181 with #157 (spec case 2): ten placements decided from a reading taken before the node's
    /// removal marked its record are all in flight together, and all ten are refused: the record
    /// read again shows the node unfit, nothing lands after the mark, and every instance waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ten_placements_in_flight_are_refused_after_the_removals_mark() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        let names: Vec<String> = (0..10).map(|i| format!("i{i}")).collect();
        for name in &names {
            put_instance(&ctl, name, instance(name, None, &[])).await;
        }
        let read = read_nodes(&ctl).await.unwrap();
        // The removal's mark (as `a_placement_racing_a_removal_is_refused`).
        let key = keys::node(&n("n1")).unwrap();
        let v = ctl.store.get(&key).await.unwrap().unwrap();
        let mut node: Node = serde_json::from_slice(&v.value).unwrap();
        node.status.phase = NodePhase::Decommissioned;
        let marked = ctl
            .store
            .put(
                key.clone(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        ctl.store.stall_apply_until(held).unwrap();
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(&ctl, read, None, 1000).await.unwrap() }
        });
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 10, by).await,
            "{} of 10 placements in flight together",
            ctl.store.op_counts().1 - writes
        );
        assert_eq!(pass.await.unwrap(), 0);
        // Ten writes, all refused: none tried again on a node unfit.
        assert_eq!(ctl.store.op_counts().1 - writes, 10);
        for name in &names {
            assert_eq!(on(&ctl, name).await, None, "{name}");
            assert_eq!(on_uid(&ctl, name).await, None, "{name}");
        }
        assert_eq!(ctl.store.get(&key).await.unwrap().unwrap().revision, marked);
        ctl.store.shutdown().await.unwrap();
    }

    /// Puts node `name` with `mem_mib` of memory, `compute`, active and live.
    async fn put_node_of(ctl: &Controller, name: &str, mem_mib: u64) {
        let node = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": crate::node_index::tests::node_uid(name), "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": mem_mib << 20}]}},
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

    /// The nodes of a burst, their memory (MiB), and most instances on one: 32, 40 (by count) and
    /// 16 instances of 64 MiB, 88 in all.
    const BURST_NODES: [(&str, u64); 3] = [("n1", 2048), ("n2", 4096), ("n3", 1024)];
    const BURST_MAX: usize = 40;
    /// Instances of a burst (of 64 MiB each, [`instance`]): all fit.
    const BURST: usize = 80;

    /// Every instance of a burst, by name, as a store has it at its end: each on one node, and no
    /// node over its memory or its count. Also that the changes `placed` saw (by instance, how many
    /// writes put it on a node) place each once.
    async fn check_burst(store: &torngat_store::Store, placed: &HashMap<String, usize>) {
        let mut on_node: HashMap<Uuid, (u64, usize)> = HashMap::new();
        for i in 0..BURST {
            let name = format!("i{i:03}");
            let v = store
                .get(&crate::node_index::tests::ikey(&name))
                .await
                .unwrap()
                .unwrap();
            let inst: Instance = serde_json::from_slice(&v.value).unwrap();
            let uid = inst.status.node_uid.expect("an instance lost");
            let node = inst.status.node.unwrap();
            assert_eq!(uid, crate::node_index::tests::node_uid(node.as_str()));
            let e = on_node.entry(uid).or_default();
            e.0 += inst.spec.memory_mib;
            e.1 += 1;
            assert_eq!(
                placed.get(&name),
                Some(&1),
                "{name}: placed {:?} times",
                placed.get(&name)
            );
        }
        for (name, mem) in BURST_NODES {
            let (used, count) = on_node
                .get(&crate::node_index::tests::node_uid(name))
                .copied()
                .unwrap_or_default();
            assert!(
                used <= mem && count <= BURST_MAX,
                "{name}: {used} MiB, {count}"
            );
        }
    }

    /// Counts, from a watch of the instances, the writes that put each on a node.
    fn count_placements(events: &[torngat_store::Event], placed: &mut HashMap<String, usize>) {
        for ev in events {
            let Some(value) = &ev.value else { continue };
            if let Ok(i) = serde_json::from_slice::<Instance>(value)
                && i.status.node.is_some()
            {
                *placed.entry(i.metadata.name.to_string()).or_default() += 1;
            }
        }
    }

    /// Takes every change the watch has until none comes for `quiet`.
    async fn drain(
        watch: &mut torngat_store::Watch,
        quiet: std::time::Duration,
        placed: &mut HashMap<String, usize>,
    ) {
        while let Ok(group) = tokio::time::timeout(quiet, watch.next_group()).await {
            count_placements(&group.unwrap(), placed);
        }
    }

    /// #157, spec 2.6: a pass stopped in the middle of a burst (its task aborted after a number of
    /// writes chosen by the seed, with writes in flight: for half of the seeds the store's apply is
    /// held), then passes run again: every instance is on exactly one node, placed by exactly one
    /// write, and no node holds more than its memory or its count.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_instance_is_placed_twice_or_lost_when_the_scheduler_is_stopped_mid_burst() {
        let mut mid_burst = 0;
        for seed in 0..8u64 {
            let mut rng = torngat_store::testnet::SplitMix64::new(seed);
            let (_dir, ctl) = patient_controller().await;
            for (name, mem) in BURST_NODES {
                put_node_of(&ctl, name, mem).await;
            }
            for i in 0..BURST {
                let name = format!("i{i:03}");
                put_instance(&ctl, &name, instance(&name, None, &[])).await;
            }
            let mut watch = ctl.store.watch(keys::all_instances().unwrap());
            // Held, the pass writes a window's worth and waits.
            let held = seed % 2 == 1;
            let stop_after = 1 + rng.below(if held { WINDOW } else { BURST } as u64);
            let writes = ctl.store.op_counts().1;
            let until = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            if held {
                ctl.store.stall_apply_until(until).unwrap();
            }
            let pass = tokio::spawn({
                let ctl = ctl.clone();
                async move { schedule_with(&ctl, None, BURST_MAX).await }
            });
            let by = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            assert!(
                until_writes(&ctl.store, writes + stop_after, by).await,
                "seed {seed}: {stop_after} writes never made"
            );
            // Counted only while held: an apply that went on may have let the pass end.
            if held && tokio::time::Instant::now() < until {
                assert!(!pass.is_finished(), "seed {seed}: answered while held");
                mid_burst += usize::from(!pass.is_finished());
            }
            pass.abort();
            let _ = pass.await;
            // Passes again until nothing is left (the first ones may still meet writes of the
            // stopped one that land).
            for _ in 0..10 {
                if schedule_with(&ctl, None, BURST_MAX).await.unwrap() == 0 {
                    break;
                }
            }
            let mut placed = HashMap::new();
            drain(
                &mut watch,
                std::time::Duration::from_millis(300),
                &mut placed,
            )
            .await;
            check_burst(&ctl.store, &placed).await;
            ctl.store.shutdown().await.unwrap();
        }
        // At least every held seed was stopped with its writes in flight.
        assert!(mid_burst >= 4, "{mid_burst} of 8 passes stopped mid-burst");
    }

    /// #157, spec 2.6 (case 6): the same across a real change of leader on three replicas. The
    /// leader's pass is in the middle of a burst, its apply held so that none of its writes is
    /// answered, when it is cut off from the others; it goes on deciding, deposed, while the new
    /// leader's passes place what is left. Once the old one is back: every instance on exactly one
    /// node, placed by one write, no node over its memory or its count.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_instance_is_placed_twice_or_lost_across_a_change_of_leader() {
        use torngat_store::testnet::TestNet;
        use torngat_store::{Store, default_config};
        for seed in 0..3u64 {
            let mut rng = torngat_store::testnet::SplitMix64::new(seed);
            let net = TestNet::default();
            let dirs: Vec<tempfile::TempDir> =
                (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
            let mut stores = Vec::new();
            for (i, d) in dirs.iter().enumerate() {
                let id = i as u64 + 1;
                let s = Store::open(d.path(), id, default_config(), net.factory(id))
                    .await
                    .unwrap();
                net.register(id, s.raft().clone());
                stores.push(s);
            }
            stores[0]
                .initialize(
                    (1..=3)
                        .map(|id| (id, torngat_store::Node::default()))
                        .collect(),
                )
                .await
                .unwrap();
            let leader = |not: Option<u64>| {
                let stores = stores.clone();
                async move {
                    tokio::time::timeout(std::time::Duration::from_secs(30), async {
                        loop {
                            if let Some(s) = stores
                                .iter()
                                .find(|s| s.believes_leader() && Some(s.id()) != not)
                            {
                                return s.clone();
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    })
                    .await
                    .expect("a leader")
                }
            };
            let first = leader(None).await;
            // Its writes give up after 2 s, so that the deposed pass ends within the test.
            let old = Controller::new(
                first.clone().with_timeouts(
                    std::time::Duration::from_secs(2),
                    std::time::Duration::from_secs(2),
                ),
                Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
            );
            for (name, mem) in BURST_NODES {
                put_node_of(&old, name, mem).await;
            }
            for i in 0..BURST {
                let name = format!("i{i:03}");
                put_instance(&old, &name, instance(&name, None, &[])).await;
            }
            // A replica that keeps a majority, whichever of the two leads next.
            let follower = stores.iter().find(|s| s.id() != first.id()).unwrap();
            let mut watch = follower.watch(keys::all_instances().unwrap());
            let stop_after = 1 + rng.below(WINDOW as u64);
            let writes = first.op_counts().1;
            let held = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            first.stall_apply_until(held).unwrap();
            let pass = tokio::spawn({
                let old = old.clone();
                async move { schedule_with(&old, None, BURST_MAX).await }
            });
            let by = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            assert!(
                until_writes(&first, writes + stop_after, by).await,
                "seed {seed}"
            );
            net.isolate(first.id());
            assert!(
                !pass.is_finished(),
                "seed {seed}: the burst ended before its leader was cut off"
            );
            let next = leader(Some(first.id())).await;
            let new = Controller::new(
                next.clone(),
                Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
            );
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                for (name, _) in BURST_NODES {
                    new.live.touch(&crate::node_index::tests::caller(name));
                }
                // Its first reads can be refused while it takes over.
                if let Ok(0) = schedule_with(&new, None, BURST_MAX).await {
                    let mut all = true;
                    for i in 0..BURST {
                        let key = crate::node_index::tests::ikey(&format!("i{i:03}"));
                        let v = next.get(&key).await.unwrap().unwrap();
                        all &= serde_json::from_slice::<Instance>(&v.value)
                            .unwrap()
                            .status
                            .node
                            .is_some();
                    }
                    if all {
                        break;
                    }
                }
                assert!(
                    tokio::time::Instant::now() < end,
                    "seed {seed}: never all placed"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            // The deposed pass ends: on its writes' unknown outcome, or once its replica knows it
            // no longer leads.
            tokio::time::timeout(std::time::Duration::from_secs(20), pass)
                .await
                .expect("the deposed pass ends")
                .unwrap()
                .ok();
            net.heal();
            let mut placed = HashMap::new();
            drain(
                &mut watch,
                std::time::Duration::from_millis(500),
                &mut placed,
            )
            .await;
            check_burst(&next, &placed).await;
            for s in &stores {
                s.shutdown().await.unwrap();
            }
        }
    }

    /// #157 ([`Placing`]): a pass reads the instances only once every placement write taken before
    /// it on its controller is answered. With one such write still in flight (its permit held
    /// here), a pass reads no instance and does not end; once it is answered, the pass goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_waits_for_the_placements_written_before_it() {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let read = read_nodes(&ctl).await.unwrap();
        let in_flight = ctl.placing.permit().await.unwrap();
        let reads = ctl.store.op_counts().0;
        let pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { schedule_from(&ctl, read, None, 1000).await.unwrap() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(ctl.store.op_counts().0, reads, "instances read");
        assert!(!pass.is_finished(), "ended with a write in flight");
        drop(in_flight);
        let placed = tokio::time::timeout(std::time::Duration::from_secs(10), pass)
            .await
            .expect("the pass goes on")
            .unwrap();
        assert_eq!(placed, 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }

    /// #157 (docs/SECURITY-NOTES.md, node references): two placements of one instance in flight
    /// together, read at the same revision and sent to two nodes, are both written before either
    /// is answered; exactly one lands, the other is refused as "object changed".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_placements_of_one_instance_in_flight_land_once() {
        let (_dir, ctl) = patient_controller().await;
        put_node(&ctl, "n1", json!({"roles": ["compute"]})).await;
        put_node(&ctl, "n2", json!({"roles": ["compute"]})).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let key = crate::node_index::tests::ikey("a");
        let rev = ctl.store.get(&key).await.unwrap().unwrap().revision;
        let nodes = read_nodes(&ctl).await.unwrap();
        let writes = ctl.store.op_counts().1;
        let held = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        ctl.store.stall_apply_until(held).unwrap();
        let tries: Vec<_> = nodes
            .iter()
            .map(|(node, node_rev)| {
                let (store, key) = (ctl.store.clone(), key.clone());
                let (name, node_rev) = (node.metadata.name.clone(), *node_rev);
                let mut inst: Instance = serde_json::from_slice(&instance("a", None, &[])).unwrap();
                inst.status.node = Some(name.clone());
                inst.status.node_uid = Some(node.metadata.uid);
                let value = serde_json::to_vec(&inst).unwrap();
                tokio::spawn(async move {
                    node_refs::place(&store, &name, node_rev, (key, rev), value)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let by = held - std::time::Duration::from_secs(1);
        assert!(
            until_writes(&ctl.store, writes + 2, by).await,
            "both in flight"
        );
        let mut answers = Vec::new();
        for t in tries {
            answers.push(t.await.unwrap());
        }
        answers.sort_by_key(|p| *p != Placed::Done);
        assert_eq!(answers, [Placed::Done, Placed::ObjectChanged]);
        assert!(on(&ctl, "a").await.is_some());
        ctl.store.shutdown().await.unwrap();
    }

    /// #157: a refused placement gives its room back in the pass ([`Candidates::release`]). On a
    /// node with room for one instance, the first write is refused because the node's record
    /// changed since the pass read it (a report: the same node, still fit); the room it held is
    /// free again, so the placement tried again in the same pass fits, and lands on that node.
    /// Kept, that room would fill the node and the instance would wait for the next pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_placement_gives_its_room_back() {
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
        let writes = ctl.store.op_counts().1;
        assert_eq!(schedule_from(&ctl, read, None, 1).await.unwrap(), 1);
        // The refused write and the one tried again.
        assert_eq!(ctl.store.op_counts().1 - writes, 2);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }
}

//! The second step of an instance's delete: its removal.
//!
//! The API marks an instance it deletes (`metadata.delete_time`, and a new generation); the
//! instance stays in its node's wanted set, with its addresses and volumes, and its node stops it
//! and reports it `stopped` at that generation. This pass removes it then, and only then: the
//! object gone and its operation done are one write, on the condition that both are as read. An
//! operation recorded as done decides nothing: the customers' API writes operations (#571). An
//! instance whose boot volume does not decode stays, its operation not done (#602); an operation
//! that does not decode is made again, done, and holds up nothing. Once the object is gone, the interface pass releases its addresses and the disks pass
//! its volumes (its boot disk as the write that removed the object settled it, from the instance's
//! `boot_disk.keep`: `torngat_seam::remove_instance`), as for any instance that is gone, and the
//! node gets the instance's `Remove` (`crate::node_index`).
//!
//! What the operator suspended is not removed, though its node stopped it (#552): the delete waits until
//! no suspension is over it, or every one there allows deletes. The write is on the condition that they
//! are as this pass read them.
//!
//! What finishes a delete is the instance's own status, which only its node writes
//! (`ReportInstance`, refused from any other node): a report from before the delete is at an older
//! generation, and a node that never reports keeps its own instance deleting, its address and
//! volumes held, and nothing else. An instance without a node runs nowhere and is removed at once
//! (the API does so itself; this pass only for one marked otherwise). The reads are linearizable
//! and the writes conditional, so only the confirmed leader removes anything, and a new leader
//! finishes what the last one did not. An instance that is not used, as another says its uid (#571),
//! stays.

use std::collections::BTreeMap;

use torngat_api::Scope;
use torngat_api::compute::{Instance, InstancePhase};
use torngat_seam::Seam;
use torngat_seam::holds::{self, Hold};
use torngat_seam::record::Record;
use torngat_store::{Condition, Key, StoreError};

use crate::node_refs::{NodeUids, node_uids, off};
use crate::one_uid::Unused;
use crate::scheduler::{ScheduleError, list_all};
use crate::{Sched, keys, ops};

/// Whether the delete of `i` (marked) is confirmed: it has no node, or is on no node (#181: the
/// node record of its name is gone or holds another id, so no node is sent it; a record that does
/// not decode confirms nothing), or its node reported it stopped at the generation that carries
/// the delete, or later.
fn confirmed(i: &Instance, nodes: &NodeUids) -> bool {
    // Fail-safe: no node is sent an instance on no node (`crate::node_index`), so none can run it.
    let on_no_node = i
        .status
        .node
        .as_ref()
        .is_some_and(|n| matches!(off(nodes, n, i.status.node_uid), Ok(Some(_))));
    i.status.node.is_none()
        || on_no_node
        || (i.status.phase == InstancePhase::Stopped
            && i.status.observed_generation >= i.metadata.generation)
}

/// One pass. Returns how many instances it removed. Each instance on its own: one whose step
/// fails (its boot volume does not decode, a store error) is tried again at the next pass,
/// and does not hold back the others' deletes; the failures are logged once per pass.
pub async fn finish_deletes_once(s: &Sched) -> Result<usize, ScheduleError> {
    finish_deletes_then(&s.seam, async {}).await
}

/// [`finish_deletes_once`], with `between` run after the first read and before the second (a
/// test's seam for what changes there).
async fn finish_deletes_then(
    seam: &Seam,
    between: impl Future<Output = ()>,
) -> Result<usize, ScheduleError> {
    let mut removed = 0;
    let mut failed = 0;
    let mut first = None;
    // The instances first, then the nodes: an instance this pass reads was placed on a node
    // record that this later read sees, or that is gone by then. Read the other way, a node
    // removed and joined again after the node read would make an instance placed on its new
    // record look on no node, and its delete confirmed without the node stopping it.
    let rows = list_all(seam, &keys::all_instances()?).await?;
    between.await;
    let nodes = node_uids(seam).await?;
    let mut lets = Lets::new();
    // One that does not decode is left: it may be anything.
    let instances: Vec<(Instance, u64)> = rows
        .into_iter()
        .filter_map(|(k, v)| Some((Instance::decode(&k, &v.value).ok()?, v.revision)))
        .collect();
    let unused = Unused::of::<Instance>(instances.iter().map(|(i, _)| &i.metadata));
    // Told here, as this pass goes on when an object does not decode.
    unused.warn(
        "instance",
        "a node with an instance whose uid others say, none of them used, is held: nothing there is \
         started, stopped or deleted",
    );
    for (inst, revision) in instances
        .iter()
        .filter(|(i, _)| i.metadata.delete_time.is_some() && !unused.has(&i.metadata))
    {
        match finish_one(seam, *revision, inst, &nodes, &mut lets).await {
            Ok(true) => {
                tracing::info!(instance = %inst.metadata.uid, "deleted instance removed");
                removed += 1;
            }
            Ok(false) => {}
            Err(e) => {
                failed += 1;
                first.get_or_insert((inst.metadata.uid, e));
            }
        }
    }
    if let Some((uid, e)) = first {
        tracing::warn!(failed, instance = %uid, error = %e,
            "instance deletes not finished: tried again at the next pass");
    }
    Ok(removed)
}

/// Removes `inst` (read at `revision`) if its delete is confirmed. Its operation is done in the same
/// write. Whether it removed it.
async fn finish_one(
    seam: &Seam,
    revision: u64,
    inst: &Instance,
    nodes: &NodeUids,
    lets: &mut Lets,
) -> Result<bool, ScheduleError> {
    if !confirmed(inst, nodes) {
        return Ok(false);
    }
    let Some(unsuspended) = unsuspended(seam, &inst.metadata.scope, lets).await? else {
        return Ok(false);
    };
    let op = inst.status.pending_operation;
    let with = async {
        let done = match op {
            Some(id) => ops::finish(seam, ops::Of::instance(inst), id).await?,
            None => None,
        };
        let (mut conditions, writes): (Vec<_>, Vec<_>) = done.into_iter().unzip();
        conditions.extend(unsuspended);
        Ok((conditions, writes))
    };
    match torngat_seam::remove_instance(seam, inst, revision, with).await {
        Ok(_) => Ok(true),
        // It, its boot volume, its operation or whether it is suspended changed since it was read: the
        // next pass looks again.
        Err(ScheduleError::Store(StoreError::PreconditionFailed { .. })) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The suspensions read in a pass, by their keys: the condition on which each lets a delete finish. It
/// is not there, or it allows deletes and is as it was read. `None`: it holds deletes back, as one
/// whose record cannot be read does.
type Lets = BTreeMap<Key, Option<Condition>>;

/// The conditions on which the suspensions over what is in `of` let its delete finish; `None` when one
/// holds it back. Each suspension's key is read once in a pass. One made or changed since fails the
/// condition, and one resumed since is seen by the next pass.
async fn unsuspended(
    seam: &Seam,
    of: &Scope,
    lets: &mut Lets,
) -> Result<Option<Vec<Condition>>, ScheduleError> {
    let mut conditions = Vec::new();
    for key in holds::keys_over(of)? {
        if !lets.contains_key(&key) {
            let at = key.clone();
            let condition = match seam.get(&key).await? {
                None => Some(Condition::Absent { key: at }),
                Some(v) => {
                    let allows = Hold::decode(&v.value).is_ok_and(|h| h.allows_deletes());
                    let revision = v.revision;
                    allows.then_some(Condition::Revision { key: at, revision })
                }
            };
            lets.insert(key.clone(), condition);
        }
        let Some(Some(condition)) = lets.get(&key) else {
            return Ok(None);
        };
        conditions.push(condition.clone());
    }
    Ok(Some(conditions))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{Value, json};
    use tempfile::TempDir;
    use time::OffsetDateTime;
    use torngat_api::Name;
    use torngat_api::operation::Operation;
    use torngat_store::testnet::TestNet;
    use torngat_store::{Precondition, Store, default_config};
    use uuid::Uuid;

    use super::*;
    use crate::Controller;
    use crate::node_index::tests::{ikey, instance, okey, projects, store};

    fn ctl(store: &Store) -> Controller {
        Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        )
    }

    /// Instance `name` on `node`, as the API marks it for deletion (generation 2, which carries
    /// the delete, and its operation), with what its node last reported.
    fn deleting(name: &str, node: Option<&str>, phase: &str, observed: u64, op: Uuid) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(&instance(name, node, &[])).unwrap();
        v["metadata"]["generation"] = json!(2);
        v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
        v["status"]["phase"] = json!(phase);
        v["status"]["observed_generation"] = json!(observed);
        v["status"]["pending_operation"] = json!(op);
        serde_json::to_vec(&v).unwrap()
    }

    /// The record of node `n1`, of the id [`instance`] gives its instances (#181: an instance
    /// whose node record is gone is on no node, and its delete is confirmed at once).
    async fn n1(store: &Store) {
        store
            .put(
                keys::node(&crate::node_index::tests::n("n1")).unwrap(),
                crate::node_index::tests::node_record(
                    "n1",
                    crate::node_index::tests::node_uid("n1"),
                ),
                Precondition::None,
            )
            .await
            .unwrap();
    }

    async fn op_done(store: &Store, op: Uuid) -> bool {
        match store.get(&okey(op)).await.unwrap() {
            Some(v) => serde_json::from_slice::<Operation>(&v.value).unwrap().done,
            None => false,
        }
    }

    /// F15: what is suspended, by its project's suspension or its organization's, stays though its node
    /// stopped it, also when the suspension comes between the look for one and the write; it goes once
    /// the suspension ends. One of another project goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspended_instance_is_not_removed_until_the_resume() {
        let project = Scope::Project {
            org: Name::new("acme").unwrap(),
            project: Name::new("web").unwrap(),
        };
        let suspensions = holds::keys_over(&project).unwrap();
        assert_eq!(suspensions.len(), 2);
        for suspension in suspensions {
            let (_dir, store) = store().await;
            n1(&store).await;
            let ctl = ctl(&store);
            let op = Uuid::now_v7();
            let stopped = deleting("a", Some("n1"), "stopped", 2, op);
            let any = Precondition::None;
            store.put(ikey("a"), stopped.clone(), any).await.unwrap();

            let (reached, release) = store.pause_after_next_get(suspension.clone());
            let meanwhile = async {
                reached.await.unwrap();
                let made = store.put(suspension.clone(), b"no record".to_vec(), any);
                made.await.unwrap();
                release.send(()).unwrap();
            };
            let (removed, ()) = tokio::join!(finish_deletes_once(ctl.sched()), meanwhile);
            assert_eq!(removed.unwrap(), 0, "{suspension:?}, made meanwhile");
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
            let left = store.get(&ikey("a")).await.unwrap().unwrap();
            assert_eq!(left.value, stopped);
            assert!(!op_done(&store, op).await);

            store.delete(suspension, any).await.unwrap();
            let other = Key::new("holds", ["orgs", "acme", "projects", "other"]).unwrap();
            store.put(other, b"no record".to_vec(), any).await.unwrap();
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
            assert!(store.get(&ikey("a")).await.unwrap().is_none());
            assert!(op_done(&store, op).await);
        }
    }

    /// The record of a suspension at `level` that says `deletes`.
    fn suspension(level: &str, deletes: &str) -> Vec<u8> {
        let (uid, node_uid) = (Uuid::now_v7(), Uuid::now_v7());
        let time = "2026-12-23T00:00:00Z";
        let record = json!({"v": 1, "uid": uid, "node_uid": node_uid, "level": level,
            "deletes": deletes, "reason": "x", "by": "admin:ops", "time": time, "changes": []});
        assert_eq!(
            Hold::decode(record.to_string().as_bytes()).is_ok(),
            deletes != "all"
        );
        record.to_string().into_bytes()
    }

    /// While every suspension over it allows deletes, a deleted instance goes once its node stopped it.
    /// One that refuses them, or cannot be read, holds it back, also one that came to refuse them
    /// between the look at it and the write. So does one that stops no instance.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_finishes_under_a_suspension_that_allows_deletes() {
        let project = projects()[0].clone();
        let suspensions = holds::keys_over(&project).unwrap();
        let any = Precondition::None;
        for (changed, other, level) in [
            (0, 1, "stopped"),
            (1, 0, "stopped"),
            (0, 1, "changes"),
            (1, 0, "changes"),
        ] {
            let (_dir, store) = store().await;
            n1(&store).await;
            let ctl = ctl(&store);
            let op = Uuid::now_v7();
            let stopped = deleting("a", Some("n1"), "stopped", 2, op);
            store.put(ikey("a"), stopped, any).await.unwrap();
            let (changed, other) = (&suspensions[changed], &suspensions[other]);
            let says = async |key: &Key, deletes| {
                let record = suspension(level, deletes);
                store.put(key.clone(), record, any).await.unwrap();
            };

            says(other, "allowed").await;
            for held in ["refused", "all"] {
                says(changed, held).await;
                assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0, "{held}");
            }
            says(changed, "allowed").await;
            let (reached, release) = store.pause_after_next_get(changed.clone());
            let meanwhile = async {
                reached.await.unwrap();
                says(changed, "refused").await;
                release.send(()).unwrap();
            };
            let (removed, ()) = tokio::join!(finish_deletes_once(ctl.sched()), meanwhile);
            assert_eq!(removed.unwrap(), 0, "refused meanwhile");
            assert!(store.get(&ikey("a")).await.unwrap().is_some());

            says(changed, "allowed").await;
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
            assert!(store.get(&ikey("a")).await.unwrap().is_none());
            assert!(op_done(&store, op).await);
        }
    }

    /// However many instances of a project wait, a pass reads each suspension over them once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_reads_a_suspension_once() {
        let (_dir, store) = store().await;
        let ctl = ctl(&store);
        let web = projects()[0].clone();
        let mut lets = Lets::new();
        let conditions = unsuspended(&ctl.sched().seam, &web, &mut lets).await;
        assert_eq!(conditions.unwrap().unwrap().len(), 2);
        // Made since: not looked for again in this pass, and seen by the next.
        let of_web = holds::key_of(&web).unwrap().unwrap();
        let made = store.put(of_web, b"no record".to_vec(), Precondition::None);
        made.await.unwrap();
        let again = unsuspended(&ctl.sched().seam, &web, &mut lets).await;
        assert_eq!(again.unwrap().unwrap().len(), 2);
        let next = unsuspended(&ctl.sched().seam, &web, &mut Lets::new()).await;
        assert!(next.unwrap().is_none());
    }

    /// The object goes only once its node reported it stopped at the generation that carries the
    /// delete: not on a `stopped` from before the delete (an older generation), nor on another
    /// phase at that generation, nor for an instance that is not being deleted; then its
    /// operation is done first. One without a node goes at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_goes_only_once_its_node_reported_it_stopped_at_the_delete() {
        let (_dir, store) = store().await;
        n1(&store).await;
        let ctl = ctl(&store);
        let op = Uuid::now_v7();
        let put = |v: Vec<u8>| store.put(ikey("a"), v, Precondition::None);
        for (phase, observed) in [
            // Stale: the node's word from before the delete.
            ("stopped", 1),
            ("running", 2),
            ("stopping", 2),
            ("failed", 2),
        ] {
            put(deleting("a", Some("n1"), phase, observed, op))
                .await
                .unwrap();
            assert_eq!(
                finish_deletes_once(ctl.sched()).await.unwrap(),
                0,
                "{phase} {observed}"
            );
            assert!(store.get(&ikey("a")).await.unwrap().is_some());
            assert!(!op_done(&store, op).await);
        }
        // Stopped, but not being deleted.
        let mut kept: Value = serde_json::from_slice(&instance("b", Some("n1"), &[])).unwrap();
        kept["status"]["phase"] = json!("stopped");
        store
            .put(
                ikey("b"),
                serde_json::to_vec(&kept).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();

        put(deleting("a", Some("n1"), "stopped", 2, op))
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("a")).await.unwrap().is_none());
        assert!(op_done(&store, op).await);
        assert!(store.get(&ikey("b")).await.unwrap().is_some());

        // No node: nothing runs it.
        let op2 = Uuid::now_v7();
        store
            .put(
                ikey("c"),
                deleting("c", None, "pending", 0, op2),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("c")).await.unwrap().is_none());
        assert!(op_done(&store, op2).await);
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        store.shutdown().await.unwrap();
    }

    /// An instance being deleted that says the uid of another (#571) stays, on no node too, and its
    /// operation is not done; it goes once no other says that uid.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_with_another_s_uid_is_not_removed() {
        let (_dir, store) = store().await;
        let ctl = ctl(&store);
        let op = Uuid::now_v7();
        let marked = deleting("a", None, "pending", 0, op);
        let mut other: Value = serde_json::from_slice(&instance("b", None, &[])).unwrap();
        let uid = serde_json::from_slice::<Value>(&marked).unwrap()["metadata"]["uid"].clone();
        other["metadata"]["uid"] = uid;
        for (key, v) in [
            (ikey("a"), marked),
            (ikey("b"), serde_json::to_vec(&other).unwrap()),
        ] {
            store.put(key, v, Precondition::None).await.unwrap();
        }
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        assert!(store.get(&ikey("a")).await.unwrap().is_some());
        assert!(!op_done(&store, op).await);
        store.delete(ikey("b"), Precondition::None).await.unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("a")).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// A node removed and joined again (a new id) between the pass's two reads, then given an
    /// instance whose delete is marked at once: its new node has not stopped it, so the pass does
    /// not remove it. Read in the other order, the node record of before the join made it look on
    /// no node. An instance placed on the old record, which no node runs any more, goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_on_a_node_joined_again_during_the_pass_is_not_taken_for_on_no_node() {
        let (_dir, store) = store().await;
        n1(&store).await;
        let ctl = ctl(&store);
        let (old_op, new_op) = (Uuid::now_v7(), Uuid::now_v7());
        // On the old record, running: its node is the one that goes.
        store
            .put(
                ikey("old"),
                deleting("old", Some("n1"), "running", 1, old_op),
                Precondition::None,
            )
            .await
            .unwrap();
        let joined = Uuid::now_v7();
        let rejoin = async {
            let node = keys::node(&crate::node_index::tests::n("n1")).unwrap();
            store
                .delete(node.clone(), Precondition::None)
                .await
                .unwrap();
            store
                .put(
                    node,
                    crate::node_index::tests::node_record("n1", joined),
                    Precondition::None,
                )
                .await
                .unwrap();
            let mut fresh: Value =
                serde_json::from_slice(&deleting("new", Some("n1"), "running", 1, new_op)).unwrap();
            fresh["status"]["node_uid"] = json!(joined);
            store
                .put(
                    ikey("new"),
                    serde_json::to_vec(&fresh).unwrap(),
                    Precondition::None,
                )
                .await
                .unwrap();
        };
        assert_eq!(
            finish_deletes_then(&ctl.sched().seam, rejoin)
                .await
                .unwrap(),
            1
        );
        assert!(store.get(&ikey("new")).await.unwrap().is_some());
        assert!(!op_done(&store, new_op).await);
        assert!(store.get(&ikey("old")).await.unwrap().is_none());
        assert!(op_done(&store, old_op).await);
        // The next pass reads it, on the node's new record: not stopped, so it stays.
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        assert!(store.get(&ikey("new")).await.unwrap().is_some());
        assert!(!op_done(&store, new_op).await);
        store.shutdown().await.unwrap();
    }

    /// A node record that does not decode is unreadable, not gone: the delete of an instance on
    /// that node is not confirmed (its node may still run it), and the instance stays. Readable,
    /// the same record decides: its own node's keeps the instance until it stops it, another
    /// id's or none confirms the delete.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_is_not_confirmed_while_its_node_record_does_not_decode() {
        let (_dir, store) = store().await;
        let ctl = ctl(&store);
        store
            .put(
                keys::node(&crate::node_index::tests::n("n1")).unwrap(),
                b"not a node".to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
        let op = Uuid::now_v7();
        store
            .put(
                ikey("a"),
                deleting("a", Some("n1"), "running", 1, op),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        assert!(store.get(&ikey("a")).await.unwrap().is_some());
        assert!(!op_done(&store, op).await);
        // The controls, its record readable: of its own node, not confirmed (still running);
        // of another id, or gone, confirmed (no node runs it).
        let nkey = keys::node(&crate::node_index::tests::n("n1")).unwrap();
        let record = |uid| crate::node_index::tests::node_record("n1", uid);
        let own = crate::node_index::tests::node_uid("n1");
        store
            .put(nkey.clone(), record(own), Precondition::None)
            .await
            .unwrap();
        assert_eq!(
            finish_deletes_once(ctl.sched()).await.unwrap(),
            0,
            "its own node"
        );
        store
            .put(nkey.clone(), record(Uuid::now_v7()), Precondition::None)
            .await
            .unwrap();
        assert_eq!(
            finish_deletes_once(ctl.sched()).await.unwrap(),
            1,
            "another id"
        );
        assert!(store.get(&ikey("a")).await.unwrap().is_none());
        assert!(op_done(&store, op).await);
        let op = Uuid::now_v7();
        store
            .put(
                ikey("b"),
                deleting("b", Some("n1"), "running", 1, op),
                Precondition::None,
            )
            .await
            .unwrap();
        store.delete(nkey, Precondition::None).await.unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1, "gone");
        assert!(store.get(&ikey("b")).await.unwrap().is_none());
        assert!(op_done(&store, op).await);
        store.shutdown().await.unwrap();
    }

    /// One delete that cannot be finished (its boot volume does not decode) does not hold back
    /// another's: the pass goes on, and tries it again later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_that_fails_does_not_hold_back_the_others() {
        let (_dir, store) = store().await;
        let ctl = ctl(&store);
        let (bad, good) = (Uuid::now_v7(), Uuid::now_v7());
        let boot = Name::new("a-boot").unwrap();
        let boot = keys::volume(&projects()[0], &boot).unwrap();
        store
            .put(boot, b"not a volume".to_vec(), Precondition::None)
            .await
            .unwrap();
        // `a` is read before `b`.
        for (name, op) in [("a", bad), ("b", good)] {
            let inst = deleting(name, Some("n1"), "stopped", 2, op);
            let mut inst: Value = serde_json::from_slice(&inst).unwrap();
            inst["spec"]["boot_disk"] = json!({"volume_type": "fast", "size_gib": 1});
            store
                .put(
                    ikey(name),
                    serde_json::to_vec(&inst).unwrap(),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("a")).await.unwrap().is_some());
        assert!(store.get(&ikey("b")).await.unwrap().is_none());
        assert!(op_done(&store, good).await);
        store.shutdown().await.unwrap();
    }

    /// The operation `id` of a delete of `target`, begun at `now`.
    fn delete_of(id: Uuid, target: String, now: OffsetDateTime) -> Operation {
        let (uid, verb) = (
            Uuid::now_v7(),
            torngat_api::operation::OperationVerb::Delete,
        );
        Operation::in_project(&projects()[0], uid, id, verb, target, now)
    }

    /// The object gone and its operation done are one write, whatever the operation's record is:
    /// pending, missing, or one that does not decode, which is made again and does not keep its
    /// instance `deleting`. While the delete is not confirmed, none of them is taken for done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_and_its_operation_are_one_write() {
        for record in ["pending", "missing", "corrupt"] {
            let (_dir, store) = store().await;
            n1(&store).await;
            let ctl = ctl(&store);
            let op = Uuid::now_v7();
            let target = "orgs/acme/projects/web/instances/a".into();
            let now = OffsetDateTime::now_utc();
            let pending = delete_of(op, target, now);
            let put = async |k, v: Vec<u8>| store.put(k, v, Precondition::None).await.unwrap();
            match record {
                "pending" => _ = put(okey(op), serde_json::to_vec(&pending).unwrap()).await,
                "corrupt" => _ = put(okey(op), b"not an operation".to_vec()).await,
                _ => {}
            }
            let marked = |phase, observed| deleting("a", Some("n1"), phase, observed, op);
            put(ikey("a"), marked("running", 1)).await;
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
            assert!(store.get(&ikey("a")).await.unwrap().is_some(), "{record}");
            put(ikey("a"), marked("stopped", 2)).await;
            let writes = store.op_counts().1;
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
            assert_eq!(store.op_counts().1 - writes, 1, "{record}");
            assert!(store.get(&ikey("a")).await.unwrap().is_none(), "{record}");
            assert!(op_done(&store, op).await, "{record}");
            store.shutdown().await.unwrap();
        }
    }

    /// An operation written as done does not remove a placed instance (#571): the customers' API writes
    /// operations, and the instance may still run. It stays until its node reports it stopped, and
    /// goes then, though its operation was done before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_written_as_done_does_not_remove_a_placed_instance() {
        let (_dir, store) = store().await;
        n1(&store).await;
        let ctl = ctl(&store);
        let op = Uuid::now_v7();
        store
            .put(
                ikey("a"),
                deleting("a", Some("n1"), "failed", 2, op),
                Precondition::None,
            )
            .await
            .unwrap();
        let target = "orgs/acme/projects/web/instances/a".into();
        let now = OffsetDateTime::now_utc();
        let pending = delete_of(op, target, now);
        store
            .put(
                okey(op),
                serde_json::to_vec(&pending).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(
            finish_deletes_once(ctl.sched()).await.unwrap(),
            0,
            "not decided"
        );
        store
            .put(
                okey(op),
                serde_json::to_vec(&pending.ended(None, now)).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        assert!(store.get(&ikey("a")).await.unwrap().is_some());
        let stopped = deleting("a", Some("n1"), "stopped", 2, op);
        store
            .put(ikey("a"), stopped, Precondition::None)
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("a")).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// A leader change between the delete and its end: the delete is marked and the node's
    /// `stopped` written through one leader, which is then cut off before its pass removes the
    /// instance; the new leader's pass finishes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_leader_finishes_a_delete_the_last_one_did_not() {
        let net = TestNet::default();
        let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
        let mut stores = Vec::new();
        for (i, d) in dirs.iter().enumerate() {
            let id = i as u64 + 1;
            let s = Store::open(d.path(), id, default_config(), net.factory(id))
                .await
                .unwrap();
            net.register(id, s.raft().clone());
            stores.extend([s]);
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
                tokio::time::timeout(Duration::from_secs(30), async {
                    loop {
                        if let Some(s) = stores
                            .iter()
                            .find(|s| s.believes_leader() && Some(s.id()) != not)
                        {
                            return s.clone();
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .expect("a leader")
            }
        };
        // Settled: its first writes are not met by another election (#139).
        let first = crate::node_index::tests::settled_leader(&stores, None).await;
        let op = Uuid::now_v7();
        n1(&first).await;
        first
            .put(
                ikey("a"),
                deleting("a", Some("n1"), "running", 1, op),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(finish_deletes_once(ctl(&first).sched()).await.unwrap(), 0);
        // The node's report, through the same leader.
        first
            .put(
                ikey("a"),
                deleting("a", Some("n1"), "stopped", 2, op),
                Precondition::None,
            )
            .await
            .unwrap();

        net.isolate(first.id());
        let next = leader(Some(first.id())).await;
        let end = tokio::time::Instant::now() + Duration::from_secs(30);
        // Until the new leader serves (its first reads can be refused while it takes over).
        loop {
            match finish_deletes_once(ctl(&next).sched()).await {
                Ok(1) => break,
                r => assert!(tokio::time::Instant::now() < end, "never finished: {r:?}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(next.get(&ikey("a")).await.unwrap().is_none());
        assert!(op_done(&next, op).await);
        for s in &stores {
            s.shutdown().await.unwrap();
        }
    }

    /// #602: `keep` changed just before the delete, with no disks pass in between: the boot disk
    /// of an instance its node reported stopped goes or stays as the instance says, not as its
    /// volume was marked, also if the volume changed while the delete waited (its node's report).
    /// A volume of that name that is another's is left alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_boot_disk_follows_its_instance_s_keep_not_the_volume_s_mark() {
        use torngat_api::storage::{Volume, VolumeOwner};
        let (_dir, store) = store().await;
        n1(&store).await;
        let ctl = ctl(&store);
        let a: Instance = serde_json::from_slice(&instance("a", None, &[])).unwrap();
        let (scope, its_own) = (a.metadata.scope, a.metadata.uid);
        let vkey = keys::volume(&scope, &crate::node_index::tests::n("a-boot")).unwrap();
        let other = Uuid::now_v7();
        for (keep, marked, owner, stays) in [
            (true, true, its_own, true),
            (false, false, its_own, false),
            (true, false, its_own, true),
            (false, true, its_own, false),
            (false, false, other, true),
        ] {
            let what = format!("keep {keep}, marked {marked}, its own {}", owner == its_own);
            let op = Uuid::now_v7();
            let deleting = |phase: &str, observed: u64| {
                let mut v: Value =
                    serde_json::from_slice(&deleting("a", Some("n1"), phase, observed, op))
                        .unwrap();
                v["spec"]["boot_disk"] =
                    json!({"volume_type": "fast", "size_gib": 1, "keep": keep});
                serde_json::to_vec(&v).unwrap()
            };
            let volume = |bytes: u64| {
                serde_json::to_vec(&json!({
                    "metadata": {"name": "a-boot", "scope": scope, "uid": other, "generation": 1},
                    "spec": {"volume_type": "fast", "size_gib": 1},
                    "status": {"phase": "ready", "size_bytes": bytes,
                               "owner": {"instance": owner, "delete_with_it": marked}},
                }))
                .unwrap()
            };
            let put =
                |k: &torngat_store::Key, v: Vec<u8>| store.put(k.clone(), v, Precondition::None);
            put(&vkey, volume(0)).await.unwrap();
            put(&ikey("a"), deleting("running", 1)).await.unwrap();
            // Nothing is decided while its node still runs it.
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
            crate::disks_once(ctl.sched()).await.unwrap();
            put(&vkey, volume(7)).await.unwrap();
            put(&ikey("a"), deleting("stopped", 2)).await.unwrap();
            assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1, "{what}");
            assert!(store.get(&ikey("a")).await.unwrap().is_none());
            let read = async || {
                let v = store.get(&vkey).await.unwrap()?;
                Some(serde_json::from_slice::<Volume>(&v.value).unwrap().status)
            };
            if owner == other {
                let left = VolumeOwner::Instance {
                    instance: other,
                    delete_with_it: marked,
                };
                assert_eq!(read().await.unwrap().owner, Some(left), "{what}");
            }
            for _ in 0..2 {
                crate::disks_once(ctl.sched()).await.unwrap();
            }
            let left = read().await;
            assert_eq!(left.is_some(), stays, "{what}");
            if let Some(status) = left {
                assert_eq!((status.owner, status.size_bytes), (None, 7), "{what}");
            }
        }
        store.shutdown().await.unwrap();
    }

    /// #602: while the boot volume of an instance its node reported stopped does not decode, the
    /// instance stays and its operation is not done; readable again, both end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_is_not_done_while_its_boot_volume_does_not_decode() {
        let (_dir, store) = store().await;
        n1(&store).await;
        let ctl = ctl(&store);
        let op = Uuid::now_v7();
        let mut a: Value =
            serde_json::from_slice(&deleting("a", Some("n1"), "stopped", 2, op)).unwrap();
        a["spec"]["boot_disk"] = json!({"volume_type": "fast", "size_gib": 1});
        let scope = serde_json::from_value(a["metadata"]["scope"].clone()).unwrap();
        let vkey = keys::volume(&scope, &crate::node_index::tests::n("a-boot")).unwrap();
        for (k, v) in [
            (vkey.clone(), b"not a volume".to_vec()),
            (ikey("a"), serde_json::to_vec(&a).unwrap()),
        ] {
            store.put(k, v, Precondition::None).await.unwrap();
        }
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 0);
        assert!(store.get(&ikey("a")).await.unwrap().is_some());
        assert!(!op_done(&store, op).await, "done while the instance stays");

        store.delete(vkey, Precondition::None).await.unwrap();
        assert_eq!(finish_deletes_once(ctl.sched()).await.unwrap(), 1);
        assert!(store.get(&ikey("a")).await.unwrap().is_none());
        assert!(op_done(&store, op).await);
        store.shutdown().await.unwrap();
    }
}

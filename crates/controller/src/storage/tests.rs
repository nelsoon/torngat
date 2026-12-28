//! Steps of the storage pass at moments a whole pass does not let a test choose.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use serde_json::json;
use torngat_api::storage::GIB;
use torngat_store::Store;

use super::*;
use crate::node_index::tests::{n, store};

/// A pool `p1` with these reservations.
fn pool(reservations: impl Into<std::collections::BTreeMap<Uuid, u64>>) -> StoragePool {
    serde_json::from_value(json!({
        "metadata": {"name": "p1", "scope": Scope::Platform, "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"node": "n1", "driver": "lvm", "source": "data"},
        "status": {"claimed": true, "ready": true, "capacity_bytes": 100 * GIB,
                   "reservations": reservations.into()},
    }))
    .unwrap()
}

/// The volume `a` of `gib` GiB, `phase` on `pool`, with 1 GiB granted.
fn volume(gib: u64, phase: &str, pool: &StoragePool) -> Volume {
    let scope = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    serde_json::from_value(json!({
        "metadata": {"name": "a", "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"volume_type": "fast", "size_gib": gib},
        "status": {"phase": phase, "granted_bytes": GIB,
                   "pool": {"name": "p1", "uid": pool.metadata.uid}},
    }))
    .unwrap()
}

async fn put<T: Serialize>(store: &Store, key: Key, v: &T) {
    store
        .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

async fn pools(store: &Store) -> Vec<(StoragePool, Versioned)> {
    all(store, &keys::storage_pools().unwrap())
        .await
        .unwrap()
        .unwrap()
}

/// The uids that `p1` reserves space for.
async fn holders(store: &Store) -> Vec<Uuid> {
    let mut pools = pools(store).await;
    pools.remove(0).0.status.reservations.into_keys().collect()
}

/// The sweep decides on pools read before the volumes: a volume placed since that read keeps its
/// reservation, also when the sweep has something else to take back in that pool (its write is on
/// the condition that the pool is as read). The next sweep still takes that back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reservation_made_since_the_pools_were_read_is_kept() {
    let (_dir, store) = store().await;
    let gone = Uuid::now_v7();
    let p = pool([(gone, GIB)]);
    put(&store, keys::storage_pool(&n("p1")).unwrap(), &p).await;
    let read = pools(&store).await;
    let volume = volume(1, "placing", &p);
    let uid = volume.metadata.uid;
    put(&store, volume_key(&volume).unwrap(), &volume).await;
    finish_placing(&store, &volume).await.unwrap();

    assert_eq!(sweep(&store, &read).await.unwrap(), 0);
    let held = holders(&store).await;
    assert!(held.contains(&uid) && held.contains(&gone));
    assert_eq!(sweep(&store, &pools(&store).await).await.unwrap(), 1);
    assert_eq!(holders(&store).await, [uid]);
    store.shutdown().await.unwrap();
}

/// The sweep reads the volumes only, never the pools again: a volume placed between the two would
/// have its reservation taken for one that nobody holds. A source check: no test can stop the
/// sweep between two reads.
#[test]
fn the_sweep_reads_no_pool() {
    let src = include_str!("../storage.rs");
    let (_, body) = src.split_once("async fn sweep(").unwrap();
    let (body, _) = body.split_once("\n}\n").unwrap();
    // All it does with the store: that one list, and the write of a pool.
    assert_eq!(body.matches("(kv, ").count(), 1);
    assert!(body.contains("all::<Volume>(kv, &keys::all_volumes()?)"));
    assert_eq!(body.matches("kv.").count(), 1);
    assert!(body.contains("kv.put(key, "));
}

/// A first delete that gives the volume its operation between the removal's reads and its write is seen:
/// the removal reads again and ends that operation. A removal that stops once the key is destroyed,
/// before its last write, leaves the volume and its operation open, and the next report ends both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_s_removal_ends_the_operation_it_has_when_it_goes() {
    let (_dir, store) = store().await;
    let seam = Seam::serving(store.clone(), None);
    let budget = crate::write_budget::WriteBudget::default();
    let node = crate::identity::Caller {
        name: n("n1"),
        uid: Uuid::now_v7(),
    };
    let spend = crate::write_budget::Spend {
        budget: &budget,
        node: &node,
    };
    let p = pool([]);
    for stops in [false, true] {
        let mut v = volume(1, "deleting", &p);
        v.metadata.delete_time = Some(time::OffsetDateTime::UNIX_EPOCH);
        let (scope, uid, id) = (v.metadata.scope.clone(), v.metadata.uid, Uuid::now_v7());
        let mut linked = v.clone();
        linked.status.pending_operation = Some(id);
        let key = volume_key(&v).unwrap();
        let at = keys::operation(&scope, id).unwrap();
        let target = "orgs/acme/projects/web/volumes/a".to_owned();
        let verb = torngat_api::operation::OperationVerb::Delete;
        let start = time::OffsetDateTime::UNIX_EPOCH;
        let open = torngat_api::operation::Operation::in_project(
            &scope,
            Uuid::now_v7(),
            id,
            verb,
            target,
            start,
        );
        let link = async || {
            put(&store, at.clone(), &open).await;
            put(&store, key.clone(), &linked).await;
        };
        let stored = async || -> torngat_api::operation::Operation {
            let read = store.get(&at).await.unwrap().unwrap();
            serde_json::from_slice(&read.value).unwrap()
        };
        let mut tries = 0;
        if stops {
            link().await;
            let reached = tokio::sync::Notify::new();
            let held = async || {
                reached.notify_one();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                r = remove_volume(&seam, &linked, spend, held) => panic!("not held: {r:?}"),
                () = reached.notified() => {}
            }
            // Its key is destroyed, and nothing says yet that it is gone.
            let tombstone = store.get(&keys::volume_key(uid).unwrap()).await.unwrap();
            assert!(tombstone.is_some());
            assert!(store.get(&key).await.unwrap().is_some());
            assert_eq!(stored().await, open);
            tries += 1;
        } else {
            put(&store, key.clone(), &v).await;
        }
        let between = async || {
            tries += 1;
            if tries == 1 {
                link().await;
            }
        };
        remove_volume(&seam, &v, spend, between).await.unwrap();
        assert_eq!(tries, 2, "stops: {stops}");
        assert!(store.get(&key).await.unwrap().is_none());
        let ended = stored().await;
        assert!(ended.done && ended.error.is_none(), "stops: {stops}");
        assert_eq!(ended.project_uid, open.project_uid);
    }
    store.shutdown().await.unwrap();
}

/// A stated limit, as it is today: a growth taken back after its space was reserved and before it
/// was granted is not granted and leaves the larger reservation; later passes keep it, and it goes
/// with the volume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_growth_taken_back_leaves_its_reservation_until_the_volume_goes() {
    let (_dir, store) = store().await;
    let mut p = pool([]);
    // The pass read it at 3 GiB; it was taken back to 1 GiB since.
    let read = volume(3, "placed", &p);
    let mut now = read.clone();
    now.spec.size_gib = 1;
    let uid = read.metadata.uid;
    p.status.reservations.insert(uid, now.spec.device_bytes());
    put(&store, keys::storage_pool(&n("p1")).unwrap(), &p).await;
    let vkey = volume_key(&now).unwrap();
    put(&store, vkey.clone(), &now).await;

    grow(&store, &read).await.unwrap();
    let ctl = crate::Controller::new(
        store.clone(),
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    for _ in 0..3 {
        let held = pools(&store).await[0].0.status.reservations[&uid];
        assert_eq!(held, read.spec.device_bytes(), "the larger one stays");
        let (v, _) = get::<Volume>(&store, &vkey).await.unwrap().unwrap();
        assert_eq!(v.status.granted_bytes, GIB, "nothing more is granted");
        storage_once(ctl.sched()).await.unwrap();
    }
    store.delete(vkey, Precondition::None).await.unwrap();
    storage_once(ctl.sched()).await.unwrap();
    assert!(holders(&store).await.is_empty());
    store.shutdown().await.unwrap();
}

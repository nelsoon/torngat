//! Steps of the storage pass at moments a whole pass does not let a test choose.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::json;
use torngat_api::storage::GIB;
use torngat_store::{Leadership, NodeId, Prefix, Rows, Store, Transaction};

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

/// The store, where `volume` is placed right after the volumes were first listed.
#[derive(Clone)]
struct PlacedAfterList {
    store: Store,
    volume: Volume,
    placed: Arc<AtomicBool>,
}

impl PlacedAfterList {
    async fn listed(&self, prefixes: &[Prefix]) {
        if prefixes.contains(&keys::all_volumes().unwrap())
            && !self.placed.swap(true, Ordering::SeqCst)
        {
            put(&self.store, volume_key(&self.volume).unwrap(), &self.volume).await;
            finish_placing(&self.store, &self.volume).await.unwrap();
        }
    }
}

impl Leadership for PlacedAfterList {
    fn id(&self) -> NodeId {
        self.store.id()
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.store.known_leader()
    }
}

impl Kv for PlacedAfterList {
    async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        self.store.get(key).await
    }
    async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        let r = self.store.list(prefix, start_after, limit).await;
        self.listed(std::slice::from_ref(prefix)).await;
        r
    }
    async fn read_prefixes(&self, prefixes: &[Prefix]) -> Result<(Rows, Option<u64>), StoreError> {
        let r = self.store.read_prefixes(prefixes).await;
        self.listed(prefixes).await;
        r
    }
    async fn put(&self, key: Key, value: Vec<u8>, pre: Precondition) -> Result<u64, StoreError> {
        self.store.put(key, value, pre).await
    }
    async fn delete(&self, key: Key, pre: Precondition) -> Result<u64, StoreError> {
        self.store.delete(key, pre).await
    }
    async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        self.store.transact(txn).await
    }
    async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.store.confirm_leader().await
    }
}

/// The sweep decides on pools read before the volumes: a volume placed right after the volumes
/// were listed keeps its reservation, though that list does not have it. The next sweep still
/// takes back what no volume holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reservation_made_during_the_sweep_is_kept() {
    let (_dir, store) = store().await;
    let p = pool([(Uuid::now_v7(), GIB)]);
    put(&store, keys::storage_pool(&n("p1")).unwrap(), &p).await;
    let volume = volume(1, "placing", &p);
    let uid = volume.metadata.uid;
    let kv = PlacedAfterList {
        store: store.clone(),
        volume,
        placed: Arc::default(),
    };
    sweep(&kv, &pools(&store).await).await.unwrap();
    assert!(kv.placed.load(Ordering::SeqCst), "placed during the sweep");
    assert!(holders(&store).await.contains(&uid));

    sweep(&store, &pools(&store).await).await.unwrap();
    assert_eq!(holders(&store).await, [uid]);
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

//! What the calls that write spend from the node's write budget (#158): a report that changes
//! nothing costs nothing, a lost compare-and-swap try is charged, what gives back is never
//! refused and cannot be repeated for free, and count-only serves a node with an empty bucket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use serde_json::json;
use torngat_api::compute::Instance;
use torngat_api::storage::VolumeUse;
use torngat_api::{Name, Scope};
use torngat_store::{Precondition, Store};
use uuid::Uuid;

use crate::identity::Caller;
use crate::node_index::tests::{caller, n, node_uid, store};
use crate::storage::{PoolState, VolumeState, modify, report_pool, report_volume};
use crate::write_budget::{Mode, Spend, Summary, WriteBudget};
use crate::{keys, service};

/// A budget of 2 that never refills in a test, in `mode`.
fn budget(mode: Mode) -> WriteBudget {
    WriteBudget::with(
        mode,
        2,
        Duration::from_secs(3600),
        100,
        Duration::from_secs(60),
    )
}

fn spend<'a>(b: &'a WriteBudget, me: &'a Caller) -> Spend<'a> {
    Spend {
        budget: b,
        node: me,
    }
}

/// Empties the bucket of `me`.
fn drain(b: &WriteBudget, me: &Caller) {
    for _ in 0..2 {
        b.charge(me).unwrap();
    }
    b.take_summary();
}

fn project() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

async fn put(store: &Store, key: torngat_store::Key, v: serde_json::Value) {
    store
        .put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

const UNIT: u64 = 4 << 20;

/// A pool of node `n1` that the controller claimed.
async fn pool(store: &Store, deleting: bool) -> Uuid {
    let uid = Uuid::now_v7();
    let mut metadata =
        json!({"name": "p1", "scope": {"kind": "platform"}, "uid": uid, "generation": 1});
    if deleting {
        metadata["delete_time"] = json!("2026-01-01T00:00:00Z");
    }
    put(
        store,
        keys::storage_pool(&n("p1")).unwrap(),
        json!({
            "metadata": metadata,
            "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": node_uid("n1"), "claimed": true, "ready": true,
                       "capacity_bytes": 100u64 << 30, "allocation_unit_bytes": UNIT},
        }),
    )
    .await;
    uid
}

fn pool_state(uid: Uuid, released: bool) -> PoolState {
    PoolState {
        uid,
        ready: !released,
        capacity_bytes: 100 << 30,
        allocation_unit_bytes: if released { 0 } else { UNIT },
        capabilities: Default::default(),
        message: None,
        released,
        health: None,
    }
}

/// A volume of the pool `pool`, open on the node.
async fn volume(store: &Store, pool: Uuid, deleting: bool) -> Uuid {
    let (uid, node) = (Uuid::now_v7(), caller("n1").uid);
    put(
        store,
        keys::volume(&project(), &n("v1")).unwrap(),
        json!({
            "metadata": {"name": "v1", "scope": project(), "uid": uid, "generation": 1},
            "spec": {"volume_type": "t", "size_gib": 1},
            "status": {"phase": if deleting { "deleting" } else { "ready" },
                       "pool": {"name": "p1", "uid": pool}, "granted_bytes": 1u64 << 30,
                       "size_bytes": 1u64 << 30, "epoch": 1,
                       "grants": grants(node)},
        }),
    )
    .await;
    uid
}

/// The instance that the volumes here are granted for.
const USER: Uuid = Uuid::from_u128(0xa);

/// A volume's grant to the node `node`, for [`USER`] at epoch 1, open there.
fn grants(node: Uuid) -> serde_json::Value {
    json!([{"node_uid": node, "mode": "writer", "epoch": 1, "for": {"instance": USER},
            "open": true}])
}

fn volume_state(uid: Uuid, open: bool, deleted: bool) -> VolumeState {
    VolumeState {
        uid,
        created: true,
        size_bytes: 1 << 30,
        deleted,
        formatted: false,
        format_started: false,
        open,
        filled: false,
        message: None,
        epoch: 1,
        used_for: Some(VolumeUse::Instance(USER)),
        released: false,
    }
}

fn taken(b: &WriteBudget) -> Summary {
    b.take_summary().expect("something was counted")
}

#[tokio::test]
async fn a_report_that_changes_nothing_costs_nothing() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let uid = pool(&store, false).await;
    let name = n("p1");
    // A report that changes the pool: one write. The same again: none.
    let first = PoolState {
        capacity_bytes: 99 << 30,
        ..pool_state(uid, false)
    };
    report_pool(
        &torngat_seam::Seam::serving(store.clone(), None),
        &me,
        &name,
        first,
        spend(&b, &me),
    )
    .await
    .unwrap();
    let again = PoolState {
        capacity_bytes: 99 << 30,
        ..pool_state(uid, false)
    };
    report_pool(
        &torngat_seam::Seam::serving(store.clone(), None),
        &me,
        &name,
        again,
        spend(&b, &me),
    )
    .await
    .unwrap();
    let s = taken(&b);
    assert_eq!((s.charged, s.exempt, s.over), (1, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_compare_and_swap_try_is_charged() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::CountOnly));
    let uid = pool(&store, false).await;
    let key = keys::storage_pool(&n("p1")).unwrap();
    let handle = tokio::runtime::Handle::current();
    let mut tries = 0;
    modify(&store, &key, |p: &mut torngat_api::storage::StoragePool| {
        tries += 1;
        if tries == 1 {
            // Another writer gets in between this try's read and its write.
            let mut other = p.clone();
            other.status.capacity_bytes += 1;
            let other = serde_json::to_vec(&other).unwrap();
            tokio::task::block_in_place(|| {
                handle.block_on(store.put(key.clone(), other, Precondition::None))
            })
            .unwrap();
        }
        spend(&b, &me).charged().unwrap();
        p.status.capacity_bytes = 7 << 30;
        p.metadata.uid == uid
    })
    .await
    .unwrap();
    assert_eq!(tries, 2);
    assert_eq!(taken(&b).charged, 2, "the lost try is a log entry too");
}

#[tokio::test]
async fn a_pool_released_is_never_refused_with_an_empty_bucket() {
    let (_dir, store) = store().await;
    for mode in [Mode::CountOnly, Mode::Enforce] {
        let (me, b) = (caller("n1"), budget(mode));
        let uid = pool(&store, true).await;
        drain(&b, &me);
        report_pool(
            &torngat_seam::Seam::serving(store.clone(), None),
            &me,
            &n("p1"),
            pool_state(uid, true),
            spend(&b, &me),
        )
        .await
        .unwrap();
        let s = taken(&b);
        assert_eq!((s.charged, s.exempt, s.over), (0, 1, 0), "{mode:?}");
    }
}

#[tokio::test]
async fn a_volume_deleted_is_never_refused_with_an_empty_bucket() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let pool = pool(&store, false).await;
    let uid = volume(&store, pool, true).await;
    drain(&b, &me);
    report_volume(
        &torngat_seam::Seam::serving(store.clone(), None),
        &me,
        &project(),
        &n("v1"),
        volume_state(uid, false, true),
        spend(&b, &me),
    )
    .await
    .unwrap();
    // The pool's release, the key's destruction and the volume's removal.
    let s = taken(&b);
    assert_eq!((s.charged, s.exempt, s.over), (0, 3, 0));
}

/// A node that reports a customers' record deleted, which has the uid of a volume of the platform
/// (#571): refused, no tombstone is left under the uid, and the record stays.
#[tokio::test]
async fn a_deletion_reported_under_a_platform_volume_s_uid_leaves_no_tombstone() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let pool = pool(&store, false).await;
    let uid = volume(&store, pool, true).await;
    let at = keys::volume(&project(), &n("v1")).unwrap();
    let said = store.get(&at).await.unwrap().unwrap();
    let of_platform = keys::volume(&torngat_api::Scope::Platform, &n("real")).unwrap();
    let value = said.value.clone();
    let report = async || {
        report_volume(
            &torngat_seam::Seam::serving(store.clone(), None),
            &me,
            &project(),
            &n("v1"),
            volume_state(uid, false, true),
            spend(&b, &me),
        )
        .await
    };
    store
        .put(of_platform.clone(), value, Precondition::None)
        .await
        .unwrap();
    report().await.unwrap_err();
    let tombstone = keys::volume_key(uid).unwrap();
    assert_eq!(store.get(&tombstone).await.unwrap(), None);
    assert_eq!(store.get(&at).await.unwrap(), Some(said));
    // The control: alone, it is deleted, and leaves one.
    store.delete(of_platform, Precondition::None).await.unwrap();
    report().await.unwrap();
    assert!(store.get(&tombstone).await.unwrap().is_some());
    assert_eq!(store.get(&at).await.unwrap(), None);
}

#[tokio::test]
async fn closing_a_volume_is_exempt_and_cannot_be_repeated_for_free() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let pool = pool(&store, false).await;
    let uid = volume(&store, pool, false).await;
    let report = async |open: bool| {
        report_volume(
            &torngat_seam::Seam::serving(store.clone(), None),
            &me,
            &project(),
            &n("v1"),
            volume_state(uid, open, false),
            spend(&b, &me),
        )
        .await
    };
    let stored_open = async || {
        let v = store
            .get(&keys::volume(&project(), &n("v1")).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice::<torngat_api::storage::Volume>(&v.value)
            .unwrap()
            .status
            .is_open()
    };
    drain(&b, &me);
    // Open to closed: exempt, with nothing left.
    report(false).await.unwrap();
    let s = taken(&b);
    assert_eq!((s.charged, s.exempt), (0, 1));
    assert!(!stored_open().await);
    // Closed again: nothing changes, nothing is spent.
    report(false).await.unwrap();
    assert_eq!(b.take_summary(), None);
    // Opening it again is a charged write: refused with an empty bucket, with the time to come
    // back (at least a second), and nothing is written. So it cannot be closed again for free.
    let refused = report(true).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    let ms: u64 = refused
        .metadata()
        .get(torngat_proto::leader::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(ms >= 1000, "{ms}");
    assert!(!stored_open().await, "a refused report writes nothing");
    let s = taken(&b);
    assert_eq!((s.charged, s.exempt, s.over), (0, 0, 1));
}

#[tokio::test]
async fn a_refused_pool_report_writes_nothing_and_an_exempt_one_goes_through() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let uid = pool(&store, false).await;
    drain(&b, &me);
    let changed = PoolState {
        capacity_bytes: 99 << 30,
        ..pool_state(uid, false)
    };
    let e = report_pool(
        &torngat_seam::Seam::serving(store.clone(), None),
        &me,
        &n("p1"),
        changed,
        spend(&b, &me),
    )
    .await
    .unwrap_err();
    assert_eq!(e.code(), tonic::Code::ResourceExhausted);
    let stored = store
        .get(&keys::storage_pool(&n("p1")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&stored.value).unwrap();
    assert_eq!(v["status"]["capacity_bytes"], 100u64 << 30);
}

#[tokio::test]
async fn count_only_serves_a_node_with_an_empty_bucket_and_counts_it() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::CountOnly));
    let pool = pool(&store, false).await;
    let uid = volume(&store, pool, false).await;
    // 6 writes that open and close the volume, against a bucket of 2.
    for i in 0..6 {
        report_volume(
            &torngat_seam::Seam::serving(store.clone(), None),
            &me,
            &project(),
            &n("v1"),
            volume_state(uid, i % 2 == 1, false),
            spend(&b, &me),
        )
        .await
        .unwrap();
    }
    let s = taken(&b);
    // Closing is exempt (3 writes), opening charged (3): the third is over the burst of 2 and
    // served all the same.
    assert_eq!((s.charged, s.exempt, s.over, s.nodes_over), (3, 3, 2, 1));
}

#[test]
fn only_the_write_that_confirms_a_delete_is_exempt() {
    let instance = |marked: bool, phase: &str, observed: u64| -> Instance {
        let mut v = json!({
            "metadata": {"name": "i1", "scope": project(), "uid": Uuid::from_u128(1), "generation": 2},
            "spec": {"vcpus": 1, "memory_mib": 512},
            "status": {"phase": phase, "observed_generation": observed},
        });
        if marked {
            v["metadata"]["delete_time"] = json!("2026-01-01T00:00:00Z");
        }
        serde_json::from_value(v).unwrap()
    };
    let running = instance(true, "running", 1);
    let stopped = instance(true, "stopped", 2);
    // Confirmed: marked, stopped at the generation that carries the delete.
    assert!(service::confirms_delete(&running, &stopped));
    // Once confirmed, it cannot be confirmed again before it reports otherwise.
    assert!(!service::confirms_delete(&stopped, &stopped));
    // Not marked: an ordinary report. Stopped at an older generation: not a confirmation.
    assert!(!service::confirms_delete(
        &instance(false, "running", 1),
        &instance(false, "stopped", 2)
    ));
    assert!(!service::confirms_delete(
        &running,
        &instance(true, "stopped", 1)
    ));
}

#[test]
fn a_new_node_of_an_old_name_has_its_own_bucket() {
    let b = budget(Mode::Enforce);
    let old = caller("n1");
    drain(&b, &old);
    assert!(b.charge(&old).is_err());
    let new = Caller {
        name: Name::new("n1").unwrap(),
        uid: Uuid::from_u128(99),
    };
    assert!(b.charge(&new).is_ok());
}

/// A controller (its handle has `Volume.Key`), node `n1` active, its pool `p1`, and the attached
/// volumes `names` of the project: their uids.
async fn keyed(store: &Store, names: &[&str]) -> (crate::Controller, Vec<Uuid>) {
    let ctl = crate::Controller::new(
        store.clone(),
        std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    put(
        store,
        keys::node(&n("n1")).unwrap(),
        json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": node_uid("n1"),
                         "generation": 1},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active"},
        }),
    )
    .await;
    torngat_apiserver::testing::write_project(store, "acme", "web").await;
    let pool = pool(store, false).await;
    let mut uids = Vec::new();
    for name in names {
        let uid = Uuid::now_v7();
        put(
            store,
            keys::volume(&project(), &n(name)).unwrap(),
            json!({
                "metadata": {"name": name, "scope": project(), "uid": uid, "generation": 1},
                "spec": {"volume_type": "t", "size_gib": 1},
                "status": {"phase": "ready", "pool": {"name": "p1", "uid": pool},
                           "attached_to": USER, "epoch": 1,
                           "grants": grants(caller("n1").uid)},
            }),
        )
        .await;
        uids.push(uid);
    }
    (ctl, uids)
}

/// `Volume.Key` for volume `name` of uid `uid`, asked for `me`, its writes charged after the call
/// as `get_volume_key` charges them: whether a key was given.
async fn key_charged(
    ctl: &crate::Controller,
    b: &WriteBudget,
    me: &Caller,
    name: &str,
    uid: Uuid,
) -> bool {
    let answer = ctl
        .seam
        .volume_key(me.name.clone(), me.uid, project(), n(name), uid, 1)
        .await;
    spend(b, me).made(answer.writes);
    answer.key.is_ok()
}

/// #144 S2-3b (owner's decision Q367 a): a key request's writes are counted after the call, as
/// many as `Volume.Key` proposed: 2 for its project's first key, 1 for another volume of it, none
/// once made, none for a refusal that wrote nothing. Counted as exempt since #158's enforcement
/// (owner's decision of 2026-12-19), each taking a token when there is one. On `Spend` and the operation together, not
/// on the handler: that `get_volume_key` charges as many as the answer counts is pinned over the
/// endpoint by `a_key_request_takes_from_the_bucket_the_writes_the_operation_counts`
/// (`tests/write_budget.rs`, for a call of 2 writes); that it names `spend` at all, by
/// `every_store_write_of_a_control_call_passes_the_budget`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_request_is_charged_after_for_the_writes_it_proposed() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::CountOnly));
    let (ctl, uids) = keyed(&store, &["v1", "v2"]).await;
    assert!(key_charged(&ctl, &b, &me, "v1", uids[0]).await);
    assert_eq!(taken(&b).exempt, 2);
    assert!(key_charged(&ctl, &b, &me, "v2", uids[1]).await);
    assert_eq!(taken(&b).exempt, 1);
    assert!(key_charged(&ctl, &b, &me, "v1", uids[0]).await);
    assert!(b.take_summary().is_none(), "nothing charged");
    // Refused before any write: another uid.
    assert!(!key_charged(&ctl, &b, &me, "v1", Uuid::now_v7()).await);
    assert!(b.take_summary().is_none(), "nothing charged");
    store.shutdown().await.unwrap();
}

/// #144 S2-3b, the limit of Q367 a: a count made after the write cannot refuse it. #158 (owner's
/// decision of 2026-12-19): under an enforcing budget with the node's bucket empty, the key is
/// given; its two writes are counted as exempt, neither as charged nor as over (under enforcement
/// `over` means refused), and the node's next charged write is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_request_under_enforcement_is_served_and_counted_exempt() {
    let (_dir, store) = store().await;
    let (me, b) = (caller("n1"), budget(Mode::Enforce));
    let (ctl, uids) = keyed(&store, &["v1"]).await;
    drain(&b, &me);
    assert!(key_charged(&ctl, &b, &me, "v1", uids[0]).await, "given");
    let s = taken(&b);
    assert_eq!((s.charged, s.exempt, s.over), (0, 2, 0));
    assert!(spend(&b, &me).charged().is_err(), "still refused");
    store.shutdown().await.unwrap();
}

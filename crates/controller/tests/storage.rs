//! Storage over the control protocol: pools, placement, growth, deletion, volume keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env, env_with, n, node_cfg, set_phase};
use serde::Serialize;
use serde_json::json;
use tonic::Code;
use tonic::transport::Channel;
use torngat_api::operation::{Operation, OperationVerb};
use torngat_api::storage::{StoragePool, Volume, VolumeOwner, VolumePhase, VolumeUse};
use torngat_api::{Name, Scope};
use torngat_controller::storage::{PlaceError, place_volume};
use torngat_controller::volume_keys::{self, PlatformKeyError, VolumeKeyRecord};
use torngat_controller::{Controller, destroy_volume_keys_once, keys};
use torngat_proto::storage::v1::{PoolHealth, Scan, pool_health, scan};
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{PoolReport, VolumeKeyRequest, VolumeReport};
use torngat_store::{Key, Precondition, Store};
use uuid::Uuid;

type Client = ControlClient<Channel>;

fn scope() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

async fn put(store: &Store, key: Key, v: &impl Serialize) {
    store
        .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

/// A stopped instance that lists volume `vol`, so that the controller keeps the volume attached to
/// it (a volume attached to an instance that does not exist is released). Returns its uid.
async fn user_of(e: &Env, scope: &Scope, vol: &str) -> Uuid {
    let name = format!("user-{vol}");
    let o = object(
        &name,
        scope,
        json!({"vcpus": 1, "memory_mib": 64, "power_state": "stopped", "disks": [{"volume": vol}]}),
        json!({}),
    );
    let uid: Uuid = serde_json::from_value(o["metadata"]["uid"].clone()).unwrap();
    put(&e.store, keys::instance(scope, &n(&name)).unwrap(), &o).await;
    uid
}

fn object(
    name: &str,
    scope: &Scope,
    spec: serde_json::Value,
    status: serde_json::Value,
) -> serde_json::Value {
    json!({
        "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": spec,
        "status": status,
    })
}

/// An enrolled and registered node's credentials.
/// An enrolled and registered node, and its connection.
async fn node(e: &Env, name: &str, phase: &str) -> Client {
    torngat_agent::connect(&node_cfg(e, name, phase).await)
        .await
        .unwrap()
}

async fn pool(e: &Env, name: &str, node: &str) -> StoragePool {
    // On the node by its id, as the API makes it (#181).
    let o = object(
        name,
        &Scope::Platform,
        json!({"node": node, "driver": "lvm", "source": "data"}),
        json!({"node_uid": common::node_uid(node)}),
    );
    put(&e.store, keys::storage_pool(&n(name)).unwrap(), &o).await;
    serde_json::from_value(o).unwrap()
}

async fn save(e: &Env, scope: &Scope, v: &Volume) {
    put(&e.store, keys::volume(scope, &v.metadata.name).unwrap(), v).await;
}

/// A volume that has space in the pool.
async fn volume(e: &Env, scope: &Scope, name: &str, pool: &StoragePool) -> Volume {
    let user = user_of(e, scope, name).await;
    let v = object(
        name,
        scope,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({
            "phase": "placed",
            "pool": {"name": pool.metadata.name, "uid": pool.metadata.uid},
            "attached_to": user,
            "epoch": 1,
            "grants": common::grants(pool.spec.node.as_str(), Some(user)),
        }),
    );
    let v: Volume = serde_json::from_value(v).unwrap();
    save(e, scope, &v).await;
    v
}

async fn ask(
    c: &mut Client,
    project: &str,
    name: &str,
    uid: Uuid,
    epoch: u64,
) -> Result<Vec<u8>, Code> {
    c.get_volume_key(VolumeKeyRequest {
        org: "acme".into(),
        project: project.into(),
        name: name.into(),
        uid: uid.to_string(),
        epoch,
    })
    .await
    .map(|r| r.into_inner().key)
    .map_err(|s| s.code())
}

async fn key(c: &mut Client, v: &Volume) -> Result<Vec<u8>, Code> {
    ask(
        c,
        "web",
        v.metadata.name.as_str(),
        v.metadata.uid,
        v.status.epoch,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_node_that_has_the_volume_gets_its_key() {
    // States are set by hand: no background passes.
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let mut n2 = node(&e, "n2", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let v = volume(&e, &scope(), "a", &p).await;
    let w = volume(&e, &scope(), "b", &p).await;

    // Two first calls at once get the same key.
    let mut other = n1.clone();
    let (a, b) = tokio::join!(key(&mut n1, &v), key(&mut other, &v));
    let a = a.unwrap();
    assert_eq!(a.len(), 32);
    assert_eq!(Ok(&a), b.as_ref());
    assert_eq!(key(&mut n1, &v).await.as_ref(), Ok(&a));
    assert_ne!(key(&mut n1, &w).await.unwrap(), a);

    // Another node, a volume that does not exist, and one of another project: the same answer.
    assert_eq!(key(&mut n2, &v).await, Err(Code::PermissionDenied));
    let uid = v.metadata.uid;
    for (project, name, uid) in [
        ("web", "nope", uid),
        ("web", "a", Uuid::now_v7()),
        ("web", "a", w.metadata.uid),
        ("other", "a", uid),
    ] {
        assert_eq!(
            ask(&mut n1, project, name, uid, 1).await,
            Err(Code::PermissionDenied)
        );
    }
    assert_eq!(
        ask(&mut n1, "../x", "a", uid, 1).await,
        Err(Code::InvalidArgument)
    );

    // Nothing in the store is the key itself.
    let hex = torngat_pki::hex(&a);
    for (_, row) in e.store.local_dump().unwrap() {
        let text = String::from_utf8_lossy(&row.value).into_owned();
        assert!(!text.contains(&hex));
        assert!(!row.value.windows(32).any(|x| x == a));
    }

    // A pool made anew under the same name is not the volume's pool.
    pool(&e, "n1-data", "n1").await;
    assert_eq!(key(&mut n1, &v).await, Err(Code::PermissionDenied));

    // A revoked node gets nothing, on an open connection.
    let p = pool(&e, "n2-data", "n2").await;
    let x = volume(&e, &scope(), "c", &p).await;
    key(&mut n2, &x).await.unwrap();
    e.store
        .delete(keys::node_identity(&n("n2")).unwrap(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(key(&mut n2, &x).await, Err(Code::PermissionDenied));
    e.store.shutdown().await.unwrap();
}

/// #181: a node removed and another joined under its name inherits nothing of it. A pool written
/// for the old node (its `node_uid`) is on no node: the new one gets no volume placed there and
/// no key of a volume in it. The control: the same pool with the new node's id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_an_old_name_gets_no_pool_no_volume_and_no_volume_key() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let pkey = keys::storage_pool(&n("n1-data")).unwrap();
    let old = Uuid::now_v7();
    change::<StoragePool>(&e, pkey.clone(), |p| {
        p.status.node_uid = Some(old);
        p.status.claimed = true;
        p.status.ready = true;
        p.status.capacity_bytes = 10 << 30;
        p.status.allocation_unit_bytes = 4 << 20;
    })
    .await;
    volume_type(&e, "fast", &["n1-data"]).await;
    let v = volume(&e, &scope(), "a", &p).await;
    assert_eq!(key(&mut n1, &v).await, Err(Code::PermissionDenied));
    let new = pending(&e, "b", 1).await;
    assert!(
        matches!(
            place(&e, &new, Some("n1")).await,
            Err(PlaceError::NoRoom(_))
        ),
        "a volume placed on the old node's pool"
    );
    // The control.
    change::<StoragePool>(&e, pkey, |p| {
        p.status.node_uid = Some(common::node_uid("n1"));
    })
    .await;
    assert_eq!(key(&mut n1, &v).await.map(|k| k.len()), Ok(32));
    place(&e, &new, Some("n1")).await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// A just-deposed leader (its store still reads and writes, but refuses the leadership
/// confirmation) gives no volume key: `UNAVAILABLE`, and the same key once confirmed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_key_is_given_only_by_the_confirmed_leader() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let v = volume(&e, &scope(), "a", &p).await;
    let a = key(&mut n1, &v).await.unwrap();
    e.store.refuse_confirmations(true);
    assert_eq!(key(&mut n1, &v).await, Err(Code::Unavailable));
    e.store.refuse_confirmations(false);
    assert_eq!(key(&mut n1, &v).await, Ok(a));
    e.store.shutdown().await.unwrap();
}

/// A key request's refusal as the node gets it: its code and its message.
async fn refusal(c: &mut Client, v: &Volume) -> (Code, String) {
    let s = c
        .get_volume_key(VolumeKeyRequest {
            org: "acme".into(),
            project: "web".into(),
            name: v.metadata.name.to_string(),
            uid: v.metadata.uid.to_string(),
            epoch: v.status.epoch,
        })
        .await
        .expect_err("refused");
    (s.code(), s.message().to_owned())
}

/// #144 S2-3b: each refusal of a key request keeps its code and its message, in the order the
/// control service checked them before the release became `Volume.Key` (rows 5 to 10 and 14 of
/// the re-check's table): another node's volume, a node not in service, a volume not in use, a
/// volume no instance uses, a key gone for a formatted volume, a destroyed key, a leader just
/// deposed. Passed before the operation too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_key_refusal_keeps_its_code_and_its_message() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let mut n2 = node(&e, "n2", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let mut v = volume(&e, &scope(), "a", &p).await;
    let user = v.status.attached_to;
    let not_ok = |c: Code, m: &str| (c, m.to_owned());

    // Row 5: another node's volume.
    assert_eq!(
        refusal(&mut n2, &v).await,
        not_ok(Code::PermissionDenied, "volume is not on this node")
    );
    // Row 6: a node not in service.
    set_phase(&e, "n1", "decommissioned").await;
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(Code::FailedPrecondition, "node is not active")
    );
    set_phase(&e, "n1", "active").await;
    // Row 7: a volume not in use.
    v.status.phase = VolumePhase::Pending;
    save(&e, &scope(), &v).await;
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(Code::FailedPrecondition, "volume is not in use")
    );
    v.status.phase = VolumePhase::Placed;
    // Row 8: no instance uses it.
    common::use_on(&mut v, "n1", None);
    save(&e, &scope(), &v).await;
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(Code::FailedPrecondition, "no instance uses the volume")
    );
    common::use_on(&mut v, "n1", user);
    // Row 9: formatted, without a key record.
    v.status.formatted = true;
    save(&e, &scope(), &v).await;
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(
            Code::Internal,
            "the volume's key is gone: it is not made again"
        )
    );
    v.status.formatted = false;
    save(&e, &scope(), &v).await;
    // Row 14: a leader just deposed (its key made, then refused).
    key(&mut n1, &v).await.unwrap();
    e.store.refuse_confirmations(true);
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(Code::Unavailable, "retry")
    );
    e.store.refuse_confirmations(false);
    // Row 10: a destroyed key (a tombstone of its uid).
    let mut tomb = record(&e, &v).await;
    tomb.wrapped = None;
    put(&e.store, keys::volume_key(v.metadata.uid).unwrap(), &tomb).await;
    assert_eq!(
        refusal(&mut n1, &v).await,
        not_ok(Code::FailedPrecondition, "the volume's key is destroyed")
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn states() {
    // States are set by hand: no background passes.
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let mut v = volume(&e, &scope(), "a", &p).await;
    let user = v.status.attached_to.unwrap();
    let no = Err(Code::FailedPrecondition);

    for phase in [
        VolumePhase::Pending,
        VolumePhase::Placing,
        VolumePhase::Deleting,
        VolumePhase::Failed,
    ] {
        v.status.phase = phase;
        save(&e, &scope(), &v).await;
        assert_eq!(key(&mut n1, &v).await, no, "{phase:?}");
    }
    v.status.phase = VolumePhase::Ready;

    // With data on it but without a key record, another key is never made.
    v.status.formatted = true;
    common::use_on(&mut v, "n1", Some(user));
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, Err(Code::Internal));
    // Nor once its first format began: its key was made before the record.
    v.status.formatted = false;
    v.status.format_started = true;
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, Err(Code::Internal));
    v.status.format_started = false;
    v.status.formatted = true;

    // Only while an instance uses it, also the first time; the node reports when it formatted it.
    v.status.formatted = false;
    common::use_on(&mut v, "n1", None);
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, no);
    common::use_on(&mut v, "n1", Some(user));
    save(&e, &scope(), &v).await;
    let k = key(&mut n1, &v).await;
    assert!(k.is_ok());
    let stored = |e: &Env| {
        let at = keys::volume(&scope(), &n("a")).unwrap();
        let store = patient(e);
        async move {
            let v = store.get(&at).await.unwrap().unwrap();
            serde_json::from_slice::<Volume>(&v.value).unwrap()
        }
    };
    assert!(!stored(&e).await.status.formatted);
    v.status.formatted = true;
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, k);
    common::use_on(&mut v, "n1", None);
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, no);
    common::use_on(&mut v, "n1", Some(user));
    save(&e, &scope(), &v).await;

    // #167 PR 6 (owner's decision Q266 a): the phases `draining`, `maintenance` and `failed` are
    // gone; only `active` is served.
    for (phase, ok) in [
        ("decommissioned", false),
        ("joining", false),
        ("active", true),
    ] {
        set_phase(&e, "n1", phase).await;
        assert_eq!(key(&mut n1, &v).await.is_ok(), ok, "{phase}");
    }

    v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    save(&e, &scope(), &v).await;
    assert_eq!(key(&mut n1, &v).await, no);
    v.metadata.delete_time = None;
    save(&e, &scope(), &v).await;

    // The project key is never replaced either: refused with its own text since #555, not as an
    // internal error.
    let project_key = common::project_key(&e.store, &scope()).await;
    e.store
        .delete(project_key, Precondition::None)
        .await
        .unwrap();
    assert_eq!(key(&mut n1, &v).await, Err(Code::FailedPrecondition));
    let w = volume(&e, &scope(), "b", &p).await;
    assert!(key(&mut n1, &w).await.is_ok());
    assert_eq!(key(&mut n1, &v).await, Err(Code::FailedPrecondition));
    e.store.shutdown().await.unwrap();
}

/// #167 PR 6 (spec 8, owner's decision Q266 a): nothing serves a `joining` node, whatever else
/// its record says: no volume key, no host target, no new instance. The same node `active`, with
/// the same roles, report and room, is served each (the control), and `joining` again it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_serves_a_joining_node() {
    use torngat_proto::v1::{HeartbeatRequest, HostTargetRequest};
    // States are set by hand: no background passes.
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let v = volume(&e, &scope(), "a", &p).await;
    let in_phase = |phase: &str| {
        json!({
            "metadata": {"name": "n1", "scope": Scope::Platform, "uid": common::node_uid("n1"),
                         "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": phase, "compute": {"state": "active", "instances": 0},
                "inventory": {"arch": "x86_64",
                    "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 34}]}},
        })
    };
    let instance = |name: &str| {
        object(
            name,
            &scope(),
            json!({"vcpus": 1, "memory_mib": 256}),
            json!({"phase": "pending"}),
        )
    };
    // The instance made while `joining` waits, and is placed once the node is `active` again.
    for (i, (phase, ok, placed)) in [
        ("active", true, 1),
        ("joining", false, 0),
        ("active", true, 2),
    ]
    .into_iter()
    .enumerate()
    {
        put(&e.store, keys::node(&n("n1")).unwrap(), &in_phase(phase)).await;
        if ok {
            // Live, as a node in service is.
            n1.heartbeat(HeartbeatRequest::default()).await.unwrap();
        }
        assert_eq!(key(&mut n1, &v).await.is_ok(), ok, "{phase}");
        let target = n1.get_host_target(HostTargetRequest {}).await;
        assert_eq!(
            target.err().map(|s| s.code()) != Some(Code::FailedPrecondition),
            ok,
            "{phase}"
        );
        let name = format!("vm-{i}");
        put(
            &e.store,
            keys::instance(&scope(), &n(&name)).unwrap(),
            &instance(&name),
        )
        .await;
        let got = torngat_controller::schedule_once(e.ctl.sched(), None)
            .await
            .unwrap();
        assert_eq!(got, placed, "{phase}");
    }
    e.store.shutdown().await.unwrap();
}

async fn record(e: &Env, v: &Volume) -> VolumeKeyRecord {
    let at = keys::volume_key(v.metadata.uid).unwrap();
    serde_json::from_slice(&patient(e).get(&at).await.unwrap().unwrap().value).unwrap()
}

/// A program of the customers' API (#571) cannot make the record of a volume that has a pool vanish,
/// after which the leader's pass would destroy its key; nor clear its pool first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_placed_volume_s_record_cannot_vanish_under_the_customers_caller() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let mut v = volume(&e, &scope(), "data", &p).await;
    key(&mut n1, &v).await.unwrap();
    let customers = torngat_seam::Seam::serving(e.store.clone(), None);
    let customers = customers.of_caller(torngat_seam::Caller::Tenant);
    let at = keys::volume(&scope(), &v.metadata.name).unwrap();
    let stored = e.store.get(&at).await.unwrap().unwrap();
    let as_read = Precondition::Revision(stored.revision);
    v.status.pool = None;
    let value = serde_json::to_vec(&v).unwrap();
    for refused in [
        customers.delete(at.clone(), as_read).await,
        customers.put(at.clone(), value, as_read).await,
    ] {
        let forged = matches!(refused, Err(torngat_store::StoreError::Refused(_)));
        assert!(forged, "{refused:?}");
    }
    assert_eq!(destroy_volume_keys_once(&e.store).await.unwrap(), 0);
    assert_eq!(e.store.get(&at).await.unwrap(), Some(stored));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_are_destroyed_with_their_volumes() {
    // States are set by hand: no background passes.
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1").await;
    let mut kept = volume(&e, &scope(), "kept", &p).await;
    let gone = volume(&e, &scope(), "gone", &p).await;
    let again = volume(&e, &scope(), "again", &p).await;
    for v in [&kept, &gone, &again] {
        key(&mut n1, v).await.unwrap();
    }
    // Still being deleted: kept.
    kept.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    kept.status.phase = VolumePhase::Deleting;
    save(&e, &scope(), &kept).await;
    let name: &Name = &gone.metadata.name;
    e.store
        .delete(keys::volume(&scope(), name).unwrap(), Precondition::None)
        .await
        .unwrap();
    // Another volume under the same name.
    let new = volume(&e, &scope(), "again", &p).await;
    key(&mut n1, &new).await.unwrap();

    // The controller's own pass may come first.
    destroy_volume_keys_once(&e.store).await.unwrap();
    assert_eq!(destroy_volume_keys_once(&e.store).await.unwrap(), 0);
    assert!(record(&e, &kept).await.wrapped.is_some());
    assert!(record(&e, &new).await.wrapped.is_some());
    assert!(record(&e, &gone).await.wrapped.is_none());
    assert!(record(&e, &again).await.wrapped.is_none());

    // The uid comes back: no key.
    save(&e, &scope(), &gone).await;
    let project_key = common::project_key(&e.store, &scope()).await;
    e.store
        .delete(project_key, Precondition::None)
        .await
        .unwrap();
    assert_eq!(key(&mut n1, &gone).await, Err(Code::FailedPrecondition));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_platform_key_is_never_replaced() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("platform.key");
    let load = || volume_keys::load_platform_key(&e.store, &path);
    let id = load().await.unwrap().id().to_owned();
    assert_eq!(load().await.unwrap().id(), id);

    // A crash before the record was written.
    e.store
        .delete(keys::platform_key().unwrap(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(load().await.unwrap().id(), id);

    // Other keys in the store, but no record: neither a new key nor the file is trusted.
    let project_key = common::project_key(&e.store, &scope()).await;
    put(&e.store, project_key.clone(), &json!({})).await;
    e.store
        .delete(keys::platform_key().unwrap(), Precondition::None)
        .await
        .unwrap();
    assert!(matches!(load().await, Err(PlatformKeyError::NoRecord)));
    e.store
        .delete(project_key, Precondition::None)
        .await
        .unwrap();
    assert_eq!(load().await.unwrap().id(), id);

    let aside = dir.path().join("aside");
    std::fs::rename(&path, &aside).unwrap();
    assert!(matches!(load().await, Err(PlatformKeyError::Missing(_))));
    assert!(!path.exists());
    torngat_keys::PlatformKey::generate()
        .unwrap()
        .save(&path)
        .unwrap();
    assert!(matches!(load().await, Err(PlatformKeyError::Wrong(_))));
    std::fs::rename(&aside, &path).unwrap();
    assert_eq!(load().await.unwrap().id(), id);
    e.store.shutdown().await.unwrap();
}

const GIB: u64 = 1 << 30;
const HEADER: u64 = torngat_api::storage::LUKS_HEADER_BYTES;

/// How long a test waits for what its controller and agent bring about ([`until`]).
const WITHIN: std::time::Duration = std::time::Duration::from_secs(25);

/// The store, for the test's own looks at it: a read waits as long as [`until`] does, not the
/// store's 5 s. A disk stalled for longer than that failed every test of this file then running,
/// `Unavailable`, at a look at a state each had [`WITHIN`] to reach (#139). The controller and the
/// agent under test keep the store's own bounds.
fn patient(e: &Env) -> Store {
    e.store
        .clone()
        .with_timeouts(WITHIN, torngat_store::WRITE_TIMEOUT)
}

/// The object at `key`, now.
async fn read<T: serde::de::DeserializeOwned>(e: &Env, key: Key) -> Option<T> {
    let v = patient(e).get(&key).await.unwrap()?;
    Some(serde_json::from_slice(&v.value).unwrap())
}

async fn pool_now(e: &Env, name: &str) -> Option<StoragePool> {
    read(e, keys::storage_pool(&n(name)).unwrap()).await
}

async fn volume_now(e: &Env, name: &str) -> Option<Volume> {
    read(e, keys::volume(&scope(), &n(name)).unwrap()).await
}

/// Until `f` holds; the controller's passes run every 100 ms.
async fn until<F: Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    // The agent also retries every 10 s.
    let end = std::time::Instant::now() + WITHIN;
    while !f().await {
        assert!(std::time::Instant::now() < end, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // A look that began in time may end late by the store's own bound of a read, no more.
    assert!(
        std::time::Instant::now() < end + torngat_store::READ_TIMEOUT,
        "late: {what}"
    );
}

fn report(name: &str, uid: Uuid, capacity: u64) -> PoolReport {
    PoolReport {
        name: name.into(),
        uid: uid.to_string(),
        ready: true,
        capacity_bytes: capacity,
        allocation_unit_bytes: 4 << 20,
        snapshots: false,
        checksums: true,
        message: String::new(),
        released: false,
        health: None,
    }
}

/// A pool that its node reported as ready.
async fn ready_pool(e: &Env, c: &mut Client, name: &str, node: &str, capacity: u64) -> StoragePool {
    let p = pool(e, name, node).await;
    until("claimed", || async {
        pool_now(e, name).await.unwrap().status.claimed
    })
    .await;
    c.report_pool(report(name, p.metadata.uid, capacity))
        .await
        .unwrap();
    pool_now(e, name).await.unwrap()
}

async fn volume_type(e: &Env, name: &str, pools: &[&str]) {
    let o = object(name, &Scope::Platform, json!({"pools": pools}), json!(null));
    put(&e.store, keys::volume_type(&n(name)).unwrap(), &o).await;
}

async fn pending(e: &Env, name: &str, gib: u64) -> Volume {
    let o = object(
        name,
        &scope(),
        json!({"volume_type": "fast", "size_gib": gib}),
        json!({}),
    );
    let v: Volume = serde_json::from_value(o).unwrap();
    save(e, &scope(), &v).await;
    v
}

fn ctl(e: &Env) -> Controller {
    Controller::new(
        e.store.clone(),
        std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    )
}

async fn place(e: &Env, v: &Volume, node: Option<&str>) -> Result<Volume, PlaceError> {
    let node = node.map(|x| (n(x), common::node_uid(x)));
    place_volume(
        ctl(e).sched(),
        &scope(),
        &v.metadata.name,
        v.metadata.uid,
        node.as_ref().map(|(x, u)| (x, *u)),
    )
    .await
}

/// #181: whatever rewrites a pool's status keeps its `node_uid`: the claim and the node's report
/// build the new status from the stored one. (A host network's status has no writer but the
/// API's update, pinned by `the_api_strips_a_node_uid_a_client_sends` in the API server's tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_keeps_the_node_uid_of_a_pool() {
    let e = env(Vec::new(), false).await;
    let mut c = node(&e, "n1", "active").await;
    let p = ready_pool(&e, &mut c, "n1-data", "n1", 10 << 30).await;
    assert!(p.status.ready && p.status.claimed, "{:?}", p.status);
    assert_eq!(p.status.node_uid, Some(common::node_uid("n1")));
    let mut again = report("n1-data", p.metadata.uid, 20 << 30);
    again.message = "half full".into();
    c.report_pool(again).await.unwrap();
    let p = pool_now(&e, "n1-data").await.unwrap();
    assert_eq!(p.status.capacity_bytes, 20 << 30);
    assert_eq!(p.status.node_uid, Some(common::node_uid("n1")));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pools_are_claimed_reported_and_released() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let mut n2 = node(&e, "n2", "active").await;
    let p = pool(&e, "data", "n1").await;
    let uid = p.metadata.uid;
    until("claimed", || async {
        pool_now(&e, "data").await.unwrap().status.claimed
    })
    .await;

    // Only its node sees it and reports on it, for this pool only.
    let mut stream = common::sync(&mut n1).await.unwrap();
    let set = stream.message().await.unwrap().unwrap();
    assert_eq!(set.pools_json.len(), 1);
    // One stream per node: a newer one ends it.
    let mut newer = common::sync(&mut n1).await.unwrap();
    newer.message().await.unwrap().unwrap();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), stream.message())
        .await
        .unwrap();
    assert_eq!(ended.unwrap_err().code(), Code::Aborted);
    let mut s2 = common::sync(&mut n2).await.unwrap();
    assert!(s2.message().await.unwrap().unwrap().pools_json.is_empty());
    let code = |r: Result<tonic::Response<_>, tonic::Status>| r.map(|_| ()).map_err(|s| s.code());
    assert_eq!(
        code(n2.report_pool(report("data", uid, GIB)).await),
        Err(Code::PermissionDenied)
    );
    let other = report("data", Uuid::now_v7(), GIB);
    assert_eq!(
        code(n1.report_pool(other).await),
        Err(Code::PermissionDenied)
    );
    for unit in [0, 3, 2 << 30] {
        let r = PoolReport {
            allocation_unit_bytes: unit,
            ..report("data", uid, GIB)
        };
        assert_eq!(
            code(n1.report_pool(r).await),
            Err(Code::InvalidArgument),
            "{unit}"
        );
    }
    let early = PoolReport {
        released: true,
        ..report("data", uid, GIB)
    };
    assert_eq!(
        code(n1.report_pool(early.clone()).await),
        Err(Code::FailedPrecondition)
    );

    // A node never sets reservations. One held by a volume, and one by nothing.
    n1.report_pool(report("data", uid, 10 * GIB)).await.unwrap();
    let mut held = pending(&e, "held", 1).await;
    held.status.pool = Some(torngat_api::storage::PoolRef {
        name: n("data"),
        uid,
    });
    held.status.phase = VolumePhase::Placed;
    save(&e, &scope(), &held).await;
    let mut with = pool_now(&e, "data").await.unwrap();
    with.status.reservations.insert(held.metadata.uid, GIB);
    with.status.reservations.insert(Uuid::from_u128(7), 5);
    put(&e.store, keys::storage_pool(&n("data")).unwrap(), &with).await;
    n1.report_pool(report("data", uid, 10 * GIB)).await.unwrap();
    let now = pool_now(&e, "data").await.unwrap();
    assert!(now.status.ready && now.status.claimed);
    assert!(now.status.reservations.contains_key(&held.metadata.uid));
    assert_eq!(now.status.capacity_bytes, 10 * GIB);
    assert!(now.status.capabilities.checksums);
    let other_unit = PoolReport {
        allocation_unit_bytes: 8 << 20,
        ..report("data", uid, 10 * GIB)
    };
    assert_eq!(
        code(n1.report_pool(other_unit).await),
        Err(Code::FailedPrecondition)
    );
    let broken = PoolReport {
        ready: false,
        allocation_unit_bytes: 0,
        message: "volume group not found".into(),
        ..report("data", uid, 0)
    };
    n1.report_pool(broken).await.unwrap();
    assert!(!pool_now(&e, "data").await.unwrap().status.ready);
    for hidden in ["a\u{202E}b", "a\nb", "\u{200B}", "\u{061C}", "\u{E0041}"] {
        let r = PoolReport {
            message: hidden.into(),
            ..report("data", uid, GIB)
        };
        assert_eq!(
            code(n1.report_pool(r).await),
            Err(Code::InvalidArgument),
            "{hidden:?}"
        );
    }
    n1.report_pool(report("data", uid, 10 * GIB)).await.unwrap();
    // Released, as no volume names it; the volume's stays.
    until("swept", || async {
        let r = pool_now(&e, "data").await.unwrap().status.reservations;
        r.len() == 1 && r.contains_key(&held.metadata.uid)
    })
    .await;
    // Gone, its space too.
    e.store
        .delete(
            keys::volume(&scope(), &n("held")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until("swept", || async {
        pool_now(&e, "data")
            .await
            .unwrap()
            .status
            .reservations
            .is_empty()
    })
    .await;

    // Deleted: not ready any more, removed once released, but not while a type lists it.
    volume_type(&e, "fast", &["data"]).await;
    let mut deleting = pool_now(&e, "data").await.unwrap();
    deleting.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    put(&e.store, keys::storage_pool(&n("data")).unwrap(), &deleting).await;
    n1.report_pool(report("data", uid, 10 * GIB)).await.unwrap();
    assert!(!pool_now(&e, "data").await.unwrap().status.ready);
    // Not while a volume names it.
    let mut v = pending(&e, "on-it", 1).await;
    v.status.pool = Some(torngat_api::storage::PoolRef {
        name: n("data"),
        uid,
    });
    v.status.phase = VolumePhase::Deleting;
    save(&e, &scope(), &v).await;
    assert_eq!(
        code(n1.report_pool(early.clone()).await),
        Err(Code::FailedPrecondition)
    );
    e.store
        .delete(
            keys::volume(&scope(), &n("on-it")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    n1.report_pool(early).await.unwrap();
    assert!(!pool_now(&e, "data").await.unwrap().status.claimed);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(pool_now(&e, "data").await.is_some());
    e.store
        .delete(keys::volume_type(&n("fast")).unwrap(), Precondition::None)
        .await
        .unwrap();
    until("removed", || async { pool_now(&e, "data").await.is_none() }).await;
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn space_is_never_promised_twice() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let mut n2 = node(&e, "n2", "active").await;
    // Room for exactly five 1 GiB volumes on p1.
    ready_pool(&e, &mut n1, "p1", "n1", 5 * (GIB + HEADER)).await;
    ready_pool(&e, &mut n2, "p2", "n2", 100 * GIB).await;
    volume_type(&e, "fast", &["p1", "p2"]).await;

    // The pool with the most room, or the one on the node asked for.
    let a = place(&e, &pending(&e, "a", 1).await, None).await.unwrap();
    assert_eq!(a.status.pool.as_ref().unwrap().name, n("p2"));
    assert_eq!(a.status.phase, VolumePhase::Placed);
    assert_eq!(a.status.granted_bytes, GIB);
    let p2 = pool_now(&e, "p2").await.unwrap();
    assert_eq!(p2.status.reservations[&a.metadata.uid], GIB + HEADER);
    assert!(matches!(
        place(&e, &a, None).await,
        Err(PlaceError::NotPending)
    ));
    let big = pending(&e, "big", 1000).await;
    assert!(matches!(
        place(&e, &big, None).await,
        Err(PlaceError::NoRoom(None))
    ));

    let many: Vec<Volume> = futures::future::join_all((0..10).map(|i| {
        let e = &e;
        async move { pending(e, &format!("v{i}"), 1).await }
    }))
    .await;
    let results = futures::future::join_all(many.iter().map(|v| {
        let e = &e;
        async move {
            loop {
                match place(e, v, Some("n1")).await {
                    Err(PlaceError::Conflict) => continue,
                    r => return r,
                }
            }
        }
    }))
    .await;
    let placed = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(placed, 5, "{results:?}");
    let p1 = pool_now(&e, "p1").await.unwrap();
    assert_eq!(p1.status.reservations.len(), 5);
    assert!(p1.status.reserved_bytes() <= p1.status.capacity_bytes);
    for (v, r) in many.iter().zip(&results) {
        let now = volume_now(&e, v.metadata.name.as_str()).await.unwrap();
        match r {
            Ok(_) => assert_eq!(now.status.phase, VolumePhase::Placed),
            Err(_) => {
                assert_eq!(now.status.phase, VolumePhase::Pending);
                assert!(now.status.pool.is_none() && now.status.granted_bytes == 0);
            }
        }
    }

    // Not on a pool being deleted, nor for a uid whose key was destroyed.
    let back = pending(&e, "back", 1).await;
    let tomb =
        json!({"scope": scope(), "name": "back", "project_key": Uuid::nil(), "wrapped": null});
    put(
        &e.store,
        keys::volume_key(back.metadata.uid).unwrap(),
        &tomb,
    )
    .await;
    assert!(matches!(
        place(&e, &back, None).await,
        Err(PlaceError::Destroyed)
    ));
    let mut p2 = pool_now(&e, "p2").await.unwrap();
    p2.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    put(&e.store, keys::storage_pool(&n("p2")).unwrap(), &p2).await;
    let late = pending(&e, "late", 1).await;
    assert!(matches!(
        place(&e, &late, None).await,
        Err(PlaceError::NoRoom(_))
    ));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_health_is_kept_and_a_faulted_pool_gets_no_volumes() {
    use torngat_api::storage::{PoolHealthState, PoolScan, ScanKind};
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = ready_pool(&e, &mut n1, "p1", "n1", 100 * GIB).await;
    volume_type(&e, "fast", &["p1"]).await;
    let uid = p.metadata.uid;
    assert_eq!(p.status.health.state, PoolHealthState::Unknown);
    let with = |h: PoolHealth| PoolReport {
        health: Some(h),
        ..report("p1", uid, 100 * GIB)
    };
    let scrubbed = 1_790_000_000;
    let degraded = PoolHealth {
        state: pool_health::State::Degraded.into(),
        checksum_errors: 3,
        scan: Some(Scan {
            kind: scan::Kind::Resilver.into(),
            percent: 42,
        }),
        last_scrub_end: scrubbed,
        last_scrub_errors: 1,
        message: "1 device(s) not online".into(),
        ..Default::default()
    };
    n1.report_pool(with(degraded.clone())).await.unwrap();
    let h = pool_now(&e, "p1").await.unwrap().status.health;
    assert_eq!(h.state, PoolHealthState::Degraded);
    assert_eq!(h.checksum_errors, 3);
    assert_eq!(
        h.scan,
        Some(PoolScan {
            kind: ScanKind::Resilver,
            percent: 42
        })
    );
    assert_eq!(h.last_scrub_time.unwrap().unix_timestamp(), scrubbed);
    assert_eq!(h.message.as_deref(), Some("1 device(s) not online"));
    // Degraded still takes volumes.
    place(&e, &pending(&e, "a", 1).await, None).await.unwrap();

    // The node no longer knows the last scrub (a resilver ran since): it is kept.
    let faulted = PoolHealth {
        state: pool_health::State::Faulted.into(),
        ..Default::default()
    };
    n1.report_pool(with(faulted)).await.unwrap();
    let h = pool_now(&e, "p1").await.unwrap().status.health;
    assert_eq!(h.state, PoolHealthState::Faulted);
    assert_eq!(h.last_scrub_time.unwrap().unix_timestamp(), scrubbed);
    assert_eq!((h.last_scrub_errors, h.scan), (1, None));
    assert!(matches!(
        place(&e, &pending(&e, "b", 1).await, None).await,
        Err(PlaceError::NoRoom(_))
    ));

    // Out of range, or a scrub that ends in the future (a clock ahead).
    let refused = |h: PoolHealth| {
        let mut n1 = n1.clone();
        async move { n1.report_pool(with(h)).await.unwrap_err().code() }
    };
    let over = PoolHealth {
        scan: Some(Scan {
            kind: scan::Kind::Scrub.into(),
            percent: 101,
        }),
        ..Default::default()
    };
    assert_eq!(refused(over).await, Code::InvalidArgument);
    let hidden = PoolHealth {
        message: "a\u{202e}b".into(),
        ..Default::default()
    };
    assert_eq!(refused(hidden).await, Code::InvalidArgument);
    let ahead = PoolHealth {
        state: pool_health::State::Healthy.into(),
        last_scrub_end: time::OffsetDateTime::now_utc().unix_timestamp() + 30 * 86_400,
        ..Default::default()
    };
    n1.report_pool(with(ahead)).await.unwrap();
    let h = pool_now(&e, "p1").await.unwrap().status.health;
    assert_eq!(h.state, PoolHealthState::Healthy);
    assert_eq!(h.last_scrub_time.unwrap().unix_timestamp(), scrubbed);
    // Not ready: health is not known, the last scrub stays.
    n1.report_pool(PoolReport {
        ready: false,
        health: Some(degraded),
        ..report("p1", uid, 0)
    })
    .await
    .unwrap();
    let h = pool_now(&e, "p1").await.unwrap().status.health;
    assert_eq!(h.state, PoolHealthState::Unknown);
    assert_eq!(h.last_scrub_time.unwrap().unix_timestamp(), scrubbed);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_placement_growth_and_deletion() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let mut n2 = node(&e, "n2", "active").await;
    let p = ready_pool(&e, &mut n1, "p1", "n1", 4 * (GIB + HEADER)).await;
    volume_type(&e, "fast", &["p1"]).await;
    let pool_ref = json!({"name": "p1", "uid": p.metadata.uid});

    // Placing, as after a crash: the pass reserves, or gives the pool back without room.
    let mut a = pending(&e, "a", 1).await;
    a.status.phase = VolumePhase::Placing;
    a.status.pool = serde_json::from_value(pool_ref.clone()).unwrap();
    a.status.granted_bytes = GIB;
    save(&e, &scope(), &a).await;
    until("placed", || async {
        volume_now(&e, "a").await.unwrap().status.phase == VolumePhase::Placed
    })
    .await;
    let mut b = pending(&e, "b", 10).await;
    b.status = a.status.clone();
    b.status.phase = VolumePhase::Placing;
    save(&e, &scope(), &b).await;
    until("back to pending", || async {
        let v = volume_now(&e, "b").await.unwrap();
        v.status.phase == VolumePhase::Pending && v.status.pool.is_none()
    })
    .await;

    // Growth: reserved first, then granted; too much waits.
    let mut a = volume_now(&e, "a").await.unwrap();
    a.spec.size_gib = 3;
    save(&e, &scope(), &a).await;
    until("grown", || async {
        volume_now(&e, "a").await.unwrap().status.granted_bytes == 3 * GIB
    })
    .await;
    let uid = a.metadata.uid;
    assert_eq!(
        pool_now(&e, "p1").await.unwrap().status.reservations[&uid],
        3 * GIB + HEADER
    );
    let mut a = volume_now(&e, "a").await.unwrap();
    a.spec.size_gib = 100;
    save(&e, &scope(), &a).await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        volume_now(&e, "a").await.unwrap().status.granted_bytes,
        3 * GIB
    );
    assert_eq!(
        pool_now(&e, "p1").await.unwrap().status.reservations[&uid],
        3 * GIB + HEADER
    );

    // The node reports it created: ready, and never larger than granted.
    let vr = |created, size, deleted| VolumeReport {
        org: "acme".into(),
        project: "web".into(),
        name: "a".into(),
        uid: uid.to_string(),
        created,
        size_bytes: size,
        deleted,
        message: String::new(),
        formatted: false,
        open: false,
        filled: false,
        format_started: false,
        ..Default::default()
    };
    let code = |r: Result<tonic::Response<_>, tonic::Status>| r.map(|_| ()).map_err(|s| s.code());
    assert_eq!(
        code(n2.report_volume(vr(true, GIB, false)).await),
        Err(Code::PermissionDenied)
    );
    n1.report_volume(vr(true, 50 * GIB, false)).await.unwrap();
    let now = volume_now(&e, "a").await.unwrap();
    assert_eq!(now.status.phase, VolumePhase::Ready);
    assert_eq!(now.status.size_bytes, 3 * GIB);
    assert_eq!(
        code(n1.report_volume(vr(false, 0, true)).await),
        Err(Code::FailedPrecondition)
    );

    // Deletion: once the node deleted the blocks, the space, the key and the object go.
    let mut a = now;
    let user = user_of(&e, &scope(), "a").await;
    common::use_on(&mut a, "n1", Some(user));
    save(&e, &scope(), &a).await;
    key(&mut n1, &a).await.unwrap();
    a = volume_now(&e, "a").await.unwrap();
    // The record of a first format (reported once the node has the key) is kept, and never
    // cleared by a report without it.
    assert!(!a.status.format_started);
    n1.report_volume(VolumeReport {
        format_started: true,
        ..vr(true, 3 * GIB, false)
    })
    .await
    .unwrap();
    n1.report_volume(vr(true, 3 * GIB, false)).await.unwrap();
    a = volume_now(&e, "a").await.unwrap();
    assert!(a.status.format_started && !a.status.formatted);
    a.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    a.status.phase = VolumePhase::Deleting;
    save(&e, &scope(), &a).await;
    let set = common::sync(&mut n1)
        .await
        .unwrap()
        .message()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(set.volumes_json.len(), 1);
    // With the volume's type (its disk limits).
    let types: Vec<torngat_api::storage::VolumeType> = set
        .volume_types_json
        .iter()
        .map(|b| serde_json::from_slice(b).unwrap())
        .collect();
    assert_eq!(types.len(), 1);
    assert_eq!(types[0].metadata.name, a.spec.volume_type);
    n1.report_volume(vr(false, 0, true)).await.unwrap();
    assert!(volume_now(&e, "a").await.is_none());
    assert!(
        !pool_now(&e, "p1")
            .await
            .unwrap()
            .status
            .reservations
            .contains_key(&uid)
    );
    assert!(record(&e, &a).await.wrapped.is_none());
    // Repeated: nothing left to do, and the name may be used again.
    assert_eq!(
        code(n1.report_volume(vr(false, 0, true)).await),
        Err(Code::PermissionDenied)
    );
    e.store.shutdown().await.unwrap();
}

/// Changes an object with compare-and-swap.
async fn change<T: Serialize + serde::de::DeserializeOwned>(e: &Env, key: Key, f: impl Fn(&mut T)) {
    loop {
        let v = patient(e).get(&key).await.unwrap().unwrap();
        let mut o: T = serde_json::from_slice(&v.value).unwrap();
        f(&mut o);
        let r = e
            .store
            .put(
                key.clone(),
                serde_json::to_vec(&o).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await;
        match r {
            Ok(_) => return,
            Err(torngat_store::StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => panic!("{e}"),
        }
    }
}

async fn change_volume(e: &Env, name: &str, f: impl Fn(&mut Volume)) {
    change(e, keys::volume(&scope(), &n(name)).unwrap(), f).await;
}

/// An instance placed on `node`, with these data disks.
async fn instance(e: &Env, name: &str, node: &str, disks: &[&str]) -> Uuid {
    let disks: Vec<_> = disks.iter().map(|d| json!({"volume": d})).collect();
    let o = object(
        name,
        &scope(),
        json!({"vcpus": 1, "memory_mib": 256, "disks": disks}),
        json!({"phase": "scheduled", "node": node, "node_uid": common::node_uid(node)}),
    );
    put(&e.store, keys::instance(&scope(), &n(name)).unwrap(), &o).await;
    serde_json::from_value(o["metadata"]["uid"].clone()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_looks_after_its_storage() {
    use torngat_agent::storage::{FakeCrypt, FileDriver, mapping};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path().join("data");
    std::fs::create_dir(&dir).unwrap();
    let crypt = FakeCrypt::default();
    tokio::spawn(torngat_agent::run(
        node_cfg(&e, "n1", "active").await,
        torngat_agent::FakeRuntime::default(),
        FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
    ));

    // Claimed and marked as this cluster's pool.
    let p = pool(&e, "data", "n1").await;
    until("pool ready", || async {
        let s = pool_now(&e, "data").await.unwrap().status;
        s.ready && s.capacity_bytes == 8 * GIB && s.allocation_unit_bytes == 4 << 20
    })
    .await;
    let mark = std::fs::read_to_string(dir.join(".torngat-pool")).unwrap();
    assert!(mark.contains(&p.metadata.uid.to_string()));

    // Something the platform does not know is shown and left alone.
    let stray = dir.join(format!("{}.img", Uuid::now_v7()));
    std::fs::write(&stray, b"not ours").unwrap();
    until("stray volume shown", || async {
        let m = pool_now(&e, "data").await.unwrap().status.message;
        m.is_some_and(|m| m.contains("does not know"))
    })
    .await;

    // Created on the node; not opened while no instance uses it.
    volume_type(&e, "fast", &["data"]).await;
    let v = pending(&e, "v1", 1).await;
    let uid = v.metadata.uid;
    place(&e, &v, Some("n1")).await.unwrap();
    let file = dir.join(format!("{uid}.img"));
    until("volume ready", || async {
        let s = volume_now(&e, "v1").await.unwrap().status;
        s.phase == VolumePhase::Ready && s.size_bytes == GIB
    })
    .await;
    assert!(std::fs::metadata(&file).unwrap().len() >= GIB + (16 << 20));
    assert!(crypt.state().open.is_empty() && crypt.state().formatted.is_empty());

    // Used by an instance on this node: formatted once, then opened.
    let i1 = instance(&e, "i1", "n1", &["v1"]).await;
    let disks = |list: &'static [&'static str]| {
        let e = &e;
        async move {
            change(
                e,
                keys::instance(&scope(), &n("i1")).unwrap(),
                |i: &mut torngat_api::compute::Instance| {
                    i.spec.disks = list
                        .iter()
                        .map(|d| torngat_api::compute::DiskRef { volume: n(d) })
                        .collect();
                },
            )
            .await;
        }
    };
    until("opened", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    assert!(crypt.state().formatted.contains_key(&file));
    assert_eq!(
        volume_now(&e, "v1").await.unwrap().status.attached_to,
        Some(i1)
    );
    until("formatted reported", || async {
        volume_now(&e, "v1").await.unwrap().status.formatted
    })
    .await;

    // Grown while open.
    change_volume(&e, "v1", |v| v.spec.size_gib = 2).await;
    until("grown", || async {
        volume_now(&e, "v1").await.unwrap().status.size_bytes == 2 * GIB
    })
    .await;
    assert!(std::fs::metadata(&file).unwrap().len() >= 2 * GIB + (16 << 20));

    // Closed when no longer used, and when left open by an agent that stopped.
    let other = mapping(Uuid::now_v7());
    crypt.state().open.insert(other.clone(), file.clone());
    disks(&[]).await;
    until("closed", || async { crypt.state().open.is_empty() }).await;
    until("released", || async {
        volume_now(&e, "v1")
            .await
            .unwrap()
            .status
            .attached_to
            .is_none()
    })
    .await;

    // A header that is gone is not made again.
    let key = crypt.state().formatted.remove(&file).unwrap();
    disks(&["v1"]).await;
    until("refused to format again", || async {
        let m = volume_now(&e, "v1").await.unwrap().status.message;
        m.is_some_and(|m| m.contains("not formatted again"))
    })
    .await;
    assert!(crypt.state().open.is_empty());
    crypt.state().formatted.insert(file.clone(), key);

    // Deleted: blocks, then the object; the stray file stays.
    disks(&[]).await;
    until("released", || async {
        volume_now(&e, "v1")
            .await
            .unwrap()
            .status
            .attached_to
            .is_none()
    })
    .await;
    change_volume(&e, "v1", |v| {
        v.status.phase = VolumePhase::Deleting;
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    })
    .await;
    until("volume gone", || async {
        volume_now(&e, "v1").await.is_none()
    })
    .await;
    assert!(!file.exists());
    assert!(stray.exists());

    // The pool is released once only the stray file is left and that is removed.
    e.store
        .delete(keys::volume_type(&n("fast")).unwrap(), Precondition::None)
        .await
        .unwrap();
    change(
        &e,
        keys::storage_pool(&n("data")).unwrap(),
        |p: &mut StoragePool| {
            p.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
        },
    )
    .await;
    until("release refused", || async {
        let m = pool_now(&e, "data").await.unwrap().status.message;
        m.is_some_and(|m| m.contains("holds volumes"))
    })
    .await;
    std::fs::remove_file(&stray).unwrap();
    until("pool gone", || async {
        pool_now(&e, "data").await.is_none()
    })
    .await;
    assert!(!dir.join(".torngat-pool").exists());
}

/// A running agent with fake encryption, on files under a directory: it can be stopped as a
/// process ends (its task dropped, with what it was doing) and started again. Its file driver is
/// kept across a restart: what it attached stays attached, as a device does.
struct Agent {
    cfg: torngat_agent::AgentConfig,
    root: std::path::PathBuf,
    crypt: torngat_agent::storage::FakeCrypt,
    drivers: torngat_agent::storage::Builtin,
    task: tokio::task::JoinHandle<torngat_agent::Stopped>,
}

impl Agent {
    fn start(
        cfg: torngat_agent::AgentConfig,
        root: &std::path::Path,
        crypt: &torngat_agent::storage::FakeCrypt,
    ) -> Self {
        let files = torngat_agent::storage::FileDriver::new(root, 8 * GIB, false);
        Self::with(
            cfg,
            root,
            crypt,
            torngat_agent::storage::Builtin::new(Some(files)),
        )
    }

    fn with(
        cfg: torngat_agent::AgentConfig,
        root: &std::path::Path,
        crypt: &torngat_agent::storage::FakeCrypt,
        drivers: torngat_agent::storage::Builtin,
    ) -> Self {
        let task = tokio::spawn(torngat_agent::run(
            cfg.clone(),
            torngat_agent::FakeRuntime::default(),
            drivers.clone(),
            crypt.clone(),
        ));
        Self {
            cfg,
            root: root.to_owned(),
            crypt: crypt.clone(),
            drivers,
            task,
        }
    }

    /// Whether the file driver has volume `uid` of the pool `data` attached.
    async fn attached(&self, uid: Uuid) -> bool {
        use torngat_agent::storage::{Driver, Drivers};
        use torngat_proto::storage::v1::{ListVolumesRequest, Pool};
        // The pool's mark: its cluster's uid and its own.
        let mark = std::fs::read_to_string(self.root.join("data").join(".torngat-pool")).unwrap();
        let (cluster_uid, pool) = mark.trim().split_once(' ').unwrap();
        let pool = Pool {
            uid: pool.into(),
            cluster_uid: cluster_uid.into(),
            source: "data".into(),
        };
        let listed = self
            .drivers
            .get(torngat_api::storage::StorageDriver::Lvm)
            .list_volumes(ListVolumesRequest { pool: Some(pool) })
            .await
            .unwrap();
        listed
            .volumes
            .iter()
            .any(|v| v.uid == uid.to_string() && v.attached)
    }

    /// Drops the agent's task, in the middle of a pass if one runs.
    async fn stop(mut self) -> Self {
        self.task.abort();
        assert!((&mut self.task).await.unwrap_err().is_cancelled());
        self
    }

    fn restart(self) -> Self {
        Self::with(self.cfg, &self.root, &self.crypt, self.drivers)
    }
}

/// An agent with fake encryption on node `n1`, its pool `data` and the ready volume `v1` there, not
/// used yet: the encryption, the volume's file (its device), the volume's uid and the agent.
async fn agent_with_a_volume(
    e: &Env,
    root: &std::path::Path,
) -> (
    torngat_agent::storage::FakeCrypt,
    std::path::PathBuf,
    Uuid,
    Agent,
) {
    use torngat_agent::storage::FakeCrypt;
    std::fs::create_dir(root.join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let agent = Agent::start(node_cfg(e, "n1", "active").await, root, &crypt);
    pool(e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(e, "fast", &["data"]).await;
    let v = pending(e, "v1", 1).await;
    place(e, &v, Some("n1")).await.unwrap();
    until("volume ready", || async {
        volume_now(e, "v1").await.unwrap().status.phase == VolumePhase::Ready
    })
    .await;
    let uid = v.metadata.uid;
    (
        crypt,
        root.join("data").join(format!("{uid}.img")),
        uid,
        agent,
    )
}

/// Writes something that is neither zeros, nor a header the fake knows, nor what a cut format
/// leaves, where the header goes.
fn scribble(file: &std::path::Path) {
    use std::io::{Seek, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(file).unwrap();
    for at in [0, 1 << 20, HEADER - 4096] {
        f.seek(std::io::SeekFrom::Start(at)).unwrap();
        f.write_all(&[0xa5; 4096]).unwrap();
    }
    f.sync_all().unwrap();
}

/// Whether the first 16 MiB of `file` are zeros.
fn blank_head(file: &std::path::Path) -> bool {
    use std::io::Read;
    let mut head = vec![0u8; HEADER as usize];
    std::fs::File::open(file)
        .unwrap()
        .read_exact(&mut head)
        .unwrap();
    head.iter().all(|&b| b == 0)
}

/// Sets the bool `field` of volume `name`'s status, as JSON (also a field this build does not know).
async fn set_status(e: &Env, name: &str, field: &str, value: bool) {
    change(
        e,
        keys::volume(&scope(), &n(name)).unwrap(),
        |v: &mut serde_json::Value| v["status"][field] = json!(value),
    )
    .await;
}

/// The bool `field` of volume `name`'s status, as stored.
async fn status_flag(e: &Env, name: &str, field: &str) -> bool {
    let v: serde_json::Value = read(e, keys::volume(&scope(), &n(name)).unwrap())
        .await
        .unwrap();
    v["status"][field].as_bool().unwrap_or(false)
}

/// Devices wiped and formats started.
fn wipes_and_formats(crypt: &torngat_agent::storage::FakeCrypt) -> (usize, usize) {
    let s = crypt.state();
    (s.wipes, s.formats)
}

async fn message(e: &Env, name: &str) -> String {
    volume_now(e, name)
        .await
        .unwrap()
        .status
        .message
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_format_starts_only_once_its_record_is_stored() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, _agent) = agent_with_a_volume(&e, root.path()).await;
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    // While it runs: the record is stored, with the message of the pass that waited for it, and
    // the volume is not formatted yet.
    assert!(status_flag(&e, "v1", "format_started").await);
    assert_eq!(
        message(&e, "v1").await,
        "waiting for the controller to store the format record"
    );
    assert!(!status_flag(&e, "v1", "formatted").await);
    assert!(!crypt.state().formatted.contains_key(&file));
    // It counts as running in this process: a daemon stop waits for it
    // (`formats::tests::a_stop_waits_for_running_formats_and_starts_no_new_one`).
    assert_eq!(
        torngat_agent::storage::Formats::process()
            .start(uid)
            .unwrap_err(),
        torngat_agent::storage::formats::NotStarted::Running
    );
    hold.add_permits(1);
    until("opened", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    assert_eq!(crypt.state().formats, 1);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn formatted_is_reported_only_after_the_volume_opened() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, _agent) = agent_with_a_volume(&e, root.path()).await;
    crypt.state().fail_open = true;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("open failed", || async {
        crypt.state().formatted.contains_key(&file)
            && message(&e, "v1").await.contains("simulated failure")
    })
    .await;
    assert!(!status_flag(&e, "v1", "formatted").await);
    // Tried again at the next pass: opened first, and not formatted again by the process that
    // formatted it.
    until("open tried again", || async { crypt.state().opens >= 3 }).await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    crypt.state().fail_open = false;
    until("opened", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    e.store.shutdown().await.unwrap();
}

/// A first format (its key fetched, its record stored) cut: the node stops, and the format ends
/// without a header. Returns the stopped agent.
async fn cut_first_format(
    e: &Env,
    root: &std::path::Path,
) -> (
    torngat_agent::storage::FakeCrypt,
    std::path::PathBuf,
    Uuid,
    Agent,
) {
    let (crypt, file, uid, agent) = agent_with_a_volume(e, root).await;
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    let agent = agent.stop().await;
    hold.close();
    until("format ended", || async {
        !torngat_agent::storage::Formats::process().running(uid)
    })
    .await;
    assert!(!crypt.state().formatted.contains_key(&file));
    crypt.state().hold_formats = None;
    (crypt, file, uid, agent)
}

/// What a real cut format leaves (see the lab test in `crates/agent/tests/luks.rs`): the headers
/// not written yet, random bytes in the key slot area after them.
fn cut_leftovers(file: &std::path::Path) {
    use std::io::{Read, Seek, Write};
    let mut random = vec![0u8; 1 << 20];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let mut f = std::fs::OpenOptions::new().write(true).open(file).unwrap();
    f.seek(std::io::SeekFrom::Start(0x8000)).unwrap();
    f.write_all(&random).unwrap();
    f.sync_all().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_first_format_is_wiped_and_formatted_again() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, agent) = cut_first_format(&e, root.path()).await;
    cut_leftovers(&file);
    // Started again: it does not open, its header has no key slot: wiped and formatted again.
    let _agent = agent.restart();
    until("opened", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (1, 2));
    assert!(blank_head(&file));
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_volume_with_what_a_cut_format_cannot_leave_is_never_wiped() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, agent) = cut_first_format(&e, root.path()).await;
    // Something else at the start of the device (a driver that gave another device's path).
    scribble(&file);
    let _agent = agent.restart();
    until("refused", || async {
        message(&e, "v1").await.contains("cannot be judged")
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert!(!blank_head(&file));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_opened_once_is_never_formatted_again() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, _agent) = agent_with_a_volume(&e, root.path()).await;
    // Opened once, then its header was damaged: the record of its first format changes nothing.
    scribble(&file);
    set_status(&e, "v1", "format_started", true).await;
    set_status(&e, "v1", "formatted", true).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("refused", || async {
        message(&e, "v1").await.contains("is not formatted")
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 0));
    assert!(crypt.state().open.is_empty());
    assert!(!blank_head(&file));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_data_without_a_record_is_never_formatted() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, _agent) = agent_with_a_volume(&e, root.path()).await;
    scribble(&file);
    instance(&e, "i1", "n1", &["v1"]).await;
    until("refused", || async {
        message(&e, "v1").await.contains("unknown data")
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 0));
    assert!(!status_flag(&e, "v1", "format_started").await);
    assert!(!blank_head(&file));
    e.store.shutdown().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_volume_that_opens_is_reported_formatted_and_never_wiped() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, agent) = agent_with_a_volume(&e, root.path()).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    // The node restarts (its mapping gone) with a store that has the record but not `formatted`:
    // one restored from a backup made in between, or a stop before the report.
    let agent = agent.stop().await;
    crypt.state().open.clear();
    set_status(&e, "v1", "formatted", false).await;
    let _agent = agent.restart();
    until("opened again", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert!(crypt.state().formatted.contains_key(&file));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_pass_does_not_cut_a_running_format() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, agent) = agent_with_a_volume(&e, root.path()).await;
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    // The pass that runs it is dropped (its session or its process ended): the format goes on.
    let agent = agent.stop().await;
    hold.add_permits(1);
    until("format ended", || async {
        crypt.state().formatted.contains_key(&file)
    })
    .await;
    let _agent = agent.restart();
    until("opened", || async {
        crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_waits_for_a_running_format() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, agent) = agent_with_a_volume(&e, root.path()).await;
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    // Left running by a dropped pass; the agent that starts again is told to delete the volume.
    let _agent = agent.stop().await.restart();
    change_volume(&e, "v1", |v| {
        v.status.phase = VolumePhase::Deleting;
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    })
    .await;
    until("deletion waits", || async {
        message(&e, "v1").await.contains("format of the volume")
    })
    .await;
    assert!(file.exists());
    hold.add_permits(1);
    until("volume gone", || async {
        volume_now(&e, "v1").await.is_none()
    })
    .await;
    assert!(!file.exists());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_waits_for_a_running_format() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, _, uid, agent) = agent_with_a_volume(&e, root.path()).await;
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    assert!(agent.attached(uid).await);
    // Left running by a dropped pass; the agent that starts again finds the volume no longer used.
    let agent = agent.stop().await.restart();
    e.store
        .delete(
            keys::instance(&scope(), &n("i1")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until("detach waits", || async {
        message(&e, "v1").await.contains("format of the volume")
    })
    .await;
    assert!(agent.attached(uid).await);
    hold.add_permits(1);
    until("detached", || async {
        !message(&e, "v1").await.contains("format of the volume")
    })
    .await;
    // The detach then happens: the driver no longer has the volume attached.
    until("not attached", || async { !agent.attached(uid).await }).await;
    e.store.shutdown().await.unwrap();
}

/// A growth of a volume waits for a running format of it (#235): its device is not grown
/// under the format. Meanwhile the node reports the size the controller has, not less, and says
/// why; once the format ends, the volume is grown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grow_waits_for_a_running_format() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, agent) = agent_with_a_volume(&e, root.path()).await;
    let len = || std::fs::metadata(&file).unwrap().len();
    let before = len();
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(hold.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("format started", || async { crypt.state().formats == 1 }).await;
    // Left running by a dropped pass; the agent that starts again is told to grow the volume.
    let _agent = agent.stop().await.restart();
    change_volume(&e, "v1", |v| v.spec.size_gib = 2).await;
    until("granted", || async {
        volume_now(&e, "v1").await.unwrap().status.granted_bytes == 2 * GIB
    })
    .await;
    // Passes run every 100 ms: still not grown a while later.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(len(), before);
    until("grow waits", || async {
        message(&e, "v1").await.contains("format of the volume")
    })
    .await;
    assert_eq!(len(), before);
    let v = volume_now(&e, "v1").await.unwrap();
    assert_eq!(v.status.size_bytes, GIB);
    assert_eq!(v.status.phase, VolumePhase::Ready);
    hold.add_permits(1);
    until("grown", || async {
        volume_now(&e, "v1").await.unwrap().status.size_bytes == 2 * GIB
    })
    .await;
    assert!(len() >= 2 * GIB + HEADER);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_with_its_record_and_without_its_key_is_left_alone() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, _, uid, _agent) = agent_with_a_volume(&e, root.path()).await;
    // A store restored with the record but without the key record (made before it).
    set_status(&e, "v1", "format_started", true).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("key refused", || async {
        message(&e, "v1").await.contains("key is gone")
    })
    .await;
    // The reason stays while the node waits to ask again (passes run every 100 ms).
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(message(&e, "v1").await.contains("key is gone"));
    assert!(
        read::<serde_json::Value>(&e, keys::volume_key(uid).unwrap())
            .await
            .is_none()
    );
    assert_eq!(wipes_and_formats(&crypt), (0, 0));
    assert_eq!(crypt.state().opens, 0);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complete_format_that_does_not_open_is_never_wiped() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, _, agent) = agent_with_a_volume(&e, root.path()).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    // The node restarts with the record and without `formatted`, and the open fails for another
    // reason than a cut format (a device mapper error, another key): the header has a key slot.
    let agent = agent.stop().await;
    crypt.state().open.clear();
    crypt.state().fail_open = true;
    set_status(&e, "v1", "formatted", false).await;
    let _agent = agent.restart();
    until("refused", || async {
        message(&e, "v1").await.contains("has a key slot")
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert!(crypt.state().formatted.contains_key(&file));
    e.store.shutdown().await.unwrap();
}

/// A store restored from before the volume's first key: no key record, and neither `format_started`
/// nor `formatted`. A new key is made, which does not open the disk: an error on the volume, and
/// the disk is neither wiped nor formatted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_whose_key_a_restore_lost_is_never_formatted_again() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, file, uid, agent) = agent_with_a_volume(&e, root.path()).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    let agent = agent.stop().await;
    crypt.state().open.clear();
    let first = crypt.state().formatted[&file].clone();
    set_status(&e, "v1", "formatted", false).await;
    set_status(&e, "v1", "format_started", false).await;
    let at = keys::volume_key(uid).unwrap();
    e.store
        .delete(at.clone(), Precondition::None)
        .await
        .unwrap();
    let _agent = agent.restart();
    until("not opened", || async {
        message(&e, "v1").await.contains("no key slot matches")
    })
    .await;
    // Passes run every 100 ms: the same a while later.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(message(&e, "v1").await.contains("no key slot matches"));
    assert!(
        read::<serde_json::Value>(&e, at).await.is_some(),
        "a new key"
    );
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert_eq!(crypt.state().formatted[&file], first);
    assert!(!status_flag(&e, "v1", "formatted").await);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instances_get_their_disks() {
    use torngat_agent::storage::{FakeCrypt, FileDriver, mapping};
    use torngat_api::compute::Instance;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    tokio::spawn(common::run_on(
        common::keeping(&e, node_cfg(&e, "n1", "active").await, "n1"),
        runtime.clone(),
        FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
    ));
    pool(&e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(&e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(&e, "fast", &["data"]).await;
    let data = pending(&e, "data-1", 1).await;

    // A boot disk made for it, and a data volume: both placed on its node, attached and opened.
    let o = object(
        "web",
        &scope(),
        json!({"vcpus": 1, "memory_mib": 64,
               "boot_disk": {"volume_type": "fast", "size_gib": 2},
               "disks": [{"volume": "data-1"}]}),
        json!({}),
    );
    put(&e.store, keys::instance(&scope(), &n("web")).unwrap(), &o).await;
    let web: Instance = serde_json::from_value(o).unwrap();
    let inst =
        || async { read::<Instance>(&e, keys::instance(&scope(), &n("web")).unwrap()).await };
    until("scheduled", || async {
        inst().await.unwrap().status.node == Some(n("n1"))
    })
    .await;
    let boot = volume_now(&e, "web-boot").await.unwrap();
    assert_eq!(
        boot.status.owner,
        Some(VolumeOwner::Instance {
            instance: web.metadata.uid,
            delete_with_it: true
        })
    );
    assert_eq!(boot.spec.size_gib, 2);
    for v in ["web-boot", "data-1"] {
        until("attached", || async {
            let v = volume_now(&e, v).await.unwrap();
            v.status.attached_to == Some(web.metadata.uid) && v.status.phase == VolumePhase::Ready
        })
        .await;
    }
    until("both open", || async {
        let open = crypt.state().open.clone();
        open.contains_key(&mapping(boot.metadata.uid))
            && open.contains_key(&mapping(data.metadata.uid))
    })
    .await;

    until("open reported", || async {
        volume_now(&e, "data-1").await.unwrap().status.is_open()
    })
    .await;
    // Started once both were open, with its boot disk first.
    until("running", || async {
        inst().await.unwrap().status.phase == torngat_api::compute::InstancePhase::Running
    })
    .await;
    let disks = runtime.disks(web.metadata.uid).unwrap();
    let got: Vec<_> = disks.iter().map(|d| (d.volume, d.boot)).collect();
    assert_eq!(got, [(boot.metadata.uid, true), (data.metadata.uid, false)]);
    assert_eq!(
        disks[0].attachment.path(),
        torngat_agent::storage::device(boot.metadata.uid)
    );

    // Added while it runs: placed on its node, attached and opened.
    let data2 = pending(&e, "data-2", 1).await;
    change(
        &e,
        keys::instance(&scope(), &n("web")).unwrap(),
        |i: &mut Instance| {
            i.spec.disks.push(torngat_api::compute::DiskRef {
                volume: n("data-2"),
            });
        },
    )
    .await;
    until("added", || async {
        crypt
            .state()
            .open
            .contains_key(&mapping(data2.metadata.uid))
    })
    .await;
    // The running instance gets it.
    until("given to the instance", || async {
        runtime
            .disks(web.metadata.uid)
            .is_some_and(|d| d.iter().any(|d| d.volume == data2.metadata.uid))
    })
    .await;
    // Grown while it runs: the instance gets the new size.
    let before = runtime.disks(web.metadata.uid).unwrap()[1].size;
    change(
        &e,
        keys::volume(&scope(), &n("data-1")).unwrap(),
        |v: &mut torngat_api::storage::Volume| v.spec.size_gib = 2,
    )
    .await;
    until("grown in the instance", || async {
        runtime.disks(web.metadata.uid).unwrap()[1].size > before
    })
    .await;

    // Another instance cannot have a volume in use, nor another's boot disk; neither is taken.
    let other = async |disk: &str| {
        let o = object(
            "other",
            &scope(),
            json!({"vcpus": 1, "memory_mib": 64, "disks": [{"volume": disk}]}),
            json!({}),
        );
        put(&e.store, keys::instance(&scope(), &n("other")).unwrap(), &o).await;
    };
    let told = async |what: &str| {
        read::<Instance>(&e, keys::instance(&scope(), &n("other")).unwrap())
            .await
            .unwrap()
            .status
            .message
            .is_some_and(|m| m.contains(what))
    };
    other("data-1").await;
    until("told: in use", || told("used by another instance")).await;
    other("web-boot").await;
    until("told: boot disk", || told("another instance's boot disk")).await;
    assert_eq!(
        volume_now(&e, "web-boot").await.unwrap().status.attached_to,
        Some(web.metadata.uid)
    );
    e.store
        .delete(
            keys::instance(&scope(), &n("other")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();

    // Gone: its boot disk is deleted, the data volume released and kept; both closed.
    e.store
        .delete(
            keys::instance(&scope(), &n("web")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until("boot disk deleted", || async {
        volume_now(&e, "web-boot").await.is_none()
    })
    .await;
    // Released only once closed on the node.
    until("data volumes released", || async {
        let a = volume_now(&e, "data-1").await.unwrap();
        let b = volume_now(&e, "data-2").await.unwrap();
        a.status.attached_to.is_none() && b.status.attached_to.is_none()
    })
    .await;
    assert!(crypt.state().open.is_empty());
    assert!(!volume_now(&e, "data-1").await.unwrap().status.is_open());
    assert_eq!(
        volume_now(&e, "data-1").await.unwrap().status.phase,
        VolumePhase::Ready
    );
}

/// The instance `instance` and the volume `volume` leave the store while every node's stream
/// waits (the history does not decode: streams end and are not answered), so that no node is told
/// of it by a change: the node finds out at its next comparison. With `new_history`, as a restore
/// of an older backup leaves it (a new history: that comparison is a rebase; `torngatd restore`
/// itself writes it offline); without, the same history as before.
async fn gone_while_away(e: &Env, instance: &str, volume: &str, new_history: bool) {
    let key = keys::sync_history().unwrap();
    let history = patient(e).get(&key).await.unwrap().unwrap().value;
    e.store
        .put(key.clone(), b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    for k in [
        keys::instance(&scope(), &n(instance)).unwrap(),
        keys::volume(&scope(), &n(volume)).unwrap(),
    ] {
        e.store.delete(k, Precondition::None).await.unwrap();
    }
    if new_history {
        torngat_controller::sync_history::replace_history(&e.store)
            .await
            .unwrap();
    } else {
        e.store.put(key, history, Precondition::None).await.unwrap();
    }
}

/// A node with a pool, a volume `v1` on it, and an instance `i1` that runs with it.
async fn running_with_a_volume(
    e: &Env,
    runtime: &torngat_agent::FakeRuntime,
    crypt: &torngat_agent::storage::FakeCrypt,
    dir: &std::path::Path,
) -> (Uuid, Uuid) {
    use torngat_agent::storage::mapping;
    pool(e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(e, "fast", &["data"]).await;
    let v = pending(e, "v1", 1).await;
    let uid = v.metadata.uid;
    place(e, &v, Some("n1")).await.unwrap();
    until("volume ready", || async {
        volume_now(e, "v1").await.unwrap().status.phase == VolumePhase::Ready
    })
    .await;
    let i1 = instance(e, "i1", "n1", &["v1"]).await;
    until("running with its volume open", || async {
        runtime.disks(i1).is_some() && crypt.state().open.contains_key(&mapping(uid))
    })
    .await;
    assert!(dir.join(format!("{uid}.img")).exists());
    (i1, uid)
}

/// An agent with `cfg` on a pool directory under `root`, with `runtime` and `crypt`.
async fn agent(
    cfg: torngat_agent::AgentConfig,
    root: &tempfile::TempDir,
    runtime: &torngat_agent::FakeRuntime,
    crypt: &torngat_agent::storage::FakeCrypt,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    use torngat_agent::storage::FileDriver;
    let dir = root.path().join("data");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
    }
    tokio::spawn(torngat_agent::run(
        cfg,
        runtime.clone(),
        FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
    ))
}

/// What a comparison does on the node with an instance the controller does not want there and
/// the volume it used, which the controller no longer knows: the instance is stopped and what the
/// runtime keeps of it removed, at that comparison; its volume's mapping is closed and its blocks
/// and header stay, reported in the pool as a volume the platform does not know. An instance the
/// controller wants (`i0`) runs on, never stopped and started again.
async fn a_comparison_removes_the_instance_and_keeps_its_disks(new_history: bool) {
    use torngat_agent::storage::{FakeCrypt, mapping};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let _agent = agent(node_cfg(&e, "n1", "active").await, &root, &runtime, &crypt).await;
    let (i1, v1) = running_with_a_volume(&e, &runtime, &crypt, &root.path().join("data")).await;
    let i0 = instance(&e, "i0", "n1", &[]).await;
    until("i0 runs", || async { runtime.disks(i0).is_some() }).await;
    let file = root.path().join("data").join(format!("{v1}.img"));

    gone_while_away(&e, "i1", "v1", new_history).await;
    until("i1 stopped and removed, its volume closed", || async {
        runtime.disks(i1).is_none()
            && !runtime.keeps_state(i1)
            && !crypt.state().open.contains_key(&mapping(v1))
    })
    .await;
    until("its volume reported as unknown, left as it is", || async {
        pool_now(&e, "data")
            .await
            .unwrap()
            .status
            .message
            .is_some_and(|m| m.contains("does not know"))
    })
    .await;
    assert!(file.exists(), "the volume's blocks stay");
    assert!(
        crypt.state().formatted.contains_key(&file),
        "its header stays"
    );
    assert!(runtime.disks(i0).is_some(), "i0 runs");
    assert_eq!(runtime.starts(i0), 1, "i0 never stopped and started again");
    e.store.shutdown().await.unwrap();
}

/// Replaces `a_restore_stops_what_the_node_holds_unclaimed_and_deletes_nothing`: after a restore
/// (the node's history is not the store's), an instance made since the backup is stopped and
/// removed at the node's first comparison, with what the runtime keeps of it (it was kept, and
/// the instance kept stopped, before); its volume's disks stay on the node; an instance the backup
/// has runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_removes_the_instances_made_since_and_keeps_their_disks() {
    a_comparison_removes_the_instance_and_keeps_its_disks(true).await;
}

/// The same rule at a comparison of the same history (the node was away while its instance was
/// deleted): the instance is stopped and removed, its volume's disks stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_not_wanted_is_removed_at_a_comparison_and_its_volume_stays() {
    a_comparison_removes_the_instance_and_keeps_its_disks(false).await;
}

/// An instance deleted while its node does not answer stays, deleting, and keeps its volume
/// (attached to it, open on the node); once the node is back (a restarted agent), it stops the
/// instance and reports it stopped, the instance is removed, and only then its volume is closed
/// on the node and released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleting_instance_keeps_its_volume_until_its_node_stopped_it() {
    use torngat_agent::storage::{FakeCrypt, mapping};
    use torngat_api::compute::Instance;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let cfg = node_cfg(&e, "n1", "active").await;
    let first = agent(cfg.clone(), &root, &runtime, &crypt).await;
    let (i1, v1) = running_with_a_volume(&e, &runtime, &crypt, &root.path().join("data")).await;
    let key = keys::instance(&scope(), &n("i1")).unwrap();

    // The node stops answering; its instance runs on.
    first.abort();
    let _ = first.await;
    common::mark_deleting(&e.store, &key).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let held = read::<Instance>(&e, key.clone()).await;
    assert!(
        held.is_some_and(|i| i.metadata.delete_time.is_some()),
        "still deleting"
    );
    let v = volume_now(&e, "v1").await.unwrap();
    assert_eq!(v.status.attached_to, Some(i1), "still its volume");
    assert!(runtime.disks(i1).is_some());

    // Back: stopped, reported, removed; then its volume is closed and released.
    let _second = agent(cfg, &root, &runtime, &crypt).await;
    until("i1 stopped and removed", || async {
        runtime.disks(i1).is_none() && read::<Instance>(&e, key.clone()).await.is_none()
    })
    .await;
    until("its volume closed and released", || async {
        let v = volume_now(&e, "v1").await.unwrap();
        v.status.attached_to.is_none()
            && !v.status.is_open()
            && !crypt.state().open.contains_key(&mapping(v1))
    })
    .await;
    assert_eq!(runtime.starts(i1), 1, "never started again");
    e.store.shutdown().await.unwrap();
}

/// A volume the node was told to delete, that the controller no longer knows before the node
/// could carry the deletion out (here the volume's file is put aside and a directory stands in its
/// place, so each attempt fails, and the node says so in the volume's status; a restore of an older
/// backup leaves the same), is not deleted: the node is sent its removal, and storage leaves a
/// volume it is not sent as it is (reported in its pool as unknown), also once the deletion could
/// be made again. Only a volume the controller lists as deleting now is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_volume_that_was_deleting_is_not_deleted() {
    use torngat_agent::storage::FakeCrypt;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let _agent = agent(node_cfg(&e, "n1", "active").await, &root, &runtime, &crypt).await;
    pool(&e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(&e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(&e, "fast", &["data"]).await;
    let v = pending(&e, "v1", 1).await;
    let uid = v.metadata.uid;
    place(&e, &v, Some("n1")).await.unwrap();
    until("volume ready", || async {
        volume_now(&e, "v1").await.unwrap().status.phase == VolumePhase::Ready
    })
    .await;
    let file = root.path().join("data").join(format!("{uid}.img"));
    let aside = root.path().join(format!("{uid}.aside"));
    assert!(file.exists());
    // Each deletion of it fails for now (a directory cannot be opened to write, also by root).
    std::fs::rename(&file, &aside).unwrap();
    std::fs::create_dir(&file).unwrap();
    change_volume(&e, "v1", |v| {
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
        v.status.phase = VolumePhase::Deleting;
    })
    .await;
    // The node got the order and tried: its report says why it could not.
    until("the node tried to delete it", || async {
        volume_now(&e, "v1").await.is_some_and(|v| {
            v.status.phase == VolumePhase::Deleting
                && v.status.message.as_deref().is_some_and(|m| !m.is_empty())
        })
    })
    .await;
    // The controller no longer knows it.
    e.store
        .delete(
            keys::volume(&scope(), &n("v1")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until(
        "reported as a volume the platform does not know",
        || async {
            pool_now(&e, "data")
                .await
                .unwrap()
                .status
                .message
                .is_some_and(|m| m.contains("does not know"))
        },
    )
    .await;
    // The deletion could be made again: two passes later (one every 10 s at most), it is still
    // there.
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    tokio::time::sleep(torngat_agent::STORAGE_RETRY * 2).await;
    assert!(file.exists(), "not deleted");
    e.store.shutdown().await.unwrap();
}

/// After a restore, a volume the node was told to delete in the replaced history, that the
/// restored store wants `Ready`, is not deleted, also while storage cannot be read: the node is not
/// compared until it can (it keeps its old history and its old lists unused, and its handlers get
/// nothing), then the rebase sends the volume as the restored store has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_does_not_carry_out_an_old_deletion_while_storage_cannot_be_read() {
    use torngat_agent::storage::FakeCrypt;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let _agent = agent(node_cfg(&e, "n1", "active").await, &root, &runtime, &crypt).await;
    pool(&e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(&e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(&e, "fast", &["data"]).await;
    let v = pending(&e, "v1", 1).await;
    let uid = v.metadata.uid;
    place(&e, &v, Some("n1")).await.unwrap();
    until("volume ready", || async {
        volume_now(&e, "v1").await.unwrap().status.phase == VolumePhase::Ready
    })
    .await;
    // As the backup has it; the mark shows when the node reports on it again.
    let mut ready = volume_now(&e, "v1").await.unwrap();
    ready.status.message = Some("as in the backup".into());
    let file = root.path().join("data").join(format!("{uid}.img"));
    let aside = root.path().join(format!("{uid}.aside"));
    // In the history to be replaced: told to delete it, which fails for now (a directory stands
    // in the file's place).
    std::fs::rename(&file, &aside).unwrap();
    std::fs::create_dir(&file).unwrap();
    change_volume(&e, "v1", |v| {
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
        v.status.phase = VolumePhase::Deleting;
    })
    .await;
    until("the node tried to delete it", || async {
        volume_now(&e, "v1").await.is_some_and(|v| {
            v.status.phase == VolumePhase::Deleting
                && v.status.message.as_deref().is_some_and(|m| !m.is_empty())
        })
    })
    .await;
    // The restore: streams wait, storage cannot be read (a pool that does not decode), the
    // volume is back as the backup has it, and a new history.
    let history = keys::sync_history().unwrap();
    e.store
        .put(history, b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    let broken = keys::storage_pool(&n("broken")).unwrap();
    e.store
        .put(broken.clone(), b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    save(&e, &scope(), &ready).await;
    torngat_controller::sync_history::replace_history(&e.store)
        .await
        .unwrap();
    // The deletion could be made now: it is not, while storage cannot be read.
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    tokio::time::sleep(torngat_agent::STORAGE_RETRY * 2).await;
    assert!(file.exists(), "not deleted while storage cannot be read");
    // Readable again: the rebase sends it `Ready`, and it stays.
    e.store.delete(broken, Precondition::None).await.unwrap();
    until("the node reported on the volume again", || async {
        volume_now(&e, "v1").await.is_some_and(|v| {
            v.status.phase == VolumePhase::Ready
                && v.status.message.as_deref() != Some("as in the backup")
        })
    })
    .await;
    tokio::time::sleep(torngat_agent::STORAGE_RETRY * 2).await;
    assert!(file.exists(), "not deleted");
    e.store.shutdown().await.unwrap();
}
/// An agent restarted during a restore holds nothing (its state is in memory): the instance it
/// ran is not listed, so it is stopped and its volume's mapping closed, as at any restart. The
/// volume's file and header stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_restarted_during_a_restore_stops_and_deletes_nothing_on_disk() {
    use torngat_agent::storage::{FakeCrypt, mapping};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let cfg = node_cfg(&e, "n1", "active").await;
    let first = agent(cfg.clone(), &root, &runtime, &crypt).await;
    let dir = root.path().join("data");
    let (i1, v1) = running_with_a_volume(&e, &runtime, &crypt, &dir).await;
    let file = dir.join(format!("{v1}.img"));

    // The history no longer decodes: the node's stream ends and waits. The agent restarts then
    // (its instances and mappings stay, as a real restart leaves them).
    e.store
        .put(
            keys::sync_history().unwrap(),
            b"{}".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    first.abort();
    let _ = first.await;
    assert!(runtime.disks(i1).is_some(), "still runs");
    gone_while_away(&e, "i1", "v1", true).await;
    let _again = agent(cfg, &root, &runtime, &crypt).await;
    until("stopped and closed", || async {
        runtime.disks(i1).is_none() && !crypt.state().open.contains_key(&mapping(v1))
    })
    .await;
    assert!(file.exists(), "the volume's blocks stay");
    assert!(
        crypt.state().formatted.contains_key(&file),
        "its header stays"
    );
}

/// #144 S2-4a (owner's decision Q459 a): the scheduling caller asks whether a volume's key was
/// destroyed and the controller program answers from the key record as the placement read it:
/// no record (a volume whose key was never made) and a live key are not; a tombstone and a record
/// that does not decode are. One bit, through the scheduling caller's handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduling_question_is_answered_from_the_key_record() {
    // Without the controller's passes, which would destroy a key whose volume does not exist.
    let e = env_with(Vec::new(), false, false).await;
    let seam = torngat_seam::Seam::scheduling(e.store.clone()).with_scheduling_questions(
        std::sync::Arc::new(volume_keys::VolumeKeyQuestions::new(e.store.clone())),
    );
    let (none, live, tomb, bad) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let record = |wrapped: serde_json::Value| json!({"scope": scope(), "name": "v", "project_key": Uuid::nil(), "wrapped": wrapped});
    put(
        &e.store,
        keys::volume_key(live).unwrap(),
        &record(json!("00ab")),
    )
    .await;
    put(
        &e.store,
        keys::volume_key(tomb).unwrap(),
        &record(json!(null)),
    )
    .await;
    e.store
        .put(
            keys::volume_key(bad).unwrap(),
            b"not a record".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    let asked = |uid| seam.volume_key_destroyed(uid);
    assert!(!asked(none).await.unwrap(), "no record");
    assert!(!asked(live).await.unwrap(), "a live key");
    assert!(asked(tomb).await.unwrap(), "a tombstone");
    assert!(asked(bad).await.unwrap(), "a record that does not decode");
}

/// Three blank volumes of an instance, while the node is busy (#503): the pass that asks their keys
/// and reports their format started is held at a start after its storage, while their records are
/// stored and sent. The next pass reads every record: each volume is formatted once, opens with
/// the key it was formatted with, and its key is asked twice (once blank, once to format), not
/// once more for each message the busy node had not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_format_record_is_honoured_at_the_volumes_next_step() {
    use torngat_agent::storage::{FakeCrypt, FileDriver, mapping};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let kept = torngat_agent::Kept::default();
    let beat = kept.heartbeats().unwrap();
    let held = kept.held_revisions().unwrap();
    let _agent = tokio::spawn(torngat_agent::run_kept(
        kept,
        node_cfg(&e, "n1", "active").await,
        runtime.clone(),
        FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    pool(&e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(&e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(&e, "fast", &["data"]).await;
    let mut uids = Vec::new();
    for name in ["v1", "v2", "v3"] {
        let v = pending(&e, name, 1).await;
        place(&e, &v, Some("n1")).await.unwrap();
        uids.extend([v.metadata.uid]);
    }
    until("volumes ready", || async {
        for name in ["v1", "v2", "v3"] {
            if volume_now(&e, name).await.unwrap().status.phase != VolumePhase::Ready {
                return false;
            }
        }
        true
    })
    .await;
    // Whether the node applied every message sent on its open stream, for half a second (the
    // controller derives a stream's changes from the store a moment after a write): bounded, as a
    // node that does not read its stream while busy never does.
    let caught_up = || async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut for_ = 0;
        loop {
            let b = beat();
            if e.ctl.sync_stream_of(&n("n1")) == Some(b.stream)
                && e.ctl.sync_quiet_seq_of(&n("n1")) == Some(b.seq)
            {
                for_ += 1;
                if for_ == 10 {
                    return true;
                }
            } else {
                for_ = 0;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    // A pass held at the start of `i0`; meanwhile the volumes' instance and `i2` are placed.
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    instance(&e, "i0", "n1", &[]).await;
    until("a start held", || async { runtime.holding() == 1 }).await;
    instance(&e, "i1", "n1", &["v1", "v2", "v3"]).await;
    until("attached", || async {
        for name in ["v1", "v2", "v3"] {
            if volume_now(&e, name)
                .await
                .unwrap()
                .status
                .attached_to
                .is_none()
            {
                return false;
            }
        }
        true
    })
    .await;
    instance(&e, "i2", "n1", &[]).await;
    assert!(
        caught_up().await,
        "the node did not take in its stream during the first hold"
    );
    // The next pass asks the keys, reports the formats started, and is held at the start of `i2`.
    hold.add_permits(1);
    until("formats started", || async {
        for name in ["v1", "v2", "v3"] {
            if !status_flag(&e, name, "format_started").await {
                return false;
            }
        }
        true
    })
    .await;
    until("a start held", || async { runtime.holding() == 1 }).await;
    // The node takes in its stream during the second hold: it holds each record at least as
    // stored once its format started.
    let mut stored = Vec::new();
    for name in ["v1", "v2", "v3"] {
        let key = keys::volume(&scope(), &n(name)).unwrap();
        stored.push(patient(&e).get(&key).await.unwrap().unwrap().revision);
    }
    until("the records held", || async {
        uids.iter().zip(&stored).all(|(uid, rev)| {
            held(torngat_proto::v1::Kind::Volume, &uid.to_string()).is_some_and(|h| h >= *rev)
        })
    })
    .await;
    assert_eq!(runtime.holding(), 1, "the start is still held");
    hold.add_permits(100);
    until("formatted", || async {
        for name in ["v1", "v2", "v3"] {
            if !status_flag(&e, name, "formatted").await {
                return false;
            }
        }
        true
    })
    .await;
    let asks: Vec<u32> = uids.iter().map(|u| e.ctl.volume_key_asks(*u)).collect();
    // Once blank, once to format: the same count at every run.
    assert_eq!(asks, [2, 2, 2], "keys asked");
    {
        let s = crypt.state();
        assert_eq!((s.wipes, s.formats), (0, 3));
        for uid in &uids {
            let file = root.path().join("data").join(format!("{uid}.img"));
            assert_eq!(s.open.get(&mapping(*uid)), Some(&file), "opened");
            assert!(s.formatted.contains_key(&file));
        }
    }
    e.store.shutdown().await.unwrap();
}
/// An agent on node `n1` with fake encryption and runtime and its pool `data` ready, kept (#503):
/// the encryption, the runtime, what its heartbeats say of its stream, and the agent.
async fn kept_agent(
    e: &Env,
    root: &std::path::Path,
) -> (
    torngat_agent::storage::FakeCrypt,
    torngat_agent::FakeRuntime,
    impl Fn() -> torngat_proto::v1::HeartbeatRequest + use<>,
    tokio::task::JoinHandle<torngat_agent::Stopped>,
) {
    use torngat_agent::storage::{FakeCrypt, FileDriver};
    std::fs::create_dir(root.join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let kept = torngat_agent::Kept::default();
    let beat = kept.heartbeats().unwrap();
    let agent = tokio::spawn(torngat_agent::run_kept(
        kept,
        node_cfg(e, "n1", "active").await,
        runtime.clone(),
        FileDriver::new(root, 8 * GIB, false),
        crypt.clone(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    pool(e, "data", "n1").await;
    until("pool ready", || async {
        pool_now(e, "data").await.unwrap().status.ready
    })
    .await;
    volume_type(e, "fast", &["data"]).await;
    (crypt, runtime, beat, agent)
}

/// Volumes `names` placed on `n1` and ready, made in this order (so their uids rise: a pass steps
/// them in this order); their uids.
async fn ready_volumes(e: &Env, names: &[&str]) -> Vec<Uuid> {
    let mut uids = Vec::new();
    for name in names {
        let v = pending(e, name, 1).await;
        place(e, &v, Some("n1")).await.unwrap();
        uids.push(v.metadata.uid);
    }
    until("volumes ready", || async {
        for name in names {
            if volume_now(e, name).await.unwrap().status.phase != VolumePhase::Ready {
                return false;
            }
        }
        true
    })
    .await;
    assert!(uids.is_sorted(), "stepped in the order made");
    uids
}

/// Whether node `n1` applied every message sent on its open stream, for half a second, and,
/// with `since`, at least one message past it (the controller derives a stream's changes from
/// the store a moment after a write: quiet at the mark is not yet the write); bounded at 10 s.
async fn caught_up(
    e: &Env,
    beat: &impl Fn() -> torngat_proto::v1::HeartbeatRequest,
    since: Option<&torngat_proto::v1::HeartbeatRequest>,
) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut for_ = 0;
    loop {
        let b = beat();
        let past = since.is_none_or(|m| b.stream != m.stream || b.seq > m.seq);
        if past
            && e.ctl.sync_stream_of(&n("n1")) == Some(b.stream)
            && e.ctl.sync_quiet_seq_of(&n("n1")) == Some(b.seq)
        {
            for_ += 1;
            if for_ == 10 {
                return true;
            }
        } else {
            for_ = 0;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Where node `n1` is on its stream once it applied every message sent: the mark to take before
/// a write, for [`caught_up`].
async fn mark(
    e: &Env,
    beat: &impl Fn() -> torngat_proto::v1::HeartbeatRequest,
) -> torngat_proto::v1::HeartbeatRequest {
    assert!(caught_up(e, beat, None).await, "caught up before the write");
    beat()
}

/// T5 of #503, a guard (it passes before PR 2s too): a step decides on one view, the newest when
/// it began, to its end. A blank volume's step is held after its key call while its record is
/// stored and the node takes it in: that step does not format (it reports that it waits for the
/// record), the next one does; one format, no wipe, the key asked twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_decides_on_one_view() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, _runtime, beat, _agent) = kept_agent(&e, root.path()).await;
    let uid = ready_volumes(&e, &["v1"]).await[0];
    let keys_held = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    e.ctl.hold_key_answers(keys_held.clone());
    let formats = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crypt.state().hold_formats = Some(formats.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    // The blank volume's step, after its key was made, before the node has it.
    until("a key answer held", || async {
        e.ctl.key_answers_held() == 1
    })
    .await;
    let since = mark(&e, &beat).await;
    set_status(&e, "v1", "format_started", true).await;
    assert!(
        caught_up(&e, &beat, Some(&since)).await,
        "the node took the record in"
    );
    keys_held.add_permits(1000);
    // That step ends on its own view: a blank device, waiting for its record (its report is the
    // last one until the format below ends, which is held).
    until("the step reported", || async {
        message(&e, "v1").await == "waiting for the controller to store the format record"
    })
    .await;
    // The next step formats.
    until("format started", || async { crypt.state().formats == 1 }).await;
    formats.add_permits(1);
    until("formatted reported", || async {
        status_flag(&e, "v1", "formatted").await
    })
    .await;
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert!(crypt.state().open.contains_key(&mapping(uid)), "opened");
    assert_eq!(e.ctl.volume_key_asks(uid), 2, "once blank, once to format");
    e.store.shutdown().await.unwrap();
}
/// T6 of #503: a volume listed `Deleting` when a pass began, that the controller no longer lists
/// by the time the pass comes to it, is not deleted: its step takes the newest view, where it is
/// not (SECURITY-NOTES, sync protocol: an old order to delete a volume the controller no longer
/// knows is not carried out, also inside a pass). The pass is held at the step of `v1`, before
/// that of `v2`, whose deletion failed until then (a directory stands in its file's place) and
/// could be made again once the controller no longer knows it. Fails before PR 2s: the pass in
/// flight deletes `v2`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_no_longer_listed_mid_pass_is_not_deleted() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (_crypt, _runtime, beat, _agent) = kept_agent(&e, root.path()).await;
    let uids = ready_volumes(&e, &["v1", "v2"]).await;
    let file = root.path().join("data").join(format!("{}.img", uids[1]));
    let aside = root.path().join(format!("{}.aside", uids[1]));
    assert!(file.exists());
    // Each deletion of `v2` fails for now (a directory cannot be opened to write, also by root).
    std::fs::rename(&file, &aside).unwrap();
    std::fs::create_dir(&file).unwrap();
    change_volume(&e, "v2", |v| {
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
        v.status.phase = VolumePhase::Deleting;
    })
    .await;
    until("the node tried to delete it", || async {
        volume_now(&e, "v2").await.is_some_and(|v| {
            v.status.phase == VolumePhase::Deleting
                && v.status.message.as_deref().is_some_and(|m| !m.is_empty())
        })
    })
    .await;
    // A pass held at the step of `v1` (its key call), with `v2` deleting in its view.
    let keys_held = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    e.ctl.hold_key_answers(keys_held.clone());
    instance(&e, "i1", "n1", &["v1"]).await;
    until("a key answer held", || async {
        e.ctl.key_answers_held() == 1
    })
    .await;
    // The deletion could be made now, and the controller no longer knows `v2`; the node takes
    // that in while its pass is held.
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    let since = mark(&e, &beat).await;
    e.store
        .delete(
            keys::volume(&scope(), &n("v2")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(
        caught_up(&e, &beat, Some(&since)).await,
        "the node took the removal in"
    );
    keys_held.add_permits(1000);
    until("the held step of v1 ended", || async {
        status_flag(&e, "v1", "format_started").await
    })
    .await;
    until(
        "reported as a volume the platform does not know",
        || async {
            pool_now(&e, "data")
                .await
                .unwrap()
                .status
                .message
                .is_some_and(|m| m.contains("does not know"))
        },
    )
    .await;
    assert!(file.exists(), "not deleted");
    e.store.shutdown().await.unwrap();
}

/// T7 of #503, a guard (it passes before PR 2s too): the node's new timing does not reach around
/// "never a key again for a formatted volume". While a pass is held at another volume's key call,
/// `v1` becomes `formatted` in the store (its blocks are blank on this node) and used: its step,
/// on the newest view, asks no key and formats nothing, at each later view. Then `v0`, formatted
/// here and closed, loses its key record and is used again: the node's ask is refused, nothing
/// is wiped or opened, the volume has the error, at each later view, and no key is made again
/// (`no_key_is_made_again_for_a_formatted_volume`, `volume_key_operation.rs`, is the
/// controller's rule).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_key_is_asked_for_a_volume_the_newest_view_calls_formatted_elsewhere() {
    use torngat_agent::storage::mapping;
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, runtime, beat, _agent) = kept_agent(&e, root.path()).await;
    let uids = ready_volumes(&e, &["v0", "v1"]).await;
    let file = |u: Uuid| root.path().join("data").join(format!("{u}.img"));
    let keys_held = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    e.ctl.hold_key_answers(keys_held.clone());
    instance(&e, "i0", "n1", &["v0"]).await;
    until("a key answer held", || async {
        e.ctl.key_answers_held() == 1
    })
    .await;
    let since = mark(&e, &beat).await;
    set_status(&e, "v1", "formatted", true).await;
    instance(&e, "i1", "n1", &["v1"]).await;
    until("attached", || async {
        volume_now(&e, "v1")
            .await
            .unwrap()
            .status
            .attached_to
            .is_some()
    })
    .await;
    assert!(
        caught_up(&e, &beat, Some(&since)).await,
        "the node took the change in"
    );
    keys_held.add_permits(1000);
    let gone = "the encryption header is gone";
    until("v1 has its error", || async {
        message(&e, "v1").await.contains(gone)
    })
    .await;
    until("v0 formatted", || async {
        status_flag(&e, "v0", "formatted").await
    })
    .await;
    // More views, each a pass.
    for name in ["i2", "i3", "i4"] {
        let i = instance(&e, name, "n1", &[]).await;
        until("started", || async { runtime.disks(i).is_some() }).await;
        let m = message(&e, "v1").await;
        assert!(m.contains(gone), "at each view: {m}");
    }
    assert_eq!(e.ctl.volume_key_asks(uids[1]), 0, "no key asked for v1");
    assert!(
        read::<serde_json::Value>(&e, keys::volume_key(uids[1]).unwrap())
            .await
            .is_none(),
        "no key made for v1"
    );
    assert!(blank_head(&file(uids[1])), "v1 untouched");
    assert_eq!(wipes_and_formats(&crypt), (0, 1));

    // `v0`, closed, loses its key record (a store restored without it) and is given to another
    // instance: its key is asked again, to open it.
    let key = crypt.state().formatted.get(&file(uids[0])).cloned();
    assert!(key.is_some());
    e.store
        .delete(
            keys::instance(&scope(), &n("i0")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until("v0 closed", || async {
        !crypt.state().open.contains_key(&mapping(uids[0]))
    })
    .await;
    e.store
        .delete(keys::volume_key(uids[0]).unwrap(), Precondition::None)
        .await
        .unwrap();
    instance(&e, "i7", "n1", &["v0"]).await;
    until("the ask refused", || async {
        message(&e, "v0").await.contains("key is gone")
    })
    .await;
    for name in ["i5", "i6"] {
        let i = instance(&e, name, "n1", &[]).await;
        until("started", || async { runtime.disks(i).is_some() }).await;
        let m = message(&e, "v0").await;
        assert!(m.contains("key is gone"), "at each view: {m}");
    }
    assert!(
        read::<serde_json::Value>(&e, keys::volume_key(uids[0]).unwrap())
            .await
            .is_none(),
        "no key made again"
    );
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    assert_eq!(crypt.state().formatted.get(&file(uids[0])), key.as_ref());
    assert!(
        !crypt.state().open.contains_key(&mapping(uids[0])),
        "not opened"
    );
    e.store.shutdown().await.unwrap();
}
// ---------- the order of writes, and what holds a pool (#513) ----------

/// The writes `w` saw since it was last asked: what a pool reserves for the volume `uid`, what a
/// volume's status says, whether a key record holds a key; `gone` for a delete.
fn writes(w: &mut torngat_store::Watch, uid: Uuid) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(ev) = w.try_next() {
        let ev = ev.unwrap();
        let Some(value) = ev.value else {
            out.push(format!("{} gone", ev.key.as_str()));
            continue;
        };
        let under = |p: torngat_store::Prefix| ev.key.as_str().starts_with(p.as_str());
        out.push(if under(keys::storage_pools().unwrap()) {
            let p: StoragePool = serde_json::from_slice(&value).unwrap();
            let held = p.status.reservations.get(&uid).map(|b| (b - HEADER) / GIB);
            format!("reserved {held:?}")
        } else if under(keys::volume_keys().unwrap()) {
            let r: VolumeKeyRecord = serde_json::from_slice(&value).unwrap();
            let what = if r.wrapped.is_some() {
                "made"
            } else {
                "destroyed"
            };
            format!("key {what}")
        } else {
            let s = serde_json::from_slice::<Volume>(&value).unwrap().status;
            let granted = s.granted_bytes / GIB;
            format!("{:?} pool={} granted={granted}", s.phase, s.pool.is_some())
        });
    }
    out
}

/// A pool of `n1`, claimed and ready, with room for `volumes` of 1 GiB; written by hand.
async fn made_pool(e: &Env, name: &str, volumes: u64) -> StoragePool {
    pool(e, name, "n1").await;
    change_pool(e, name, |p| {
        p.status.claimed = true;
        p.status.ready = true;
        p.status.capacity_bytes = volumes * (GIB + HEADER);
        p.status.allocation_unit_bytes = 4 << 20;
    })
    .await;
    pool_now(e, name).await.unwrap()
}

async fn change_pool(e: &Env, name: &str, f: impl Fn(&mut StoragePool)) {
    change(e, keys::storage_pool(&n(name)).unwrap(), f).await;
}

/// What pool `p1` reserves for `uid`, in GiB of the volume.
async fn reserved(e: &Env, uid: Uuid) -> Option<u64> {
    let p = pool_now(e, "p1").await.unwrap();
    p.status.reservations.get(&uid).map(|b| (b - HEADER) / GIB)
}

/// One storage pass, by hand.
async fn pass(e: &Env) {
    torngat_controller::storage::storage_once(e.ctl.sched())
        .await
        .unwrap();
}

fn now() -> Option<time::OffsetDateTime> {
    Some(time::OffsetDateTime::now_utc())
}

/// The order of writes that keeps space from being promised twice: a placement names the pool and
/// the size in the volume, then reserves, then says `Placed`; without room both are cleared again;
/// a growth reserves, then grants; a deletion writes the pool (also one that reserves nothing for
/// the volume), destroys the key, then removes the volume. No pass runs meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn placement_growth_and_deletion_write_in_their_order() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    made_pool(&e, "p1", 4).await;
    volume_type(&e, "fast", &["p1"]).await;
    let a = pending(&e, "a", 1).await;
    let uid = a.metadata.uid;
    let mut w = e.store.watch_any(vec![
        keys::storage_pools().unwrap(),
        keys::all_volumes().unwrap(),
        keys::volume_keys().unwrap(),
    ]);

    place(&e, &a, None).await.unwrap();
    let order = [
        "Placing pool=true granted=1",
        "reserved Some(1)",
        "Placed pool=true granted=1",
    ];
    assert_eq!(writes(&mut w, uid), order);

    // As a placement that was cut leaves it, on a pool that has no room for it.
    let mut b = pending(&e, "b", 9).await;
    b.status = volume_now(&e, "a").await.unwrap().status;
    b.status.phase = VolumePhase::Placing;
    save(&e, &scope(), &b).await;
    writes(&mut w, uid);
    pass(&e).await;
    let order = ["Pending pool=false granted=0"];
    assert_eq!(writes(&mut w, b.metadata.uid), order);

    change_volume(&e, "a", |v| v.spec.size_gib = 2).await;
    writes(&mut w, uid);
    pass(&e).await;
    let order = ["reserved Some(2)", "Placed pool=true granted=2"];
    assert_eq!(writes(&mut w, uid), order);

    let p = pool_now(&e, "p1").await.unwrap();
    for held in [true, false] {
        let v = volume(&e, &scope(), "d", &p).await;
        let uid = v.metadata.uid;
        key(&mut n1, &v).await.unwrap();
        change_volume(&e, "d", |v| {
            v.status.phase = VolumePhase::Deleting;
            v.metadata.delete_time = now();
        })
        .await;
        if held {
            change_pool(&e, "p1", |p| {
                p.status.reservations.insert(uid, GIB + HEADER);
            })
            .await;
        }
        writes(&mut w, uid);
        n1.report_volume(VolumeReport {
            org: "acme".into(),
            project: "web".into(),
            name: "d".into(),
            uid: uid.to_string(),
            deleted: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let gone = format!("{} gone", keys::volume(&scope(), &n("d")).unwrap().as_str());
        let order = ["reserved None", "key destroyed", &gone];
        assert_eq!(writes(&mut w, uid), order, "reserved before: {held}");
    }
    e.store.shutdown().await.unwrap();
}

/// The operation of a volume's delete is done in the write that removes the volume, after its space was
/// given back and its key destroyed, and is open as long as the volume is there. A record of it that is
/// lost or does not decode is made again and holds up nothing; one that is done stays as it is; a
/// volume that names none goes without.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_s_removal_ends_its_delete_s_operation() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let p = made_pool(&e, "p1", 4).await;
    for stored in ["open", "missing", "corrupt", "done", "no link"] {
        let v = volume(&e, &scope(), "d", &p).await;
        let uid = v.metadata.uid;
        let (id, project) = (Uuid::now_v7(), Uuid::now_v7());
        let at = keys::operation(&scope(), id).unwrap();
        let target = "orgs/acme/projects/web/volumes/d".to_owned();
        let start = time::OffsetDateTime::UNIX_EPOCH;
        let verb = OperationVerb::Delete;
        let mut op = Operation::in_project(&scope(), project, id, verb, target.clone(), start);
        if stored == "done" {
            op = op.ended(None, start);
        }
        match stored {
            "missing" => {}
            "corrupt" => put(&e.store, at.clone(), &json!({"id": 7})).await,
            _ => put(&e.store, at.clone(), &op).await,
        }
        change_volume(&e, "d", |v| {
            v.status.phase = VolumePhase::Deleting;
            v.metadata.delete_time = now();
            v.status.pending_operation = (stored != "no link").then_some(id);
        })
        .await;
        let before = e.store.get(&at).await.unwrap();
        let mut report = async |deleted: bool| {
            let report = VolumeReport {
                org: "acme".into(),
                project: "web".into(),
                name: "d".into(),
                uid: uid.to_string(),
                deleted,
                ..Default::default()
            };
            n1.report_volume(report).await
        };
        // Its blocks are still there.
        report(false).await.unwrap();
        // Its key may not be destroyed: a volume of the platform has the same uid.
        let real = Name::new("real").unwrap();
        let mut of_platform = v.clone();
        of_platform.metadata.name = real.clone();
        save(&e, &Scope::Platform, &of_platform).await;
        report(true).await.unwrap_err();
        assert!(volume_now(&e, "d").await.is_some(), "{stored}");
        assert_eq!(e.store.get(&at).await.unwrap(), before, "{stored}");
        let real = keys::volume(&Scope::Platform, &real).unwrap();
        e.store.delete(real, Precondition::None).await.unwrap();

        let writes = e.store.op_counts().1;
        report(true).await.unwrap();
        // The pool, the key's tombstone, the volume with its operation.
        assert_eq!(e.store.op_counts().1 - writes, 3, "{stored}");
        assert!(volume_now(&e, "d").await.is_none(), "{stored}");
        if ["done", "no link"].contains(&stored) {
            assert_eq!(e.store.get(&at).await.unwrap(), before, "{stored}");
            continue;
        }
        let done: Operation = read(&e, at).await.unwrap();
        assert!(done.done && done.error.is_none() && done.end_time.is_some());
        assert_eq!((done.id, done.verb, done.target), (id, Some(verb), target));
        // One made again does not say whose it is: the log has a warning.
        assert_eq!(done.project_uid, (stored == "open").then_some(project));
    }
    e.store.shutdown().await.unwrap();
}

/// Space is reserved and granted only in the pool the volume names by uid, and not while that pool
/// is being deleted: a placement that was cut is given back, with nothing reserved, when the pool
/// of that name is another one or is being deleted; a growth on another pool of that name grants
/// nothing. The control for each: the volume's own pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn space_is_reserved_only_in_the_volume_s_own_pool() {
    let e = env_with(Vec::new(), false, false).await;
    let own = made_pool(&e, "p1", 9).await.metadata.uid;
    let another = Uuid::now_v7();
    let on = |phase: VolumePhase, pool: Uuid, gib: u64| {
        let v = object(
            "a",
            &scope(),
            json!({"volume_type": "fast", "size_gib": gib}),
            json!({"phase": phase, "pool": {"name": "p1", "uid": pool}, "granted_bytes": GIB}),
        );
        serde_json::from_value::<Volume>(v).unwrap()
    };
    for (what, pool, deleting) in [
        ("its own", own, false),
        ("another", another, false),
        ("being deleted", own, true),
    ] {
        change_pool(&e, "p1", |p| {
            p.metadata.delete_time = now().filter(|_| deleting);
        })
        .await;
        let v = on(VolumePhase::Placing, pool, 1);
        save(&e, &scope(), &v).await;
        pass(&e).await;
        let placed = what == "its own";
        let s = volume_now(&e, "a").await.unwrap().status;
        assert_eq!(s.phase == VolumePhase::Placed, placed, "{what}");
        assert_eq!(s.pool.is_some(), placed, "{what}");
        let held = reserved(&e, v.metadata.uid).await;
        assert_eq!(held, placed.then_some(1), "{what}");
    }
    for (what, pool, granted) in [("its own", own, 2), ("another", another, 1)] {
        let v = on(VolumePhase::Placed, pool, 2);
        let uid = v.metadata.uid;
        save(&e, &scope(), &v).await;
        change_pool(&e, "p1", |p| {
            p.metadata.delete_time = None;
            p.status.reservations = [(uid, GIB + HEADER)].into();
        })
        .await;
        pass(&e).await;
        let s = volume_now(&e, "a").await.unwrap().status;
        assert_eq!(s.granted_bytes / GIB, granted, "{what}");
    }
    e.store.shutdown().await.unwrap();
}

/// A deleted pool is removed only by the controller's pass, and only once its node released it, no
/// volume type lists it, no volume names it and nothing is reserved in it: each of them alone
/// keeps it. One that is not deleted stays too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_use_of_a_deleted_pool_keeps_it() {
    let e = env_with(Vec::new(), false, false).await;
    let uid = made_pool(&e, "p1", 4).await.metadata.uid;
    let on_it = keys::volume(&scope(), &n("on-it")).unwrap();
    for hold in [
        "not deleted",
        "claimed",
        "type",
        "volume",
        "reservation",
        "nothing",
    ] {
        change_pool(&e, "p1", |p| {
            p.metadata.delete_time = now().filter(|_| hold != "not deleted");
            p.status.claimed = matches!(hold, "claimed" | "not deleted");
            p.status.reservations.clear();
            if hold == "reservation" {
                p.status.reservations.insert(Uuid::now_v7(), GIB);
            }
        })
        .await;
        let listed: &[&str] = if hold == "type" { &["p1"] } else { &[] };
        volume_type(&e, "fast", listed).await;
        if hold == "volume" {
            let mut v = pending(&e, "on-it", 1).await;
            v.status.phase = VolumePhase::Deleting;
            v.status.pool = Some(torngat_api::storage::PoolRef { name: n("p1"), uid });
            save(&e, &scope(), &v).await;
        }
        pass(&e).await;
        let stays = pool_now(&e, "p1").await.is_some();
        assert_eq!(stays, hold != "nothing", "{hold}");
        if hold == "volume" {
            e.store
                .delete(on_it.clone(), Precondition::None)
                .await
                .unwrap();
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A node cannot release a pool in which something is reserved, though no volume names it: it is
/// refused, and the pool stays claimed. The control: the reservation gone, it is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_with_a_reservation_is_not_released() {
    let e = env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1", "active").await;
    let uid = made_pool(&e, "p1", 4).await.metadata.uid;
    change_pool(&e, "p1", |p| {
        p.metadata.delete_time = now();
        p.status.reservations = [(Uuid::from_u128(7), GIB)].into();
    })
    .await;
    let released = PoolReport {
        released: true,
        ..report("p1", uid, GIB)
    };
    let r = n1.report_pool(released.clone()).await;
    assert_eq!(r.unwrap_err().code(), Code::FailedPrecondition);
    assert!(pool_now(&e, "p1").await.unwrap().status.claimed);
    change_pool(&e, "p1", |p| p.status.reservations.clear()).await;
    n1.report_pool(released).await.unwrap();
    assert!(!pool_now(&e, "p1").await.unwrap().status.claimed);
    e.store.shutdown().await.unwrap();
}

/// A stated limit, as it is today: with its node lost (nobody reports the blocks gone), a volume
/// being deleted stays, with its space, and so does its pool, whatever passes run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_node_s_volume_and_pool_are_not_removed() {
    let e = env_with(Vec::new(), false, false).await;
    made_pool(&e, "p1", 4).await;
    volume_type(&e, "fast", &["p1"]).await;
    let a = pending(&e, "a", 1).await;
    place(&e, &a, None).await.unwrap();
    change_volume(&e, "a", |v| {
        v.status.phase = VolumePhase::Deleting;
        v.metadata.delete_time = now();
    })
    .await;
    volume_type(&e, "fast", &[]).await;
    change_pool(&e, "p1", |p| p.metadata.delete_time = now()).await;
    let state = async || (volume_now(&e, "a").await, pool_now(&e, "p1").await);
    let before = state().await;
    for _ in 0..3 {
        pass(&e).await;
        let s = e.ctl.sched();
        torngat_controller::disks_once(s).await.unwrap();
        torngat_controller::images_once(s).await.unwrap();
    }
    assert_eq!(state().await, before);
    assert_eq!(reserved(&e, a.metadata.uid).await, Some(1));
    e.store.shutdown().await.unwrap();
}

/// All that the controller's passes, a node and the controller's keys write in a project keeps it
/// from being deleted, or goes with it; one exception, the project's key record, which is live until
/// the end and then the tombstone of its key, and which a project made again under the name does not
/// get. An instance with a boot disk runs on a node: the project's delete is refused while the
/// instance or its volume is there, also while they are being deleted, and once it is deleted no
/// pass writes anything under its name. The volume goes by its instance's delete,
/// not by the project's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_passes_write_in_a_project_keeps_it_or_goes_with_it() {
    use torngat_agent::storage::{FakeCrypt, FileDriver};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    tokio::spawn(common::run_on(
        common::keeping(&e, node_cfg(&e, "n1", "active").await, "n1"),
        torngat_agent::FakeRuntime::default(),
        FileDriver::new(root.path(), 8 * GIB, false),
        FakeCrypt::default(),
    ));
    pool(&e, "data", "n1").await;
    volume_type(&e, "fast", &["data"]).await;
    let api = torngat_apiserver::testing::state(&e.store, root.path());
    let api = torngat_apiserver::testing::both_sides(api);
    let call = async |method: &str, uri: &str, body: serde_json::Value| {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(format!("/v1/orgs/acme/projects{uri}"))
            .extension(torngat_apiserver::testing::admin())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = tower::ServiceExt::oneshot(api.clone(), req).await.unwrap();
        let s = resp.status().as_u16();
        let body = http_body_util::BodyExt::collect(resp.into_body()).await;
        let v: serde_json::Value = serde_json::from_slice(&body.unwrap().to_bytes()).unwrap();
        (s, v)
    };
    let key_record = common::project_key(&e.store, &scope()).await;
    let uid = key_record.as_str().rsplit('/').next().unwrap();
    // The keys that name the project, by its path or its uid, but its own record and state key.
    let of_web = async || {
        let mut found = Vec::new();
        for keyspace in [
            "compute", "images", "storage", "network", "ops", "keys", "platform",
        ] {
            let whole = torngat_store::Prefix::new(keyspace, []).unwrap();
            for (k, _) in e.store.list(&whole, None, 10_000).await.unwrap() {
                if k.as_str().contains("orgs/acme/projects/web") || k.as_str().contains(uid) {
                    found.push(k.as_str().to_owned());
                }
            }
        }
        found
    };
    let spec = json!({"vcpus": 1, "memory_mib": 64,
                      "boot_disk": {"volume_type": "fast", "size_gib": 1}});
    let uri = format!(
        "/web/instances?instance_id=vm&request_id={}",
        Uuid::now_v7()
    );
    let (s, v) = call("POST", &uri, json!({"spec": spec})).await;
    assert_eq!(s, 200, "{v}");
    until("running", || async {
        let (_, vm) = call("GET", "/web/instances/vm", json!({})).await;
        vm["status"]["phase"] == "running"
    })
    .await;
    let delete = format!("/web?uid={uid}");
    let destroyed = async || {
        let v = e.store.get(&key_record).await.unwrap().unwrap();
        let record: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
        record["destroyed"].is_string()
    };
    assert!(!destroyed().await);
    let known = ["compute", "storage", "ops/requests", "ops/operations"]
        .map(|k| format!("{k}/orgs/acme/projects/web/"));
    let all = of_web().await;
    for start in &known {
        assert!(all.iter().any(|k| k.starts_with(start)), "{start}: {all:?}");
    }
    let is_known = |k: &&String| known.iter().any(|start| k.starts_with(start));
    let others: Vec<_> = all.iter().filter(|k| !is_known(k)).collect();
    assert_eq!(others, [key_record.as_str()]);

    let (s, v) = call("DELETE", &delete, json!({})).await;
    let why = v["error"]["message"].as_str().unwrap_or_default();
    assert!(
        s == 400 && why.ends_with("first: instances, volumes"),
        "{v}"
    );
    let boot = volume_now(&e, "vm-boot").await.unwrap();
    assert!(boot.metadata.delete_time.is_none());
    let (s, v) = call("DELETE", "/web/instances/vm", json!({})).await;
    assert_eq!(s, 200, "{v}");
    // Refused, and put back, until its node stopped it and gave its volume's space back.
    until("deleted", || async {
        let (s, v) = call("DELETE", &delete, json!({})).await;
        assert!([200, 400].contains(&s), "{v}");
        assert_eq!(destroyed().await, s == 200);
        s == 200
    })
    .await;
    // Several passes later, still nothing.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(of_web().await, [key_record.as_str()]);
    let (s, v) = call("POST", "?project_id=web", json!({"spec": {}})).await;
    assert_eq!(s, 200, "{v}");
    assert_ne!(common::project_key(&e.store, &scope()).await, key_record);
    assert_eq!(of_web().await, [key_record.as_str()]);
    e.store.shutdown().await.unwrap();
}

/// The mappings of `uid` as they were opened (for what) and closed (`None`), in order.
fn opened_for(crypt: &torngat_agent::storage::FakeCrypt, uid: Uuid) -> Vec<Option<VolumeUse>> {
    let name = torngat_agent::storage::mapping(uid);
    let history = crypt.state().history.clone();
    let of = history.into_iter().filter(|(at, _)| *at == name);
    of.map(|(_, used)| used.map(|(used_for, _)| used_for))
        .collect()
}

/// Storage passes only, until the test ends: pools are claimed, and nothing is granted.
fn storage_passes(e: &Env) -> tokio::task::JoinHandle<()> {
    let ctl = e.ctl.clone();
    tokio::spawn(async move {
        loop {
            let _ = torngat_controller::storage::storage_once(ctl.sched()).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
}

/// Passes run every 100 ms: time for several.
async fn some_passes() {
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
}

/// The node makes a volume, and opens it only once it read a grant of its own that stands: not one
/// of another node, nor one that ends. It gives the grant back once it read that it ends and closed
/// the volume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_opens_nothing_without_a_grant_it_read() {
    // The grants are those written here.
    let e = env_with(Vec::new(), false, false).await;
    let _passes = storage_passes(&e);
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, _, uid, _agent) = agent_with_a_volume(&e, root.path()).await;
    let i1 = instance(&e, "i1", "n1", &["v1"]).await;
    for (what, node, ending) in [
        ("none", None, false),
        ("another node's", Some("n2"), false),
        ("one that ends", Some("n1"), true),
    ] {
        change_volume(&e, "v1", |v| {
            common::use_on(v, node.unwrap_or("n1"), Some(i1));
            if node.is_none() {
                v.status.grants.clear();
            }
            v.status.grants.iter_mut().for_each(|g| g.ending = ending);
        })
        .await;
        some_passes().await;
        assert_eq!(crypt.state().opens, 0, "{what}");
        assert_eq!(wipes_and_formats(&crypt), (0, 0), "{what}");
    }
    change_volume(&e, "v1", |v| common::use_on(v, "n1", Some(i1))).await;
    let grants = async || volume_now(&e, "v1").await.unwrap().status;
    until("open under it", || async {
        let s = grants().await;
        s.is_open()
    })
    .await;
    change_volume(&e, "v1", |v| v.status.grants[0].ending = true).await;
    until("given back", || async { grants().await.is_released() }).await;
    let user = Some(VolumeUse::Instance(i1));
    assert_eq!(opened_for(&crypt, uid), [user, None]);
    e.store.shutdown().await.unwrap();
}

/// A store restored from a backup gives the number of an epoch a second time. What the node has
/// open from before the restore is not taken for the grant that has its number now: it is closed
/// first, and while it does not close, the volume is not said to be open for its new use. The same
/// with an agent that restarted meanwhile and remembers nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_open_from_before_a_restore_is_not_given_to_the_next_use() {
    for restarts in [false, true] {
        let e = env_with(Vec::new(), false, false).await;
        let _passes = storage_passes(&e);
        let root = tempfile::TempDir::new().unwrap();
        let (crypt, _, uid, agent) = agent_with_a_volume(&e, root.path()).await;
        let status = async || volume_now(&e, "v1").await.unwrap().status;
        let i1 = instance(&e, "i1", "n1", &["v1"]).await;
        change_volume(&e, "v1", |v| common::use_on(v, "n1", Some(i1))).await;
        until("open for i1", || async {
            let s = status().await;
            s.is_open() && s.formatted
        })
        .await;
        let name = torngat_agent::storage::mapping(uid);
        crypt.state().busy.insert(name.clone());

        let mut agent = Some(agent);
        if restarts {
            agent = Some(agent.take().unwrap().stop().await);
        }
        // As the restored store has it: i1 was never there, and i2 has the grant of that number.
        let i2 = instance(&e, "i2", "n1", &["v1"]).await;
        change_volume(&e, "v1", |v| {
            common::use_on(v, "n1", Some(i2));
        })
        .await;
        let i1_key = keys::instance(&scope(), &n("i1")).unwrap();
        e.store.delete(i1_key, Precondition::None).await.unwrap();
        if restarts {
            agent = Some(agent.take().unwrap().restart());
        }
        until("told", || async {
            message(&e, "v1")
                .await
                .contains("still open for its last use")
        })
        .await;
        some_passes().await;
        assert!(!status().await.is_open(), "restarted: {restarts}");
        let (for_i1, for_i2) = (VolumeUse::Instance(i1), VolumeUse::Instance(i2));
        assert_eq!(opened_for(&crypt, uid), [Some(for_i1)]);

        crypt.state().busy.remove(&name);
        until("open for i2", || async { status().await.is_open() }).await;
        assert_eq!(opened_for(&crypt, uid), [Some(for_i1), None, Some(for_i2)]);
        assert_eq!(status().await.epoch, 1, "the same number");
        drop(agent);
        e.store.shutdown().await.unwrap();
    }
}

/// A volume that is open on the node for a use of which nothing is known there, as one opened by an
/// agent of before the grants, whose record has none either: it is closed before anything else, and
/// while it does not close it is neither opened a second time, nor for another, nor deleted. Nothing
/// is lost: it is formatted once, and opens again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_volume_open_for_an_unknown_use_is_closed_before_anything_else() {
    for what in ["in use", "its instance gone", "detached", "deleted"] {
        let e = env(Vec::new(), false).await;
        let root = tempfile::TempDir::new().unwrap();
        let (crypt, file, uid, agent) = agent_with_a_volume(&e, root.path()).await;
        let i1 = instance(&e, "i1", "n1", &["v1"]).await;
        until("open", || async {
            let v = volume_now(&e, "v1").await.unwrap();
            v.status.is_open() && v.status.formatted
        })
        .await;
        let agent = agent.stop().await;
        // Its instance first: a pass must not find it attached and gone in between.
        if what != "in use" {
            let at = keys::instance(&scope(), &n("i1")).unwrap();
            e.store.delete(at, Precondition::None).await.unwrap();
        }
        let at = keys::volume(&scope(), &n("v1")).unwrap();
        change(&e, at, |v: &mut serde_json::Value| {
            let s = v["status"].as_object_mut().unwrap();
            s.remove("epoch");
            s.remove("grants");
            s.insert("open".into(), json!(true));
            if what == "detached" || what == "deleted" {
                s.remove("attached_to");
            }
            if what == "deleted" {
                s.insert("phase".into(), json!("deleting"));
                v["metadata"]["delete_time"] = json!("2027-01-01T00:00:00Z");
            }
        })
        .await;
        let name = torngat_agent::storage::mapping(uid);
        crypt.state().uses.clear();
        crypt.state().busy.insert(name.clone());
        let _agent = agent.restart();
        let next = match what {
            "in use" => Some(i1),
            "deleted" => None,
            _ => Some(instance(&e, "i2", "n1", &["v1"]).await),
        };

        until("told", || async {
            message(&e, "v1")
                .await
                .contains("still open for its last use")
        })
        .await;
        some_passes().await;
        let first = Some(VolumeUse::Instance(i1));
        assert_eq!(opened_for(&crypt, uid), [first], "{what}: open once");
        assert!(crypt.state().open.contains_key(&name) && file.exists());
        let s = volume_now(&e, "v1").await.unwrap().status;
        assert!(!s.is_open(), "{what}: not under a grant");
        assert_eq!(s.is_released(), next.is_none(), "{what}");

        crypt.state().busy.remove(&name);
        let want = match next {
            None => {
                until("gone", || async { volume_now(&e, "v1").await.is_none() }).await;
                assert!(!file.exists());
                vec![first, None]
            }
            Some(user) => {
                until("open again", || async {
                    volume_now(&e, "v1").await.unwrap().status.is_open()
                })
                .await;
                vec![first, None, Some(VolumeUse::Instance(user))]
            }
        };
        assert_eq!(opened_for(&crypt, uid), want, "{what}");
        assert_eq!(wipes_and_formats(&crypt), (0, 1), "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// An agent that stops at any step of a grant goes on from there: granted and not opened, open,
/// ending and not closed. The volume is formatted once, and open for one use at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_restarted_at_each_step_of_a_grant_goes_on() {
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    let (crypt, _, uid, mut agent) = agent_with_a_volume(&e, root.path()).await;
    let name = torngat_agent::storage::mapping(uid);
    let status = async || volume_now(&e, "v1").await.unwrap().status;
    let mut want = Vec::new();
    for (i, user) in ["i1", "i2"].into_iter().enumerate() {
        // Granted, and not opened.
        crypt.state().fail_open = true;
        let before = crypt.state().opens;
        let inst = instance(&e, user, "n1", &["v1"]).await;
        until("granted", || async {
            !status().await.grants.is_empty() && crypt.state().opens > before
        })
        .await;
        agent = agent.stop().await;
        assert!(!status().await.is_open());
        crypt.state().fail_open = false;
        agent = agent.restart();
        // Opened: whether the controller was told or not yet.
        until("opened", || async {
            crypt.state().open.contains_key(&name)
        })
        .await;
        agent = agent.stop().await.restart();
        until("open", || async { status().await.is_open() }).await;
        assert_eq!(status().await.epoch, i as u64 + 1);
        want.push(Some(VolumeUse::Instance(inst)));
        assert_eq!(opened_for(&crypt, uid), want, "opened once");
        // Ending, and not closed.
        crypt.state().busy.insert(name.clone());
        let at = keys::instance(&scope(), &n(user)).unwrap();
        e.store.delete(at, Precondition::None).await.unwrap();
        until("ending", || async {
            status().await.grants.iter().any(|g| g.ending)
        })
        .await;
        agent = agent.stop().await.restart();
        some_passes().await;
        let s = status().await;
        assert!(s.is_open() && !s.is_released(), "it did not close");
        assert_eq!(s.attached_to, Some(inst), "still its volume");
        crypt.state().busy.remove(&name);
        until("released", || async { status().await.is_released() }).await;
        want.push(None);
        assert_eq!(opened_for(&crypt, uid), want);
    }
    assert_eq!(wipes_and_formats(&crypt), (0, 1));
    drop(agent);
    e.store.shutdown().await.unwrap();
}

//! What a node reports is untrusted (`docs/SECURITY-NOTES.md`, **node agent ↔ controller**): with
//! everything a report can carry set to a lie, only the fields that are the node's to say change,
//! and none of them is an allocation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Env, env_with, n, node_cfg, node_uid};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use torngat_api::Scope;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::network::Network;
use torngat_api::node::NodeStatus;
use torngat_api::storage::{StoragePool, Volume, VolumeUse};
use torngat_controller::keys;
use torngat_proto::API_VERSION;
use torngat_proto::storage::v1::{PoolHealth, Scan, pool_health, scan};
use torngat_proto::v1::{ImageReport, InstanceReport, PoolReport, RegisterRequest, VolumeReport};
use torngat_store::{Key, Precondition, Prefix};
use uuid::Uuid;

const GIB: u64 = 1 << 30;
const POOL: Uuid = Uuid::from_u128(1);
const VOLUME: Uuid = Uuid::from_u128(2);
const INSTANCE: Uuid = Uuid::from_u128(3);
const IMAGE: Uuid = Uuid::from_u128(4);
const NETWORK: Uuid = Uuid::from_u128(5);
/// A volume no report names: its space in the pool is not another volume's to give back.
const OTHER: Uuid = Uuid::from_u128(6);
/// A pool with no reservation.
const IDLE: Uuid = Uuid::from_u128(7);
/// A volume on it all the same.
const STRAY: Uuid = Uuid::from_u128(8);
const LIE: Uuid = Uuid::from_u128(0xf0f0);
const LIE_TIME: &str = "2001-02-03T04:05:06Z";

fn project() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// Stores `v`, an object of kind `T`, in the form the controller writes it.
async fn put<T: Serialize + DeserializeOwned>(e: &Env, key: Key, v: Value) {
    let object: T = serde_json::from_value(v).unwrap();
    let bytes = serde_json::to_vec(&object).unwrap();
    e.store.put(key, bytes, Precondition::None).await.unwrap();
}

/// The object of kind `T` at `key`, marked deleted as the API does, and changed by `f`.
async fn delete<T: Serialize + DeserializeOwned>(e: &Env, key: Key, f: impl FnOnce(&mut Value)) {
    let stored = e.store.get(&key).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&stored.value).unwrap();
    v["metadata"]["delete_time"] = json!(LIE_TIME);
    f(&mut v);
    put::<T>(e, key, v).await;
}

/// Every value of the store's object keyspaces, one entry a leaf: `<key>:<path in the value>`.
async fn leaves(e: &Env) -> BTreeMap<String, Value> {
    fn walk(at: String, v: &Value, out: &mut BTreeMap<String, Value>) {
        match v {
            Value::Object(m) if !m.is_empty() => {
                for (k, v) in m {
                    walk(format!("{at}.{k}"), v, out);
                }
            }
            v => {
                out.insert(at, v.clone());
            }
        }
    }
    let mut out = BTreeMap::new();
    for keyspace in [
        "platform", "tenancy", "iam", "compute", "storage", "images", "network", "ops",
    ] {
        let all = Prefix::new(keyspace, []).unwrap();
        for (k, v) in e.store.list(&all, None, 1000).await.unwrap() {
            // Not every platform value is JSON; those are compared whole.
            let json = serde_json::from_slice(&v.value).unwrap_or(json!(v.value));
            walk(format!("{}:", k.as_str()), &json, &mut out);
        }
    }
    out
}

/// The leaves that differ, added and removed ones included.
fn changed(before: &BTreeMap<String, Value>, after: &BTreeMap<String, Value>) -> BTreeSet<String> {
    before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect()
}

fn paths(p: &[&str]) -> BTreeSet<String> {
    p.iter().map(|s| (*s).to_owned()).collect()
}

/// A registration that says everything of itself that the controller sets: the node's record
/// takes the reported fields and none of the others, and nothing else in the store changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_changes_only_what_a_node_reports_of_itself() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let mut register = async |status: &Value| {
        c.register(RegisterRequest {
            api_version: API_VERSION.into(),
            node_status_json: serde_json::to_vec(status).unwrap(),
            protocol: 0,
            protocol_oldest: 0,
        })
        .await
        .unwrap();
    };
    register(&json!({"agent_version": "1"})).await;
    let before = leaves(&e).await;

    let server_set = json!({
        "phase": "decommissioned",
        "control_protocol": 77,
        "certificate": {"expire_time": LIE_TIME, "renew_time": LIE_TIME, "warning": true},
        "control_address": "192.0.2.77",
        "member": {"id": 77, "kind": "controller", "state": "ready", "since": LIE_TIME},
        "member_error": "a lie",
        "member_fault_since": LIE_TIME,
        "boot": {"time": LIE_TIME, "result": "passed"},
        "membership_time": LIE_TIME,
        "compute_since": LIE_TIME,
        "role_removals": [{"role": "compute", "state": "requested", "since": LIE_TIME}],
        "roles": [{"role": "controller"}],
        "reachability": {"state": "offline", "since": LIE_TIME},
        "scheduler": {"state": "placing"},
    });
    let mut lie = server_set.clone();
    lie["agent_version"] = json!("2");
    // Well-formed: what follows is not refused for its form.
    let typed: NodeStatus = serde_json::from_value(lie.clone()).unwrap();
    // Every field of the status is the server's (above) or the node's to report. A field added is
    // put on one side here.
    let NodeStatus {
        phase: _,
        control_protocol: _,
        certificate: _,
        control_address: _,
        member: _,
        member_error: _,
        member_fault_since: _,
        boot: _,
        membership_time: _,
        compute_since: _,
        role_removals: _,
        roles: _,
        reachability: _,
        scheduler: _,
        // Reported.
        agent_version: _,
        peer_protocol: _,
        inventory: _,
        held_certificate_expire_time: _,
        host: _,
        controller_keys: _,
        runs_controller: _,
        controller_refusal: _,
        member_fault: _,
        membership: _,
        compute: _,
    } = typed;
    // The rest of the node's record, and allocations under any name.
    lie["spec"] = json!({"roles": ["controller", "compute"], "host_version": "2099.1.0"});
    lie["metadata"] = json!({"uid": LIE, "labels": {"rack": "lie"}, "generation": 99});
    lie["labels"] = json!({"rack": "lie"});
    lie["allocations"] = json!({"cpus": [0, 1], "10.0.0.9": LIE});
    register(&lie).await;
    assert_eq!(
        changed(&before, &leaves(&e).await),
        paths(&[
            "platform/nodes/n1:.metadata.update_time",
            "platform/nodes/n1:.status.agent_version",
        ])
    );
    e.store.shutdown().await.unwrap();
}

/// The four reports on objects, every field of each set (a field added does not compile here until
/// it is given a value, and what it changes a place in the list): what a node was given (its
/// instances, a pool's reservations, a volume's pool and size, a network's addresses) stays as the
/// controller wrote it. A text or a word no node may send refuses the report whole. What ends
/// something (a pool released, a volume deleted, an image done) is refused while the controller
/// did not order it or does not see it; a volume it deletes gives back its own space and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_changes_only_what_a_node_sees_and_no_allocation() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let on = node_uid("n1");
    let meta = |name: &str, scope: &Scope, uid: Uuid| json!({"name": name, "scope": scope, "uid": uid, "generation": 1});
    let p = project();
    put::<StoragePool>(
        &e,
        keys::storage_pool(&n("data")).unwrap(),
        json!({"metadata": meta("data", &Scope::Platform, POOL),
               "spec": {"node": "n1", "driver": "lvm", "source": "data"},
               "status": {"claimed": true, "node_uid": on, "reservations": {VOLUME.to_string(): 10 * GIB, OTHER.to_string(): GIB}}}),
    )
    .await;
    put::<StoragePool>(
        &e,
        keys::storage_pool(&n("idle")).unwrap(),
        json!({"metadata": meta("idle", &Scope::Platform, IDLE),
               "spec": {"node": "n1", "driver": "lvm", "source": "idle"},
               "status": {"claimed": true, "node_uid": on}}),
    )
    .await;
    put::<Volume>(
        &e,
        keys::volume(&p, &n("vol")).unwrap(),
        json!({"metadata": meta("vol", &p, VOLUME),
               "spec": {"volume_type": "fast", "size_gib": 10},
               "status": {"phase": "placed", "pool": {"name": "data", "uid": POOL},
                          "granted_bytes": 10 * GIB, "attached_to": INSTANCE,
                          "epoch": 1, "grants": common::grants("n1", Some(INSTANCE))}}),
    )
    .await;
    put::<Instance>(
        &e,
        keys::instance(&p, &n("vm")).unwrap(),
        json!({"metadata": meta("vm", &p, INSTANCE),
               "spec": {"vcpus": 2, "memory_mib": 2048},
               "status": {"phase": "scheduled", "node": "n1", "node_uid": on}}),
    )
    .await;
    put::<Image>(
        &e,
        keys::image(&p, &n("img")).unwrap(),
        json!({"metadata": meta("img", &p, IMAGE),
               "spec": {"source": {"url": "https://cloud.example/x",
                                   "checksum": {"sha256": "a".repeat(64)}},
                        "volume_type": "fast"},
               "status": {"phase": "importing", "node": "n1", "node_uid": on}}),
    )
    .await;
    put::<Network>(
        &e,
        keys::network(&p, &n("lan")).unwrap(),
        json!({"metadata": meta("lan", &p, NETWORK),
               "spec": {"private": {"cidr": "10.0.0.0/24"}},
               "status": {"allocations": {"10.0.0.2": INSTANCE}}}),
    )
    .await;

    let instance = InstanceReport {
        org: "acme".into(),
        project: "web".into(),
        name: "vm".into(),
        uid: INSTANCE.to_string(),
        phase: "running".into(),
        observed_generation: 99,
        runtime: "qemu".into(),
        message: "said".into(),
    };
    let pool = PoolReport {
        name: "data".into(),
        uid: POOL.to_string(),
        ready: true,
        capacity_bytes: 1 << 50,
        allocation_unit_bytes: 4 << 20,
        snapshots: true,
        checksums: true,
        message: "said".into(),
        released: false,
        health: Some(PoolHealth {
            state: pool_health::State::Degraded.into(),
            read_errors: 3,
            write_errors: 4,
            checksum_errors: 5,
            scan: Some(Scan {
                kind: scan::Kind::Scrub.into(),
                percent: 50,
            }),
            last_scrub_end: 1_000_000_000,
            last_scrub_errors: 6,
            message: "said".into(),
        }),
    };
    let volume = VolumeReport {
        org: "acme".into(),
        project: "web".into(),
        name: "vol".into(),
        uid: VOLUME.to_string(),
        created: true,
        size_bytes: 1 << 50,
        deleted: false,
        message: "said".into(),
        formatted: true,
        open: true,
        filled: true,
        format_started: true,
        epoch: 1,
        used_for: Some(common::said(VolumeUse::Instance(INSTANCE))),
        released: true,
    };
    let image = ImageReport {
        org: "acme".into(),
        project: "web".into(),
        name: "img".into(),
        uid: IMAGE.to_string(),
        download_bytes: GIB,
        format: "qcow2".into(),
        size_bytes: 2 * GIB,
        done: false,
        failed: false,
        message: "said".into(),
    };
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let before = leaves(&e).await;

    // Refused whole: a message with an escape sequence, a word that is not one of the report's.
    let bad = || "\u{1b}[31m".to_owned();
    let refusals = [
        c.report_instance(InstanceReport {
            message: bad(),
            ..instance.clone()
        })
        .await,
        c.report_instance(InstanceReport {
            phase: "deleted".into(),
            ..instance.clone()
        })
        .await,
        c.report_instance(InstanceReport {
            runtime: "sh".into(),
            ..instance.clone()
        })
        .await,
        c.report_pool(PoolReport {
            message: bad(),
            ..pool.clone()
        })
        .await,
        c.report_volume(VolumeReport {
            message: bad(),
            ..volume.clone()
        })
        .await,
        c.report_image(ImageReport {
            message: bad(),
            ..image.clone()
        })
        .await,
        c.report_image(ImageReport {
            format: "vmdk".into(),
            ..image.clone()
        })
        .await,
    ];
    for (i, r) in refusals.into_iter().enumerate() {
        let code = r.map(|_| ()).unwrap_err().code();
        assert_eq!(code, tonic::Code::InvalidArgument, "refusal {i}");
    }
    assert_eq!(changed(&before, &leaves(&e).await), BTreeSet::new());

    c.report_instance(instance).await.unwrap();
    c.report_pool(pool.clone()).await.unwrap();
    c.report_volume(volume.clone()).await.unwrap();
    c.report_image(image.clone()).await.unwrap();
    let after = leaves(&e).await;
    assert_eq!(
        changed(&before, &after),
        paths(&[
            "compute/orgs/acme/projects/web/instances/vm:.status.message",
            "compute/orgs/acme/projects/web/instances/vm:.status.observed_generation",
            "compute/orgs/acme/projects/web/instances/vm:.status.phase",
            "compute/orgs/acme/projects/web/instances/vm:.status.runtime",
            "images/orgs/acme/projects/web/images/img:.status.download_bytes",
            "images/orgs/acme/projects/web/images/img:.status.format",
            "images/orgs/acme/projects/web/images/img:.status.message",
            "images/orgs/acme/projects/web/images/img:.status.progress_time",
            "images/orgs/acme/projects/web/images/img:.status.size_bytes",
            "platform/storagepools/data:.status.allocation_unit_bytes",
            "platform/storagepools/data:.status.capabilities.checksums",
            "platform/storagepools/data:.status.capabilities.snapshots",
            "platform/storagepools/data:.status.capacity_bytes",
            "platform/storagepools/data:.status.health.checksum_errors",
            "platform/storagepools/data:.status.health.last_scrub_errors",
            "platform/storagepools/data:.status.health.last_scrub_time",
            "platform/storagepools/data:.status.health.message",
            "platform/storagepools/data:.status.health.read_errors",
            "platform/storagepools/data:.status.health.scan.kind",
            "platform/storagepools/data:.status.health.scan.percent",
            "platform/storagepools/data:.status.health.state",
            "platform/storagepools/data:.status.health.write_errors",
            "platform/storagepools/data:.status.message",
            "platform/storagepools/data:.status.ready",
            "storage/orgs/acme/projects/web/volumes/vol:.status.format_started",
            "storage/orgs/acme/projects/web/volumes/vol:.status.formatted",
            "storage/orgs/acme/projects/web/volumes/vol:.status.message",
            "storage/orgs/acme/projects/web/volumes/vol:.status.grants",
            "storage/orgs/acme/projects/web/volumes/vol:.status.phase",
            "storage/orgs/acme/projects/web/volumes/vol:.status.size_bytes",
        ])
    );
    // Never past what the controller gave.
    assert_eq!(
        after["compute/orgs/acme/projects/web/instances/vm:.status.observed_generation"],
        json!(1)
    );
    assert_eq!(
        after["storage/orgs/acme/projects/web/volumes/vol:.status.size_bytes"],
        json!(10 * GIB)
    );

    // Nothing is being deleted, and the image's volume is not there.
    let released = PoolReport {
        released: true,
        ..pool
    };
    let deleted = VolumeReport {
        deleted: true,
        ..volume
    };
    let done = ImageReport {
        done: true,
        ..image.clone()
    };
    let failed = ImageReport {
        failed: true,
        ..image
    };
    let both = ImageReport {
        failed: true,
        ..done.clone()
    };
    let code = |r: Result<_, tonic::Status>| r.map(|_| ()).unwrap_err().code();
    let not_now = tonic::Code::FailedPrecondition;
    let idle = PoolReport {
        name: "idle".into(),
        uid: IDLE.to_string(),
        ..released.clone()
    };
    assert_eq!(code(c.report_pool(idle.clone()).await), not_now);
    assert_eq!(code(c.report_volume(deleted.clone()).await), not_now);
    assert_eq!(code(c.report_image(done).await), not_now);
    let invalid = tonic::Code::InvalidArgument;
    assert_eq!(code(c.report_image(both).await), invalid);
    assert_eq!(leaves(&e).await, after);
    // An import that failed is the node's to say: its phase, and nothing else.
    c.report_image(failed).await.unwrap();
    assert_eq!(
        changed(&after, &leaves(&e).await),
        paths(&[
            "images/orgs/acme/projects/web/images/img:.status.phase",
            "images/orgs/acme/projects/web/images/img:.status.progress_time"
        ])
    );

    // Both deleted by the controller: the pool is not released while it holds something, and the
    // volume gives back its own reservation, not the other.
    delete::<StoragePool>(&e, keys::storage_pool(&n("data")).unwrap(), |_| {}).await;
    delete::<Volume>(&e, keys::volume(&p, &n("vol")).unwrap(), |v| {
        v["status"]["phase"] = json!("deleting");
    })
    .await;
    let before = leaves(&e).await;
    assert_eq!(code(c.report_pool(released.clone()).await), not_now);
    assert_eq!(leaves(&e).await, before);
    c.report_volume(deleted).await.unwrap();
    let elsewhere: BTreeSet<String> = changed(&before, &leaves(&e).await)
        .into_iter()
        .filter(|l| !l.starts_with("storage/orgs/acme/projects/web/volumes/vol:"))
        .collect();
    let its_own = format!("platform/storagepools/data:.status.reservations.{VOLUME}");
    assert_eq!(elsewhere, paths(&[&its_own]));
    assert_eq!(code(c.report_pool(released).await), not_now);

    // Nor while a volume is on it that has no reservation there. Without the volume, it is.
    let stray = keys::volume(&p, &n("stray")).unwrap();
    put::<Volume>(
        &e,
        stray.clone(),
        json!({"metadata": meta("stray", &p, STRAY),
               "spec": {"volume_type": "fast", "size_gib": 1},
               "status": {"phase": "deleting", "pool": {"name": "idle", "uid": IDLE}}}),
    )
    .await;
    delete::<StoragePool>(&e, keys::storage_pool(&n("idle")).unwrap(), |_| {}).await;
    assert_eq!(code(c.report_pool(idle.clone()).await), not_now);
    e.store.delete(stray, Precondition::None).await.unwrap();
    c.report_pool(idle).await.unwrap();
    e.store.shutdown().await.unwrap();
}

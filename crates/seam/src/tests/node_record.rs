//! What the serving and the scheduling callers write of a node's record (#571): on its revision, the
//! status that the node reports, or whether the leader hears it, and nothing else. Both forms of the
//! handle. The write pinned to a lead is with the scheduling caller's tests (`scheduling.rs`).

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Scope;
use torngat_api::node::Node;
use torngat_store::{Condition, Key, Operation, Precondition, Store, StoreError, Transaction};
use uuid::Uuid;

use super::api_callers::forms;
use super::{key, open, refused};
use crate::{Caller, Seam};

/// When the records of these tests were made.
const MADE: &str = "2026-01-01T00:00:00Z";
const LATER: &str = "2026-01-02T00:00:00Z";

fn at() -> Key {
    key("platform/nodes/n1")
}

/// A record of `n1` in the phase `phase`, as it is stored: each of its fields set, but the status's.
fn node(phase: &str) -> Value {
    let record = json!({
        "metadata": {"name": "n1", "scope": Scope::Platform, "uid": Uuid::from_u128(1), "cell": "c0",
            "labels": {"rack": "a"}, "generation": 3, "create_time": MADE, "update_time": MADE},
        "spec": {"roles": ["compute"], "peer_address": "10.0.0.1:7445", "profile": "p",
            "host_version": "1"},
        "status": {"phase": phase},
    });
    let record: Node = serde_json::from_value(record).unwrap();
    serde_json::to_value(record).unwrap()
}

/// As the release writes it: the order of a record's fields is its own.
fn encoded(record: &Value) -> Vec<u8> {
    let record: Node = serde_json::from_value(record.clone()).unwrap();
    serde_json::to_vec(&record).unwrap()
}

/// Stores `record` behind the seam's back; its revision.
async fn stored(store: &Store, record: &Value) -> u64 {
    let put = store.put(at(), encoded(record), Precondition::None);
    put.await.unwrap()
}

/// `value` in the node's record, by itself and in a transaction beside another write: written or
/// refused by both, and when refused nothing was sent.
async fn may(store: &Store, seam: &Seam, was: &Value, value: &[u8]) -> bool {
    let revision = stored(store, was).await;
    let sent = store.op_counts().1;
    let alone = seam.put(at(), value.to_vec(), Precondition::Revision(revision));
    let alone = alone.await;
    let wrote = alone.is_ok();
    assert!(wrote || refused(alone), "a refusal of the rule");
    let revision = if wrote {
        stored(store, was).await
    } else {
        revision
    };
    let other = Operation::Put {
        key: key("platform/storagepools/p1"),
        value: b"{}".to_vec(),
    };
    let put = Operation::Put {
        key: at(),
        value: value.to_vec(),
    };
    let on = Condition::Revision {
        key: at(),
        revision,
    };
    let among = seam.transact(Transaction::new(vec![on], vec![other, put]));
    let among = among.await;
    assert_eq!(among.is_ok(), wrote, "{among:?}");
    assert!(wrote || refused(among), "a refusal of the rule");
    assert!(wrote || store.op_counts().1 == sent, "nothing was sent");
    wrote
}

// decides-nothing: begin (the field's name, and a value to write)
const HOST: &str = "host";
fn host() -> Value {
    json!({"os_version": "1"})
}
// decides-nothing: end

/// Each field of a node's status, with a value that is not its default.
fn status_fields() -> Vec<(&'static str, Value)> {
    let member = json!({"id": 2, "kind": "controller", "state": "ready", "since": MADE});
    let removal = json!({"role": "controller", "state": "requested", "since": MADE});
    let role = json!({"role": "compute"});
    let boot = json!({"time": MADE, "result": "passed"});
    let compute = json!({"state": "active"});
    let keys = json!({"ca_sha256": "ab".repeat(32), "platform_key_id": "k"});
    let certificate = json!({"expire_time": MADE, "renew_time": MADE, "warning": false});
    let heard = json!({"state": "online", "since": MADE});
    let cleared = json!({"cleared": {"cluster_uid": "ab".repeat(16), "id": 2}});
    vec![
        ("agent_version", json!("2")),
        ("boot", boot),
        ("certificate", certificate),
        ("compute", compute),
        ("compute_since", json!(MADE)),
        ("control_address", json!("10.0.0.2")),
        ("control_protocol", json!(2)),
        ("controller_keys", keys),
        ("controller_refusal", json!("recovery_cut_short")),
        ("held_certificate_expire_time", json!(MADE)),
        (HOST, host()),
        ("inventory", json!({"arch": "aarch64", "cpu_model": "c"})),
        ("member", member),
        ("member_error", json!("e")),
        ("member_fault", json!("cannot_catch_up")),
        ("member_fault_since", json!(MADE)),
        ("membership", cleared),
        ("membership_time", json!(MADE)),
        ("peer_protocol", json!(2)),
        ("phase", json!("decommissioned")),
        ("reachability", heard),
        ("role_removals", json!([removal])),
        ("roles", json!([role])),
        ("runs_controller", json!(true)),
        ("scheduler", json!({"state": "placing"})),
    ]
}

/// The fields of a node's status that the serving caller writes, pinned whole. A new field of a node
/// is refused until somebody names it in the rule, and then here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_caller_writes_these_fields_of_a_node_and_no_other() {
    let allowed = [
        "agent_version",
        "compute",
        "compute_since",
        "control_address",
        "control_protocol",
        "controller_keys",
        "controller_refusal",
        "held_certificate_expire_time",
        HOST,
        "inventory",
        "member_fault",
        "member_fault_since",
        "membership",
        "membership_time",
        "peer_protocol",
        "reachability",
        "runs_controller",
    ];
    writes_these_fields_and_no_other(Caller::Serving, &allowed).await;
}

/// The same of the scheduling caller, whose passes write whether the leader hears the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_writes_only_the_reachability_of_a_node() {
    writes_these_fields_and_no_other(Caller::Scheduling, &["reachability"]).await;
}

async fn writes_these_fields_and_no_other(caller: Caller, allowed: &[&'static str]) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, caller, &Default::default()).await;
    let was = node("active");
    for seam in [&here, &over.seam] {
        let mut written = BTreeSet::new();
        for (field, value) in status_fields() {
            let mut now = was.clone();
            now["status"][field] = value;
            assert_ne!(encoded(&now), encoded(&was), "{field} is a field of a node");
            if may(&store, seam, &was, &encoded(&now)).await {
                written.insert(field);
            }
        }
        assert_eq!(written, allowed.iter().copied().collect());
        // A field that this release does not know.
        for part in ["metadata", "spec", "status"] {
            let mut now = was.clone();
            now[part]["new_field"] = json!(1);
            let now = serde_json::to_vec(&now).unwrap();
            assert!(!may(&store, seam, &was, &now).await, "{part}");
        }
    }
    // And with its time of update, which goes with every report.
    for seam in [&here, &over.seam] {
        let mut now = was.clone();
        now["metadata"]["update_time"] = json!(LATER);
        assert!(may(&store, seam, &was, &encoded(&now)).await);
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// What the operators' API says of a node, its roles and its address above all, is kept: a write that
/// changes any of it, or the node's metadata, is refused. So is one that is no node's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_caller_changes_nothing_that_an_operator_set_of_a_node() {
    changes_nothing_that_an_operator_set(Caller::Serving).await;
}

/// The same of the scheduling caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_changes_nothing_that_an_operator_set_of_a_node() {
    changes_nothing_that_an_operator_set(Caller::Scheduling).await;
}

async fn changes_nothing_that_an_operator_set(caller: Caller) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, caller, &Default::default()).await;
    let was = node("active");
    let of_spec = [
        json!({"roles": ["compute", "controller"]}),
        json!({"roles": ["compute", "standby-controller"]}),
        json!({"roles": []}),
        json!({"peer_address": "10.0.0.66:7445"}),
        json!({"peer_address": null}),
        json!({"profile": "q"}),
        json!({"placement": "ineligible"}),
        json!({"host_version": "2"}),
    ];
    let of_metadata = [
        json!({"name": "n2"}),
        json!({"uid": Uuid::from_u128(2)}),
        json!({"labels": {}}),
        json!({"generation": 4}),
        json!({"etag": "x"}),
        json!({"create_time": LATER}),
        json!({"delete_time": LATER}),
    ];
    let parts = [("spec", &of_spec[..]), ("metadata", &of_metadata[..])];
    for seam in [&here, &over.seam] {
        for (part, changes) in parts {
            for change in changes {
                let mut now = was.clone();
                for (field, value) in change.as_object().unwrap() {
                    now[part][field] = value.clone();
                }
                let now = encoded(&now);
                assert_ne!(now, encoded(&was), "{change}");
                assert!(!may(&store, seam, &was, &now).await, "{change}");
            }
        }
        for value in [&b"{}"[..], b"x", b""] {
            assert!(!may(&store, seam, &was, value).await);
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A node that reports for the first time becomes active, and its phase changes in no other way. The
/// scheduling caller changes it in none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_caller_only_makes_a_node_active() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let phases = ["provisioning", "joining", "active", "decommissioned"];
    for caller in [Caller::Serving, Caller::Scheduling] {
        let (here, over) = forms(&store, caller, &Default::default()).await;
        for seam in [&here, &over.seam] {
            for from in phases {
                for to in phases {
                    let first = ["provisioning", "joining"].contains(&from) && to == "active";
                    let first = first && caller == Caller::Serving;
                    let wrote = may(&store, seam, &node(from), &encoded(&node(to))).await;
                    assert_eq!(wrote, first || from == to, "{caller:?}: {from} to {to}");
                }
            }
        }
    }
    store.shutdown().await.unwrap();
}

/// A node is neither made nor removed, and written again only on the revision that the write names:
/// at another one the answer is the store's, and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_caller_makes_and_removes_no_node() {
    makes_and_removes_no_node(Caller::Serving).await;
}

/// The same of the scheduling caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_makes_and_removes_no_node() {
    makes_and_removes_no_node(Caller::Scheduling).await;
}

async fn makes_and_removes_no_node(caller: Caller) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, caller, &Default::default()).await;
    let value = encoded(&node("active"));
    for seam in [&here, &over.seam] {
        let revision = stored(&store, &node("active")).await;
        let sent = store.op_counts().1;
        let on = |revision| Condition::Revision {
            key: at(),
            revision,
        };
        let put = |key: Key| Operation::Put {
            key,
            value: value.clone(),
        };
        let delete = Operation::Delete { key: at() };
        for with in [
            Precondition::None,
            Precondition::Absent,
            Precondition::Revision(revision),
        ] {
            assert!(refused(seam.delete(at(), with).await), "{with:?}");
            if !matches!(with, Precondition::Revision(_)) {
                let put = seam.put(at(), value.clone(), with);
                assert!(refused(put.await), "{with:?}");
            }
        }
        let free = key("platform/nodes/n2");
        let made = seam.put(free.clone(), value.clone(), Precondition::Absent);
        assert!(refused(made.await));
        for (conditions, write) in [
            (vec![on(revision)], delete),
            (vec![], put(at())),
            (vec![Condition::Exists { key: at() }], put(at())),
            (vec![Condition::Absent { key: free.clone() }], put(free)),
        ] {
            let txn = Transaction::new(conditions, vec![write]);
            assert!(refused(seam.transact(txn).await));
        }
        // Not the revision that the key is at.
        let put_alone = seam.put(at(), value.clone(), Precondition::Revision(revision + 9));
        match put_alone.await {
            Err(StoreError::PreconditionFailed { current }) => assert_eq!(current, Some(revision)),
            a => panic!("{a:?}"),
        }
        let txn = Transaction::new(vec![on(revision + 9)], vec![put(at())]);
        match seam.transact(txn).await {
            Err(StoreError::ConditionFailed { failed }) => {
                assert_eq!((failed[0].position, failed[0].current), (0, Some(revision)));
            }
            a => panic!("{a:?}"),
        }
        assert_eq!(store.op_counts().1, sent, "nothing was sent");
    }
    drop(over);
    store.shutdown().await.unwrap();
}

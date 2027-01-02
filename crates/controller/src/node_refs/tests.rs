//! A node replaced by another of the same name inherits nothing (#181): each stale reference is
//! written straight into the store, as an object of the old node, and the new node of the name
//! is checked to get nothing of it; then the same object with the new node's id, to show the id
//! is what decides. Also the callers whose identity has no id, or another id than their record.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use torngat_api::Scope;
use torngat_proto::v1::Kind as K;
use torngat_store::{Precondition, Store};

use super::*;
use crate::Controller;
use crate::node_index::NodeIndex;
use crate::node_index::tests::{caller, enrolled, ikey, instance_uid, n, node_uid, store, stream};

/// The id of the node of the name before it was replaced.
fn old() -> Uuid {
    Uuid::from_u128(0x0dd0_0dd0)
}

fn project() -> Scope {
    serde_json::from_value(json!({"kind": "project", "org": "acme", "project": "web"})).unwrap()
}

async fn put(store: &Store, key: Key, v: &Value) {
    store
        .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

/// The ids of the objects of `kind` that `node` is wanted to hold, from the node index.
fn wanted(index: &NodeIndex, node: &str, kind: K) -> Vec<String> {
    let (objects, unreadable) = index.wanted_objects(&n(node)).unwrap();
    assert!(unreadable.is_empty(), "{unreadable:?}");
    objects
        .keys()
        .filter(|(k, _)| *k == kind)
        .map(|(_, id)| id.clone())
        .collect()
}

/// An instance `name` on node `node` with `node_uid`.
fn instance_on(name: &str, node: &str, node_uid: Option<Uuid>) -> Value {
    json!({
        "metadata": {"name": name, "scope": project(), "uid": instance_uid(name), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node, "node_uid": node_uid, "phase": "running"},
    })
}

#[test]
fn a_reference_is_on_its_node_only_by_the_id_of_the_record_of_its_name() {
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    assert_eq!(why_on_no_node(Some(a), Some(a)), None);
    assert_eq!(why_on_no_node(Some(a), Some(b)), Some(GONE));
    assert_eq!(why_on_no_node(Some(a), None), Some(GONE));
    assert_eq!(why_on_no_node(None, Some(a)), Some(NO_NODE_ID));
    assert_eq!(why_on_no_node(None, None), Some(NO_NODE_ID));
    let (n1, n2) = (n("n1"), n("n2"));
    assert!(is_on(Some(&n1), Some(a), (&n1, a)));
    assert!(
        !is_on(Some(&n1), Some(b), (&n1, a)),
        "another node of that name"
    );
    assert!(!is_on(Some(&n2), Some(a), (&n1, a)), "another name");
    assert!(!is_on(Some(&n1), None, (&n1, a)), "no id");
    assert!(!is_on(None, Some(a), (&n1, a)));
}

/// The old node's instance is neither wanted for the new node nor sent on its stream, nor given
/// it by `GetInstance`'s oracle; with the new node's id, it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_an_old_name_gets_no_instance_of_the_old_one() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let index = NodeIndex::start(store.clone());
    put(&store, ikey("a"), &instance_on("a", "n1", Some(old()))).await;
    assert!(index.sync().await);
    assert!(wanted(&index, "n1", K::Instance).is_empty());
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    let held = rx.recv().await.unwrap().unwrap();
    assert!(held.instances_json.is_empty(), "nothing sent");
    let assigned = crate::service::assigned_to(&store, &n("n1")).await.unwrap();
    assert!(assigned.unwrap().is_empty());

    // The control: the same instance with the new node's id is its.
    put(
        &store,
        ikey("a"),
        &instance_on("a", "n1", Some(node_uid("n1"))),
    )
    .await;
    assert!(index.sync().await);
    assert_eq!(wanted(&index, "n1", K::Instance), [instance_uid("a")]);
    let assigned = crate::service::assigned_to(&store, &n("n1")).await.unwrap();
    assert_eq!(assigned.unwrap().len(), 1);
    store.shutdown().await.unwrap();
}

/// The old node's import is not wanted for the new node, and the new node may not read its
/// upload; with the new node's id, both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_an_old_name_gets_no_image_import() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let index = NodeIndex::start(store.clone());
    let uid = Uuid::from_u128(0x1_0001);
    let image = |u: Uuid| {
        json!({
            "metadata": {"name": "m", "scope": project(), "uid": uid, "generation": 1},
            "spec": {"source": {"checksum": {"sha256": "ab".repeat(32)}},
                     "volume_type": "t0"},
            "status": {"phase": "importing", "node": "n1", "node_uid": u, "uploaded": true},
        })
    };
    let key = keys::image(&project(), &n("m")).unwrap();
    for (u, its) in [(old(), false), (node_uid("n1"), true)] {
        put(&store, key.clone(), &image(u)).await;
        assert!(index.sync().await);
        let ids = wanted(&index, "n1", K::Image);
        assert_eq!(!ids.is_empty(), its, "{ids:?}");
        let i: torngat_api::image::Image = serde_json::from_value(image(u)).unwrap();
        assert_eq!(crate::images::may_read_upload(&i, &caller("n1"), uid), its);
    }
    store.shutdown().await.unwrap();
}

/// The old node's host network is not in the networks the new node is told; with the new
/// node's id, it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_an_old_name_gets_no_host_network() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let index = NodeIndex::start(store.clone());
    let key = keys::host_network(&n("uplink-of-n1")).unwrap();
    for (u, its) in [(old(), false), (node_uid("n1"), true)] {
        put(
            &store,
            key.clone(),
            &json!({
                "metadata": {"name": "uplink-of-n1", "scope": Scope::Platform,
                             "uid": Uuid::from_u128(0x2_0001), "generation": 1},
                "spec": {"node": "n1", "uplink": "eth1", "roles": ["provider"], "physnet": "phys"},
                "status": {"node_uid": u},
            }),
        )
        .await;
        assert!(index.sync().await);
        let (objects, _) = index.wanted_objects(&n("n1")).unwrap();
        let told = String::from_utf8(objects[&(K::Networks, String::new())].clone()).unwrap();
        assert_eq!(told.contains("uplink-of-n1"), its, "{told}");
    }
    store.shutdown().await.unwrap();
}

/// An identity without a node id (made by an earlier release) admits no caller, on the store's
/// path and on the node index's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_whose_identity_has_no_node_uid_is_refused() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let ikey = keys::node_identity(&n("n1")).unwrap();
    let mut identity: Value =
        serde_json::from_slice(&store.get(&ikey).await.unwrap().unwrap().value).unwrap();
    identity.as_object_mut().unwrap().remove("node_uid");
    put(&store, ikey, &identity).await;
    let r = crate::identity::check_enrolled(&store, &n("n1"), &cert).await;
    let e = r.unwrap_err();
    assert_eq!(e.code(), tonic::Code::PermissionDenied);
    assert!(e.message().contains("no node id"), "{e}");
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let r = index.heartbeat(&n("n1"), &cert).await.expect("answered");
    assert_eq!(r.unwrap_err().code(), tonic::Code::PermissionDenied);
    store.shutdown().await.unwrap();
}

/// A record and an identity of two ids (an enrollment and a record of another): the node is
/// served by no path, not a heartbeat (store or index), not a stream, not a volume key (also of a
/// volume in use on a pool that holds the identity's id: refused at the record).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_and_an_identity_of_two_uids_serve_no_one() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let k = keys::node(&n("n1")).unwrap();
    let mut record: Value =
        serde_json::from_slice(&store.get(&k).await.unwrap().unwrap().value).unwrap();
    record["metadata"]["uid"] = json!(old());
    put(&store, k, &record).await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await;
    assert!(r.is_err(), "the store's path");
    let r = index.heartbeat(&n("n1"), &cert).await.expect("answered");
    assert!(r.is_err(), "the index's path");
    let r = crate::identity::check_enrolled(&store, &n("n1"), &cert)
        .await
        .unwrap();
    let c = crate::identity::Caller {
        name: n("n1"),
        uid: r,
    };
    assert!(c.uid != old(), "the identity holds the other id");
    let pool_uid = Uuid::now_v7();
    put(
        &store,
        keys::storage_pool(&n("p1")).unwrap(),
        &json!({
            "metadata": {"name": "p1", "scope": Scope::Platform, "uid": pool_uid, "generation": 1},
            "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": c.uid, "claimed": true, "ready": true},
        }),
    )
    .await;
    torngat_apiserver::testing::write_project(&store, "acme", "web").await;
    let volume_uid = Uuid::now_v7();
    put(
        &store,
        keys::volume(&project(), &n("v1")).unwrap(),
        &json!({
            "metadata": {"name": "v1", "scope": project(), "uid": volume_uid, "generation": 1},
            "spec": {"volume_type": "t", "size_gib": 1},
            "status": {"phase": "ready", "pool": {"name": "p1", "uid": pool_uid},
                       "attached_to": instance_uid("a"), "epoch": 1,
                       "grants": [{"node_uid": c.uid, "mode": "writer", "epoch": 1,
                                   "for": {"instance": instance_uid("a")}}]},
        }),
    )
    .await;
    let ctl = Controller::new(
        store.clone(),
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    let given = ctl
        .seam
        .volume_key(c.name.clone(), c.uid, project(), n("v1"), volume_uid, 1)
        .await;
    let Err(e) = given.key.map_err(crate::service::op_status) else {
        panic!("a volume key was given");
    };
    assert_eq!(e.code(), tonic::Code::FailedPrecondition, "{e:?}");
    assert_eq!(e.message(), "node is not active");
    let mut rx = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::PermissionDenied);
    store.shutdown().await.unwrap();
}

/// An instance and a pool that name n1 without an id, or with the old node's id, are on no
/// node: the disks and storage passes attach and claim nothing for them, and their status says
/// why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_without_a_node_uid_is_on_no_node_and_says_so() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let ctl = Controller::new(
        store.clone(),
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    put(&store, ikey("none"), &instance_on("none", "n1", None)).await;
    put(
        &store,
        ikey("gone"),
        &instance_on("gone", "n1", Some(old())),
    )
    .await;
    let pool = |name: &str, node_uid: Option<Uuid>| {
        json!({
            "metadata": {"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": node_uid},
        })
    };
    put(
        &store,
        keys::storage_pool(&n("p-none")).unwrap(),
        &pool("p-none", None),
    )
    .await;
    put(
        &store,
        keys::storage_pool(&n("p-gone")).unwrap(),
        &pool("p-gone", Some(old())),
    )
    .await;
    crate::disks::disks_once(&ctl.sched).await.unwrap();
    crate::storage::storage_once(&ctl.sched).await.unwrap();
    let message = async |key: Key| -> (Option<String>, Value) {
        let v: Value =
            serde_json::from_slice(&store.get(&key).await.unwrap().unwrap().value).unwrap();
        (v["status"]["message"].as_str().map(str::to_owned), v)
    };
    for (key, why) in [
        (ikey("none"), NO_NODE_ID),
        (ikey("gone"), GONE),
        (keys::storage_pool(&n("p-none")).unwrap(), NO_NODE_ID),
        (keys::storage_pool(&n("p-gone")).unwrap(), GONE),
    ] {
        let (m, v) = message(key).await;
        assert_eq!(m.as_deref(), Some(why), "{v}");
        assert_ne!(v["status"]["claimed"], json!(true), "never claimed: {v}");
    }
    store.shutdown().await.unwrap();
}

/// A node record that does not decode is unreadable, not gone: an instance and a pool on that
/// node are neither on it (nothing attached, nothing claimed) nor told that their node is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_whose_node_record_does_not_decode_is_neither_on_it_nor_gone() {
    let (_dir, store) = store().await;
    store
        .put(
            keys::node(&n("n2")).unwrap(),
            b"not a node".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    let ctl = Controller::new(
        store.clone(),
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    put(
        &store,
        ikey("a"),
        &instance_on("a", "n2", Some(node_uid("n2"))),
    )
    .await;
    let pool = keys::storage_pool(&n("p2")).unwrap();
    put(
        &store,
        pool.clone(),
        &json!({
            "metadata": {"name": "p2", "scope": Scope::Platform, "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"node": "n2", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": node_uid("n2")},
        }),
    )
    .await;
    crate::disks::disks_once(&ctl.sched).await.unwrap();
    crate::storage::storage_once(&ctl.sched).await.unwrap();
    for key in [ikey("a"), pool] {
        let v: Value =
            serde_json::from_slice(&store.get(&key).await.unwrap().unwrap().value).unwrap();
        assert_eq!(v["status"]["message"], Value::Null, "{v}");
        assert_ne!(v["status"]["claimed"], json!(true), "{v}");
    }
    let nodes: NodeUids = [(n("n1"), Ok(node_uid("n1"))), (n("n2"), Err(()))].into();
    assert_eq!(off(&nodes, &n("n2"), Some(node_uid("n2"))), Err(()));
    assert_eq!(off(&nodes, &n("n1"), Some(node_uid("n1"))), Ok(None));
    assert_eq!(off(&nodes, &n("n1"), Some(old())), Ok(Some(GONE)));
    assert_eq!(off(&nodes, &n("n3"), Some(old())), Ok(Some(GONE)));
    assert_eq!(off(&nodes, &n("n1"), None), Ok(Some(NO_NODE_ID)));
    store.shutdown().await.unwrap();
}

/// A node whose own record does not decode, still served by its identity: what it is wanted to
/// hold is unknown, not empty. Its instances and storage are unavailable and its networks held
/// back, so it stops nothing it runs (an empty set would stop every instance), in the index and
/// in the full read alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_own_record_does_not_decode_gets_its_sets_unavailable_not_empty() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    put(
        &store,
        ikey("a"),
        &instance_on("a", "n1", Some(node_uid("n1"))),
    )
    .await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    assert_eq!(wanted(&index, "n1", K::Instance), [instance_uid("a")]);
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            b"not a node".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(index.sync().await);
    let (objects, unavailable) = index.wanted_objects(&n("n1")).unwrap();
    for kind in [K::Instance, K::Pool, K::Volume, K::Image, K::Networks] {
        assert!(unavailable.contains(&kind), "{kind:?}: {unavailable:?}");
    }
    assert!(
        !objects.keys().any(|(k, _)| *k == K::Instance),
        "{objects:?}"
    );
    let set = index.set_for(&n("n1")).unwrap();
    assert!(set.instances.is_err(), "instances: {:?}", set.instances);
    assert!(set.storage.is_none() && set.networks.is_none());
    let full = crate::node_index::oracle::set_for(&store, &n("n1"))
        .await
        .unwrap();
    assert_eq!(full, set, "the full read agrees");
    store.shutdown().await.unwrap();
}

/// A placement is written on the condition that the node's record is as read: once the record
/// changed (a mark of its removal, a report), the write fails and nothing is written; the object
/// changed, likewise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_on_a_node_changed_since_it_was_read_is_not_written() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let (node, node_rev) = read_node(&store, &n("n1")).await.unwrap().unwrap();
    let rev = store
        .put(
            ikey("a"),
            serde_json::to_vec(&instance_on("a", "n1", None)).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let placed = serde_json::to_vec(&instance_on("a", "n1", Some(node.metadata.uid))).unwrap();
    // The removal's mark.
    let mut marked = node.clone();
    marked.status.phase = torngat_api::node::NodePhase::Decommissioned;
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            serde_json::to_vec(&marked).unwrap(),
            Precondition::Revision(node_rev),
        )
        .await
        .unwrap();
    let r = place(&store, &n("n1"), node_rev, (ikey("a"), rev), placed.clone()).await;
    assert_eq!(r.unwrap(), Placed::NodeChanged);
    let v: Value =
        serde_json::from_slice(&store.get(&ikey("a")).await.unwrap().unwrap().value).unwrap();
    assert_eq!(v["status"]["node_uid"], Value::Null, "nothing written");
    // As read: written. The object changed since: not.
    let (_, now) = read_node(&store, &n("n1")).await.unwrap().unwrap();
    let r = place(
        &store,
        &n("n1"),
        now,
        (ikey("a"), rev + 1_000),
        placed.clone(),
    )
    .await;
    assert_eq!(r.unwrap(), Placed::ObjectChanged);
    let r = place(&store, &n("n1"), now, (ikey("a"), rev), placed).await;
    assert_eq!(r.unwrap(), Placed::Done);
    store.shutdown().await.unwrap();
}

/// Where a node's name is still compared on purpose (#181), each with its reason: its file, the
/// line as written (trimmed), and why the name alone is right there.
const BY_NAME: &[(&str, &str, &str)] = &[
    (
        "crates/apiserver/src/platform/host_networks.rs",
        "h.spec.node == spec.node && h.spec.uplink == spec.uplink && h.spec.vlan == spec.vlan",
        "a nuisance only: a stale host network blocks the same uplink until deleted",
    ),
    (
        "crates/apiserver/src/platform/host_networks.rs",
        "h.spec.node == spec.node && spec.physnet.is_some() && h.spec.physnet == spec.physnet",
        "a nuisance only: a stale host network blocks the same physnet until deleted",
    ),
    (
        "api/src/storage.rs",
        "self.node == other.node && self.driver == other.driver && self.source == other.source",
        "same_storage: a pool names a machine's storage; a stale pool blocks that storage until \
         deleted (a refusal only)",
    ),
    (
        "crates/controller/src/join.rs",
        "rec.node.as_ref() == Some(node)",
        "a join token is bound to the name that joins: no id exists before the join",
    ),
    (
        "crates/apiserver/src/platform/join_tokens.rs",
        "if record.node.as_ref() != Some(n) {",
        "the tokens bound to a removed node's name are deleted with it: a token holds no id, and \
         none is made while the name has a record or an identity (Q185 a)",
    ),
    (
        "crates/controller/src/service.rs",
        "if !r.node.is_empty() && r.node != me.as_str() {",
        "a request's own node field against its authenticated caller, whose id is checked",
    ),
    (
        "crates/apiserver/src/platform/members.rs",
        ".filter(|(_, r)| &r.node == node)",
        MEMBER,
    ),
    (
        "crates/controller/src/service.rs",
        "record.node == me.name",
        "the member records of the registering node, for its write budget (#158): MEMBER; the \
         record of the caller's name is the caller's enrollment's, checked by the registration \
         before this (the node record holds the caller's id)",
    ),
    (
        // Split: `controller_key_report.rs` takes the file's name, written whole, for a use of
        // the report's field of that name.
        concat!("crates/controller/src/controller", "_keys.rs"),
        "let unchanged = now.node == *node",
        MEMBER,
    ),
    (
        "crates/controller/src/member_certs.rs",
        "let removed = members.records().any(|(_, r)| &r.node == node);",
        MEMBER,
    ),
    (
        "crates/members/src/cleared.rs",
        "if &record.node != node {",
        MEMBER,
    ),
    (
        "crates/members/src/lib.rs",
        "Ok(r) if &r.node == node && r.is_current() => {",
        MEMBER,
    ),
    (
        "crates/members/src/lib.rs",
        "if &r.node != node || r.is_current() {",
        MEMBER,
    ),
    (
        "crates/members/src/lib.rs",
        "if &r.node == node && !r.is_current() && self.cleared(id)?.is_none() {",
        MEMBER,
    ),
    (
        "crates/members/src/lib.rs",
        "let others = |r: &Record| &r.node != node;",
        MEMBER,
    ),
    (
        "crates/members/src/recovery.rs",
        ".find(|n| !standbys.contains(*n) || **n == r.node)",
        MEMBER,
    ),
    (
        "crates/apiserver/src/access_requests/approve.rs",
        "let is_the_same = less.node.as_ref().is_none_or(|n| *n == asked.node);",
        PLACE,
    ),
    (
        "crates/members/src/recovery.rs",
        "let others = |r: &crate::Record| r.node != node;",
        MEMBER,
    ),
    (
        "crates/torngatd/src/backup.rs",
        ".filter(|n| !ended.iter().chain(removing).any(|c| &c.node == *n))",
        MEMBER,
    ),
    (
        "crates/torngatd/src/backup.rs",
        ".filter(|n| !standbys.iter().any(|s| &s.node == *n))",
        MEMBER,
    ),
    (
        "crates/torngatd/src/backup.rs",
        "if r.kind != MemberKind::Controller || r.node == *name {",
        MEMBER,
    ),
    (
        "crates/torngatd/src/kept.rs",
        "if m.node != self.node",
        MEMBER,
    ),
    (
        "crates/torngatd/src/meeting.rs",
        "&& (at.node != *node || at.spki_sha256 != *spki)",
        MEMBER,
    ),
    (
        "crates/torngatd/src/recover.rs",
        "!done.members.controllers.iter().any(|c| &c.node == *n)",
        MEMBER,
    ),
    (
        "crates/torngatd/src/recover.rs",
        "&& !done.members.standbys.iter().any(|s| &s.node == *n)",
        MEMBER,
    ),
];

/// The reason of the member and removal records, and of the `node` fields of the member and
/// removal lists (owner's decision Q184 a, spec 3.8): a member is its Raft id, never given twice,
/// and the key pinned for that id; the name is for people and for finding the node's report.
const MEMBER: &str = "a member record names its node by name on purpose (Q184 a): a member is \
                      its Raft id and its pinned key";

/// The reason of a line whose `node` is no host: the organization or the project of a role.
const PLACE: &str = "an organization or a project, not a host; whether it is still the same one is \
                     decided by its uid (#557)";

/// Whether `line` compares a field `node` (a stored reference's `status.node` or `spec.node`, a
/// member or removal record's `node`; not `node_uid`, `nodes` or a method `node(..)`) with `==`
/// or `!=`, on either side.
fn compares_a_node_name(line: &str) -> bool {
    let field = ".node";
    let mut from = 0;
    while let Some(i) = line[from..].find(field) {
        let at = from + i;
        let end = at + field.len();
        from = end;
        let after = &line[end..];
        if after.starts_with(|c: char| c == '_' || c == '(' || c.is_alphanumeric()) {
            continue;
        }
        let after = after
            .strip_prefix(".as_ref()")
            .or_else(|| after.strip_prefix(".as_deref()"))
            .unwrap_or(after)
            .trim_start();
        // The expression before it: `== x.`, `!= &x.`, `== *x.`.
        let before = line[..at]
            .trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '.')
            .trim_end_matches(['&', '*'])
            .trim_end();
        if after.starts_with("==")
            || after.starts_with("!=")
            || before.ends_with("==")
            || before.ends_with("!=")
        {
            return true;
        }
    }
    false
}

/// `text` up to its inline test module: `mod tests {` under any `#[cfg(..)]` that names `test`
/// (`#[cfg(test)]`, `#[cfg(all(test, feature = ".."))]`). It cuts at the first such module:
/// production code written after it in the same file is not scanned.
fn production(text: &str) -> &str {
    let mut from = 0;
    while let Some(i) = text[from..].find(")]\nmod tests {") {
        let end = from + i;
        let line = text[..end].rsplit('\n').next().unwrap_or("");
        if line.starts_with("#[cfg(") && line.contains("test") {
            return &text[..end - line.len()];
        }
        from = end + 1;
    }
    text
}

/// #181: a node is known by its id. Every comparison with `==` or `!=` of a field `node` (a
/// stored reference's `status.node` or `spec.node`, a member or removal record's `node`) outside
/// a test, in the controller, the API server, the node daemon, the members crate and `api/`, is
/// one of [`BY_NAME`], with its reason. Being a scan of text, line by line, it misses: a
/// comparison of a copy or a call on the field (`x.node.clone() == n`, `x.node.as_str() == n`), a
/// lookup in a collection (`.contains(&x.node)`), a pattern (`matches!(.., Some(n) if ..)`), a
/// closure's test (`x.node.as_ref().is_some_and(|n| n == m)`), a comparison split over lines, and
/// one made through another name. The other lookups by name are not comparisons of that
/// field, so this scan does not match them; they are by design: the store keys of the node
/// record and of the identity (the id inside decides), the certificate's name (the identity's
/// key and id decide), and the boot record (keyed by the name, deleted with the node).
#[test]
fn nodes_are_looked_up_by_name_only_where_listed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    let mut dirs: Vec<_> = [
        "crates/controller/src",
        "crates/apiserver/src",
        "crates/torngatd/src",
        "crates/members/src",
        "api/src",
    ]
    .iter()
    .map(|d| root.join(d))
    .collect();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let name = entry.file_name();
            if kind.is_dir() {
                if name != "tests" {
                    dirs.push(path);
                }
                continue;
            }
            if !kind.is_file() || path.extension().is_none_or(|e| e != "rs") || name == "tests.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // An inline test module ends what is checked.
            let code = production(&text);
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            for line in code.lines().filter(|l| compares_a_node_name(l)) {
                found.push((rel.clone(), line.trim().to_owned()));
            }
        }
    }
    found.sort();
    let listed: Vec<(String, String)> = BY_NAME
        .iter()
        .map(|(f, l, _)| ((*f).to_owned(), (*l).to_owned()))
        .collect();
    let unlisted: Vec<_> = found.iter().filter(|f| !listed.contains(f)).collect();
    assert!(
        unlisted.is_empty(),
        "a node compared by name, not listed with a reason: {unlisted:?}"
    );
    let gone: Vec<_> = listed.iter().filter(|l| !found.contains(l)).collect();
    assert!(gone.is_empty(), "listed, no longer there: {gone:?}");
    // The matcher: both sides, never the id.
    assert!(compares_a_node_name("i.status.node.as_ref() == Some(node)"));
    assert!(compares_a_node_name("p.spec.node == *n"));
    assert!(compares_a_node_name("Some(n) != i.status.node.as_ref()"));
    assert!(compares_a_node_name("*n == p.spec.node"));
    assert!(!compares_a_node_name("i.status.node_uid == Some(u)"));
    assert!(!compares_a_node_name("let n = &p.spec.node;"));
    assert!(compares_a_node_name("&r.node == node"));
    assert!(compares_a_node_name("if m.node != self.node"));
    assert!(!compares_a_node_name("self.nodes.get(n) == Some(u)"));
    assert!(!compares_a_node_name("x == store.node(n)"));
    // Test modules are not production code, whatever their cfg.
    let text = "fn a() {}\n#[cfg(all(test, feature = \"t\"))]\nmod tests {\n x.node == n\n}\n";
    assert_eq!(production(text), "fn a() {}\n");
    assert_eq!(production("fn a() {}\n"), "fn a() {}\n");
}

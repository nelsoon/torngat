//! The health of a node's roles and the placement derived from it, as the API shows them
//! (`status.roles`, #167 PR 6): a view built at each read from the node record and the removals,
//! never stored and never taken from input.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::Role;
use torngat_apiserver::testing;
use torngat_members::removal::{self, End, Removal};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

const N1: &str = "/v1/platform/nodes/n1";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

async fn env() -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let app = testing::both_sides(testing::state(&store, dir.path()));
    Env {
        app,
        store,
        _dir: dir,
    }
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .extension(testing::admin());
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn n1() -> Name {
    Name::new("n1").unwrap()
}

fn node_key() -> Key {
    Key::new("platform", ["nodes", "n1"]).unwrap()
}

/// Node `n1` with `roles`, reporting `compute` (`null`: nothing), as the controller stores it.
async fn node(e: &Env, roles: Value, compute: Value) {
    let record = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid_of("n1")},
        "spec": {"roles": roles},
        "status": {"phase": "active", "compute": compute, "compute_since": "2026-12-14T10:00:00Z"}});
    e.store
        .put(
            node_key(),
            serde_json::to_vec(&record).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// An instance `vm` on `n1`: taking `compute` away then opens a removal that waits for it.
async fn instance_on_n1(e: &Env) {
    let inst = json!({
        "metadata": {"name": "vm", "scope": {"kind": "project", "org": "acme", "project": "web"},
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": uid_of("n1"), "phase": "running"},
    });
    let key = Key::new(
        "compute",
        ["orgs", "acme", "projects", "web", "instances", "vm"],
    )
    .unwrap();
    e.store
        .put(
            key,
            serde_json::to_vec(&inst).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
}

/// The spec of `n1` as read, changed by `f`, sent back with the etag read: the answer.
async fn update(e: &Env, f: impl FnOnce(&mut Value)) -> Value {
    let (_, cur) = call(&e.app, "GET", N1, None).await;
    let mut spec = cur["spec"].clone();
    f(&mut spec);
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let (s, v) = call(&e.app, "PATCH", N1, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// The entry of `role` in a node's `status.roles`, `Null` without one.
fn entry(v: &Value, role: &str) -> Value {
    v["status"]["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["role"] == role)
        .cloned()
        .unwrap_or(Value::Null)
}

/// `compute`'s (effective placement, its reason, health, its reason) in `v`.
fn compute(v: &Value) -> (Value, Value, Value, Value) {
    let c = entry(v, "compute");
    (
        c["placement"]["effective"].clone(),
        c["placement"]["reason"].clone(),
        c["health"]["state"].clone(),
        c["health"]["reason"].clone(),
    )
}

/// The view is the server's: built at each read, shown by a read, a list and an update's answer,
/// never stored, and a body that carries a status changes nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_roles_view_is_server_set() {
    let e = env().await;
    node(
        &e,
        json!(["compute", "storage"]),
        json!({"state": "active", "instances": 2}),
    )
    .await;
    let (_, v) = call(&e.app, "GET", N1, None).await;
    let ready = (json!("eligible"), Value::Null, json!("ready"), Value::Null);
    assert_eq!(compute(&v), ready, "{v}");
    assert_eq!(entry(&v, "compute")["health"]["instances"], 2, "{v}");
    assert_eq!(entry(&v, "storage"), json!({"role": "storage"}), "{v}");
    let (_, list) = call(&e.app, "GET", "/v1/platform/nodes", None).await;
    assert_eq!(
        list["items"][0]["status"]["roles"], v["status"]["roles"],
        "{list}"
    );
    // A body with a status of its own is refused, and the same without it changes nothing of it.
    let (_, cur) = call(&e.app, "GET", N1, None).await;
    let fake = json!({"roles": [{"role": "gateway"}], "compute_since": "2000-01-01T00:00:00Z"});
    let body = json!({"etag": cur["metadata"]["etag"], "spec": cur["spec"], "status": fake});
    let (s, v) = call(&e.app, "PATCH", N1, Some(body)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let body = json!({"etag": cur["metadata"]["etag"], "spec": cur["spec"]});
    let (s, v) = call(&e.app, "PATCH", N1, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", N1, None).await;
    assert_eq!(compute(&v), ready, "{v}");
    assert_eq!(entry(&v, "gateway"), Value::Null, "{v}");
    assert_eq!(v["status"]["compute_since"], "2026-12-14T10:00:00Z", "{v}");
    let stored: Value =
        serde_json::from_slice(&e.store.get(&node_key()).await.unwrap().unwrap().value).unwrap();
    assert!(stored["status"].get("roles").is_none(), "{stored}");
    e.store.shutdown().await.unwrap();
}

/// The derived placement is computed at each read and never written: reading a node whose
/// `compute` is closed by its health writes nothing, and the stored record stays byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reading_the_derived_placement_writes_nothing() {
    let e = env().await;
    node(&e, json!(["compute"]), Value::Null).await;
    let before = e.store.get(&node_key()).await.unwrap().unwrap();
    let (_, writes) = e.store.op_counts();
    let (_, v) = call(&e.app, "GET", N1, None).await;
    let starting = (
        json!("ineligible"),
        json!("starting"),
        json!("starting"),
        json!("not_reported"),
    );
    assert_eq!(compute(&v), starting, "{v}");
    assert_eq!(entry(&v, "compute")["placement"]["from"], "health", "{v}");
    assert_eq!(e.store.op_counts().1, writes, "no write");
    let after = e.store.get(&node_key()).await.unwrap().unwrap();
    assert_eq!(
        (after.revision, after.value),
        (before.revision, before.value)
    );
    e.store.shutdown().await.unwrap();
}

/// Owner's decision Q255 b (case 33): `compute` is given to a node that reports no hardware
/// acceleration: the grant is accepted, the role shows `error` / `no_acceleration` with its
/// message, and it is `ineligible (error)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_is_given_to_a_node_without_acceleration_and_shows_the_error() {
    let e = env().await;
    let report = json!({"state": "active", "instances": 0, "error": "no_acceleration"});
    node(&e, json!([]), report).await;
    let v = update(&e, |s| s["roles"] = json!(["compute"])).await;
    let error = (
        json!("ineligible"),
        json!("error"),
        json!("error"),
        json!("no_acceleration"),
    );
    assert_eq!(compute(&v), error, "{v}");
    assert_eq!(
        entry(&v, "compute")["health"]["message"],
        "error: hardware acceleration not found"
    );
    e.store.shutdown().await.unwrap();
}

/// A role being taken away is listed `removing` with its removal and its holders until the
/// removal ends, whatever the node reports; then it leaves the list (cases 39, 41).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_being_removed_is_listed_until_its_removal_ends() {
    let e = env().await;
    node(
        &e,
        json!(["compute"]),
        json!({"state": "active", "instances": 1}),
    )
    .await;
    instance_on_n1(&e).await;
    let v = update(&e, |s| s["roles"] = json!([])).await;
    let removing = (
        json!("ineligible"),
        json!("removing"),
        json!("removing"),
        json!("waiting"),
    );
    assert_eq!(compute(&v), removing, "{v}");
    let h = &entry(&v, "compute")["health"];
    assert_eq!(
        (&h["removal"]["number"], &h["holders"]),
        (&json!(1), &json!(1)),
        "{v}"
    );
    // The node takes the roles and reports its side off: still listed while the removal is open.
    node(&e, json!([]), json!({"state": "off", "instances": 0})).await;
    let (_, v) = call(&e.app, "GET", N1, None).await;
    assert_eq!(compute(&v), removing, "{v}");
    // Its removal ends: the role leaves the list.
    removal::change(&e.store, &n1(), Role::Compute, |r| {
        r.map(|r| Removal {
            ended: Some((OffsetDateTime::now_utc(), End::Done)),
            ..r.clone()
        })
    })
    .await
    .unwrap();
    let (_, v) = call(&e.app, "GET", N1, None).await;
    assert_eq!(entry(&v, "compute"), Value::Null, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Case 63: a removal record of `compute` that cannot be read shows the role `unknown` /
/// `removal_unreadable`, closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_record_that_cannot_be_read_shows_unknown() {
    let e = env().await;
    node(&e, json!([]), json!({"state": "held", "instances": 1})).await;
    let key = removal::removal_key(&n1(), Role::Compute).unwrap();
    e.store
        .put(key, b"not a removal".to_vec(), Precondition::None)
        .await
        .unwrap();
    let (_, v) = call(&e.app, "GET", N1, None).await;
    let unknown = (
        json!("ineligible"),
        json!("unknown"),
        json!("unknown"),
        json!("removal_unreadable"),
    );
    assert_eq!(compute(&v), unknown, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Case 49, with Q264: `compute` closed, taken away (its entry goes with it), given back: it has
/// no entry, is `starting` until the node reports it `active`, then `eligible`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_given_back_is_eligible_once_ready() {
    let e = env().await;
    node(
        &e,
        json!(["compute"]),
        json!({"state": "active", "instances": 1}),
    )
    .await;
    instance_on_n1(&e).await;
    let v = update(&e, |s| {
        s["role_placement"] = json!({"compute": "ineligible"})
    })
    .await;
    let p = &entry(&v, "compute")["placement"];
    assert_eq!(
        (&p["set"], &p["from"]),
        (&json!("ineligible"), &json!("role")),
        "{v}"
    );
    update(&e, |s| s["roles"] = json!([])).await;
    // The node takes the roles: its side is held while the instance remains.
    node_status(&e, json!({"state": "held", "instances": 1})).await;
    let v = update(&e, |s| s["roles"] = json!(["compute"])).await;
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let starting = (
        json!("ineligible"),
        json!("starting"),
        json!("starting"),
        json!("not_started"),
    );
    assert_eq!(compute(&v), starting, "{v}");
    assert_eq!(entry(&v, "compute")["placement"]["set"], "eligible", "{v}");
    node_status(&e, json!({"state": "active", "instances": 1})).await;
    let (_, v) = call(&e.app, "GET", N1, None).await;
    let ready = (json!("eligible"), Value::Null, json!("ready"), Value::Null);
    assert_eq!(compute(&v), ready, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Spec 5.3, row 1 before row 2 (case 40; #167 PR 7): `compute` taken away from a node with an
/// instance, then the node recorded `offline` by the leader's pass: the role stays listed
/// `removing` with its removal, the node's last report under `last` and the leader's last
/// heartbeat as `last_time`; the node shows its reachability. The reachability is written here
/// directly as the pass writes it (a conditioned write of the record, which moves its revision:
/// the controller's `a_node_is_offline_after_sixty_seconds_without_a_heartbeat`); an etag read
/// just before it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_being_removed_is_listed_while_the_node_is_offline() {
    let e = env().await;
    node(
        &e,
        json!(["compute"]),
        json!({"state": "active", "instances": 1}),
    )
    .await;
    instance_on_n1(&e).await;
    update(&e, |s| s["roles"] = json!([])).await;
    // The node takes the roles and keeps the instance, then goes silent: the pass writes this.
    node_status(&e, json!({"state": "held", "instances": 1})).await;
    let (_, read) = call(&e.app, "GET", N1, None).await;
    let offline = json!({"state": "offline", "since": "2026-12-14T10:02:00Z",
        "last_seen": "2026-12-14T10:01:00Z"});
    set_status(&e, "reachability", offline.clone()).await;
    // An update with the etag read just before that write, and after every other, is refused.
    let body = json!({"etag": read["metadata"]["etag"], "spec": read["spec"]});
    let (s, v) = call(&e.app, "PATCH", N1, Some(body)).await;
    assert_eq!(
        (s, v["error"]["status"].as_str()),
        (StatusCode::CONFLICT, Some("ABORTED")),
        "{v}"
    );
    let (_, v) = call(&e.app, "GET", N1, None).await;
    assert_eq!(v["status"]["reachability"], offline, "{v}");
    let removing = (
        json!("ineligible"),
        json!("removing"),
        json!("removing"),
        json!("waiting"),
    );
    assert_eq!(compute(&v), removing, "{v}");
    let h = &entry(&v, "compute")["health"];
    assert_eq!(
        (&h["removal"]["number"], &h["holders"]),
        (&json!(1), &json!(1)),
        "{v}"
    );
    assert_eq!(
        h["last"],
        json!({"state": "removing", "reason": "node_still_holds"}),
        "{v}"
    );
    assert_eq!(h["last_time"], "2026-12-14T10:01:00Z", "{v}");
    // The node keeps nothing more of it: `off` under `last`, still `removing`.
    node_status(&e, json!({"state": "off", "instances": 0})).await;
    let (_, v) = call(&e.app, "GET", N1, None).await;
    assert_eq!(compute(&v), removing, "{v}");
    assert_eq!(
        entry(&v, "compute")["health"]["last"],
        json!({"state": "off"})
    );
    e.store.shutdown().await.unwrap();
}

/// Sets the compute report of `n1` as a registration would, keeping its spec.
async fn node_status(e: &Env, compute: Value) {
    set_status(e, "compute", compute).await;
}

/// Sets `field` of `n1`'s status as the controller would, keeping its spec.
async fn set_status(e: &Env, field: &str, value: Value) {
    let v = e.store.get(&node_key()).await.unwrap().unwrap();
    let mut record: Value = serde_json::from_slice(&v.value).unwrap();
    record["status"][field] = value;
    e.store
        .put(
            node_key(),
            serde_json::to_vec(&record).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
}

/// The unique id of test node `node`: its record holds it, and what is placed on it copies it
/// (#181).
fn uid_of(node: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_bytes())
}

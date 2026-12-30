//! The removal of `compute` through the API (#240 RR-6): taking the role away opens its removal
//! in the same write as the role, giving it back cancels it likewise, a force has a wait and can
//! be changed or withdrawn until it started, and a node is deleted with its removal record in one
//! write, never while a removal is open.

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

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn node_key(node: &str) -> Key {
    Key::new("platform", ["nodes", node]).unwrap()
}

fn removal_key(node: &str) -> Key {
    removal::removal_key(&n(node), Role::Compute).unwrap()
}

/// Node `node`, holding `compute`, with an instance `vm` on it.
async fn node_with_an_instance(e: &Env, node: &str) {
    let record = json!({"metadata": {"name": node, "scope": {"kind": "platform"}, "uid": uid_of(node)},
        "spec": {"roles": ["compute"]}, "status": {}});
    e.store
        .put(
            node_key(node),
            serde_json::to_vec(&record).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let inst = json!({
        "metadata": {"name": "vm", "scope": {"kind": "project", "org": "acme", "project": "web"},
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node, "node_uid": uid_of(node), "phase": "running"},
    });
    e.store
        .put(
            Key::new(
                "compute",
                ["orgs", "acme", "projects", "web", "instances", "vm"],
            )
            .unwrap(),
            serde_json::to_vec(&inst).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
}

/// Sets the roles of `node` with the etag read just before.
async fn set_roles(e: &Env, node: &str, roles: Value) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{node}");
    let (_, cur) = call(&e.app, "GET", &uri, None).await;
    let mut spec = cur["spec"].clone();
    spec["roles"] = roles;
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    call(&e.app, "PATCH", &uri, Some(body)).await
}

async fn force(e: &Env, node: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{node}:forceRemoveRole");
    call(&e.app, "POST", &uri, Some(body)).await
}

async fn withdraw(e: &Env, node: &str, number: u64) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{node}:cancelForceRemoveRole");
    let body = json!({"role": "compute", "number": number});
    call(&e.app, "POST", &uri, Some(body)).await
}

async fn record(e: &Env, node: &str) -> Option<(u64, Removal)> {
    e.store
        .get(&removal_key(node))
        .await
        .unwrap()
        .map(|v| (v.revision, removal::decode_removal(&v.value).unwrap()))
}

fn refused(r: (StatusCode, Value), status: &str, text: &str) {
    let (s, v) = r;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], status, "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains(text), "{msg}");
}

/// Taking `compute` away, with an instance on the node (owner's decision Q28 a), opens its
/// removal in the same write: one write of the store, one revision for the node record and the
/// removal record. The instance stays on the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_compute_away_opens_its_removal_in_the_same_write() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let (_, cur) = call(&e.app, "GET", uri, None).await;
    let mut spec = cur["spec"].clone();
    spec["roles"] = json!([]);
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let (_, writes) = e.store.op_counts();
    let (s, v) = call(&e.app, "PATCH", uri, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(e.store.op_counts().1 - writes, 1, "one write");
    let node_rev = e
        .store
        .get(&node_key("n1"))
        .await
        .unwrap()
        .unwrap()
        .revision;
    let (rev, r) = record(&e, "n1").await.unwrap();
    assert_eq!(rev, node_rev, "one revision for both");
    assert_eq!((r.number, r.is_over(), r.forced), (1, false, None));
    let entry = &v["status"]["role_removals"][0];
    assert_eq!(entry["role"], "compute", "{v}");
    assert_eq!(entry["compute"]["number"], 1, "{v}");
    assert_eq!(entry["compute"]["holders"][0]["instance"], "acme/web/vm");
    e.store.shutdown().await.unwrap();
}

/// #181: an instance whose `node_uid` is not its node record's id (placed on an earlier node of
/// the name) is on no node: taking `compute` away opens the removal (it always does) with no
/// holder, where the same instance with the node's id holds it (the control:
/// `taking_compute_away_opens_its_removal_in_the_same_write`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_on_no_node_holds_no_removal_in_the_api() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    let key = Key::new(
        "compute",
        ["orgs", "acme", "projects", "web", "instances", "vm"],
    )
    .unwrap();
    let mut v: Value =
        serde_json::from_slice(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
    v["status"]["node_uid"] = json!(uuid::Uuid::now_v7());
    e.store
        .put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
        .await
        .unwrap();
    let (s, v) = set_roles(&e, "n1", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let entry = &v["status"]["role_removals"][0];
    assert_eq!(entry["role"], "compute", "{v}");
    assert!(
        entry["compute"]["holders"]
            .as_array()
            .is_none_or(|h| h.is_empty()),
        "{v}"
    );
    e.store.shutdown().await.unwrap();
}

/// What holds a removal is named as its key says (#571): an instance record that says another project
/// and name does not have the operator told of that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_is_named_as_its_key_says() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    let path = ["orgs", "acme", "projects", "web", "instances", "vm"];
    let key = Key::new("compute", path).unwrap();
    let stored = e.store.get(&key).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&stored.value).unwrap();
    v["metadata"]["scope"] = json!({"kind": "project", "org": "system", "project": "tools"});
    v["metadata"]["name"] = json!("db");
    let lie = serde_json::to_vec(&v).unwrap();
    e.store.put(key, lie, Precondition::None).await.unwrap();
    let (s, v) = set_roles(&e, "n1", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let holders = &v["status"]["role_removals"][0]["compute"]["holders"];
    assert_eq!(holders.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(holders[0]["instance"], "acme/web/vm");
    e.store.shutdown().await.unwrap();
}

/// Giving `compute` back cancels a removal without a force in the same write; taken away again,
/// the next removal is number 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn giving_compute_back_cancels_its_removal_in_the_same_write() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (_, writes) = e.store.op_counts();
    let (s, v) = set_roles(&e, "n1", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(e.store.op_counts().1 - writes, 1, "one write");
    let node_rev = e
        .store
        .get(&node_key("n1"))
        .await
        .unwrap()
        .unwrap()
        .revision;
    let (rev, r) = record(&e, "n1").await.unwrap();
    assert_eq!(rev, node_rev, "one revision for both");
    assert!(matches!(r.ended, Some((_, End::Cancelled))), "{r:?}");
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    assert_eq!(record(&e, "n1").await.unwrap().1.number, 2);
    e.store.shutdown().await.unwrap();
}

/// While a force waits, `compute` is not given back: "withdraw the force first" (owner's
/// decision Q248 a), and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_is_not_given_back_while_a_force_waits() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (s, v) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 600}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let before = record(&e, "n1").await.unwrap();
    refused(
        set_roles(&e, "n1", json!(["compute"])).await,
        "FAILED_PRECONDITION",
        "withdraw the force first",
    );
    assert_eq!(record(&e, "n1").await.unwrap(), before);
    let (_, node) = call(&e.app, "GET", "/v1/platform/nodes/n1", None).await;
    assert_eq!(node["spec"]["roles"], json!([]));
    e.store.shutdown().await.unwrap();
}

/// Once the force is withdrawn, `compute` is given back and the removal cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_is_given_back_after_the_force_was_withdrawn() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (s, _) = force(&e, "n1", json!({"role": "compute", "number": 1})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = withdraw(&e, "n1", 1).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_roles(&e, "n1", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = record(&e, "n1").await.unwrap().1;
    assert!(matches!(r.ended, Some((_, End::Cancelled))), "{r:?}");
    e.store.shutdown().await.unwrap();
}

/// A give-back that lands first ends the removal: the force that follows finds none waiting.
/// (The other order, a force first, is `compute_is_not_given_back_while_a_force_waits`; one that
/// lands between the give-back's read and its write: the unit test of the handlers.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_give_back_that_lands_first_refuses_the_force() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    assert_eq!(
        set_roles(&e, "n1", json!(["compute"])).await.0,
        StatusCode::OK
    );
    refused(
        force(&e, "n1", json!({"role": "compute", "number": 1})).await,
        "FAILED_PRECONDITION",
        "no removal of compute number 1 waits on node n1",
    );
    e.store.shutdown().await.unwrap();
}

/// A force asked without a wait is due 60 minutes after its request, with the administrator's
/// fingerprint on the record and in the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_force_waits_60_minutes_from_its_request_by_default() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (s, v) = force(&e, "n1", json!({"role": "compute", "number": 1})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = record(&e, "n1").await.unwrap().1;
    let (asked, due) = (r.forced.unwrap(), r.force_at.unwrap());
    assert_eq!(due - asked, time::Duration::minutes(60));
    let admin = testing::admin().0.unwrap();
    assert_eq!(r.by, Some(admin.into()));
    assert_eq!(v["by"], json!(admin.to_string()));
    assert_eq!(v["state"], "forced");
    assert_eq!(v["node"], "n1");
    assert!(v["compute"]["force_at"].is_string(), "{v}");
    assert!(v["compute"].get("force_started").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// A wait outside 0 to 24 hours is refused, as a wait for a member role is; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wait_outside_0_to_24_hours_is_refused() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let before = record(&e, "n1").await.unwrap();
    refused(
        force(
            &e,
            "n1",
            json!({"role": "compute", "number": 1, "wait_seconds": 86_401}),
        )
        .await,
        "INVALID_ARGUMENT",
        "0 to 86400",
    );
    let (s, _) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": -1}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    refused(
        force(
            &e,
            "n1",
            json!({"role": "controller", "member": 3, "wait_seconds": 60}),
        )
        .await,
        "INVALID_ARGUMENT",
        "is for compute",
    );
    assert_eq!(record(&e, "n1").await.unwrap(), before);
    let (s, v) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 86_400}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 0}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = record(&e, "n1").await.unwrap().1;
    assert_eq!(r.forced, r.force_at, "0: due at once");
    e.store.shutdown().await.unwrap();
}

/// Until it started, a force is replaced by a new request (counted from it) and withdrawn; the
/// withdrawal of none, or of another number, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_force_can_be_changed_and_withdrawn() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (s, _) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 3_600}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let first = record(&e, "n1").await.unwrap().1;
    let (s, _) = force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 60}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let second = record(&e, "n1").await.unwrap().1;
    assert!(second.forced > first.forced);
    assert_eq!(
        second.force_at.unwrap() - second.forced.unwrap(),
        time::Duration::seconds(60)
    );
    refused(
        withdraw(&e, "n1", 2).await,
        "FAILED_PRECONDITION",
        "no removal of compute number 2 waits on node n1",
    );
    let (s, v) = withdraw(&e, "n1", 1).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    refused(
        withdraw(&e, "n1", 1).await,
        "FAILED_PRECONDITION",
        "no force of removal 1 of compute waits on node n1",
    );
    e.store.shutdown().await.unwrap();
}

/// A withdrawn force leaves a normal removal: open, with no force field, its number and request
/// time kept; shown as a removal that waits, with its time limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_force_leaves_a_normal_removal() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let opened = record(&e, "n1").await.unwrap().1;
    force(&e, "n1", json!({"role": "compute", "number": 1})).await;
    let (s, v) = withdraw(&e, "n1", 1).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(record(&e, "n1").await.unwrap().1, opened);
    assert_ne!(v["state"], "forced", "{v}");
    assert!(
        v["limit"].is_string() && v["compute"].get("force_at").is_none(),
        "{v}"
    );
    e.store.shutdown().await.unwrap();
}

/// Once the force has started nothing changes it: a new request, a withdrawal and a give-back
/// are refused, and the record stays as it is (owner's decision Q239 c).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_changes_a_force_that_has_started() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    force(
        &e,
        "n1",
        json!({"role": "compute", "number": 1, "wait_seconds": 0}),
    )
    .await;
    // The leader's start, as its round writes it.
    removal::change(&e.store, &n("n1"), Role::Compute, |l| {
        let l = l?;
        Some(Removal {
            force_started: l.force_at,
            ..l.clone()
        })
    })
    .await
    .unwrap();
    let before = record(&e, "n1").await.unwrap();
    refused(
        force(&e, "n1", json!({"role": "compute", "number": 1})).await,
        "FAILED_PRECONDITION",
        "has started: it cannot be changed",
    );
    refused(
        withdraw(&e, "n1", 1).await,
        "FAILED_PRECONDITION",
        "has started: it cannot be withdrawn",
    );
    refused(
        set_roles(&e, "n1", json!(["compute"])).await,
        "FAILED_PRECONDITION",
        "cannot be cancelled",
    );
    assert_eq!(record(&e, "n1").await.unwrap(), before);
    e.store.shutdown().await.unwrap();
}

/// A node with a removal of compute that is not over is not deleted; its removal named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_an_open_compute_removal_is_not_deleted() {
    let e = env().await;
    let record_v = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": []}, "status": {}});
    e.store
        .put(
            node_key("n1"),
            serde_json::to_vec(&record_v).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let open = removal::encode_removal(&Removal::open(1, OffsetDateTime::UNIX_EPOCH)).unwrap();
    e.store
        .put(removal_key("n1"), open, Precondition::Absent)
        .await
        .unwrap();
    refused(
        call(&e.app, "DELETE", "/v1/platform/nodes/n1", None).await,
        "FAILED_PRECONDITION",
        "a removal of compute that is not over",
    );
    assert!(e.store.get(&node_key("n1")).await.unwrap().is_some());
    assert!(record(&e, "n1").await.is_some());
    e.store.shutdown().await.unwrap();
}

/// A node is deleted with its removal record (one that ended), in one write: its decommission,
/// then one write that deletes its record and its removal record together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_deletion_removes_the_removal_record_in_the_same_write() {
    let e = env().await;
    let record_v = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": []}, "status": {}});
    e.store
        .put(
            node_key("n1"),
            serde_json::to_vec(&record_v).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let done = Removal {
        ended: Some((OffsetDateTime::UNIX_EPOCH, End::Done)),
        ..Removal::open(1, OffsetDateTime::UNIX_EPOCH)
    };
    removal::change(&e.store, &n("n1"), Role::Compute, |_| {
        Some(Removal::open(1, OffsetDateTime::UNIX_EPOCH))
    })
    .await
    .unwrap();
    removal::change(&e.store, &n("n1"), Role::Compute, |_| Some(done.clone()))
        .await
        .unwrap();
    let (_, writes) = e.store.op_counts();
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        e.store.op_counts().1 - writes,
        2,
        "its decommission, then one write"
    );
    assert!(e.store.get(&node_key("n1")).await.unwrap().is_none());
    assert!(record(&e, "n1").await.is_none(), "deleted with its node");
    e.store.shutdown().await.unwrap();
}

/// The list of removals shows that of compute, with its number and the instances that hold the
/// node; once ended, in the list of those that ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_of_removals_shows_that_of_compute() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    assert_eq!(set_roles(&e, "n1", json!([])).await.0, StatusCode::OK);
    let (s, v) = call(&e.app, "GET", "/v1/platform/roleRemovals", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = &v["removals"][0];
    assert_eq!(
        (&r["node"], &r["role"]),
        (&json!("n1"), &json!("compute")),
        "{v}"
    );
    assert_eq!(r["compute"]["holders"][0]["instance"], "acme/web/vm");
    let (_, v) = call(&e.app, "GET", "/v1/platform/roleRemovals?state=ended", None).await;
    assert_eq!(v["removals"], json!([]));
    e.store.shutdown().await.unwrap();
}
/// A node that holds `compute` while a removal of it is still open (a role given back past the
/// API's cancel, a restore) has nothing to force: the force is refused and nothing is written;
/// the leader's round cancels that removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_force_on_a_node_that_holds_compute_is_refused() {
    let e = env().await;
    node_with_an_instance(&e, "n1").await;
    let open = removal::encode_removal(&Removal::open(1, OffsetDateTime::UNIX_EPOCH)).unwrap();
    e.store
        .put(removal_key("n1"), open, Precondition::Absent)
        .await
        .unwrap();
    let before = record(&e, "n1").await;
    refused(
        force(&e, "n1", json!({"role": "compute", "number": 1})).await,
        "FAILED_PRECONDITION",
        "node n1 holds compute",
    );
    assert_eq!(record(&e, "n1").await, before);
    e.store.shutdown().await.unwrap();
}

/// #167: `compute` taken away from a node that is still `joining` (joined, never registered) opens
/// no removal: nothing can have been placed on it (the scheduler wants `active`, a `joining` node
/// gets no volume key), so the role just goes, and the node can be deleted at once. The same node,
/// once `active`, opens one as any node does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_taken_from_a_joining_node_opens_no_removal() {
    let e = env().await;
    let record_v = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": []}, "status": {"phase": "joining"}});
    e.store
        .put(
            node_key("n1"),
            serde_json::to_vec(&record_v).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, v) = set_roles(&e, "n1", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_roles(&e, "n1", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(record(&e, "n1").await, None, "a removal was opened");
    assert!(
        v["status"]["role_removals"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{v}"
    );
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(e.store.get(&node_key("n1")).await.unwrap().is_none());

    // Once `active`, the same change opens a removal.
    let mut active = record_v.clone();
    active["status"]["phase"] = json!("active");
    e.store
        .put(
            node_key("n1"),
            serde_json::to_vec(&active).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, v) = set_roles(&e, "n1", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_roles(&e, "n1", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(record(&e, "n1").await.map(|(_, r)| r.number), Some(1));
    e.store.shutdown().await.unwrap();
}

/// The unique id of test node `node`: its record holds it, and what is placed on it copies it
/// (#181).
fn uid_of(node: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_bytes())
}

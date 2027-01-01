//! `status.scheduler` as the API shows it (#157 PR B2, owner's decisions Q343 b, Q358 b, Q360 a,
//! Q361 a): the scheduler of the controller that leads, as it says of itself, only on that
//! controller's own node and only in its answers; filled at each read from memory, never stored,
//! never taken from input; and the `controller` role's health `error` while it is paused because
//! the store answers it nothing in time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_apiserver::{AppState, testing};
use torngat_seam::SchedulerSays;
use torngat_seam::testing::SaidScheduler;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

struct Env {
    app: Router,
    store: Store,
    /// What the scheduler of the controller serving `app` says.
    told: SaidScheduler,
    _dir: TempDir,
}

/// The API of the controller that runs on node `own` (none: it names no node).
async fn env(own: Option<&str>) -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let says = SchedulerSays::default();
    let told = SaidScheduler::on(&says);
    let seam = torngat_seam::Seam::serving(store.clone(), own.map(name));
    let state = AppState {
        seam: seam.with_scheduler_says(says),
        ..testing::state(&store, dir.path())
    };
    Env {
        app: testing::both_sides(state),
        store,
        told,
        _dir: dir,
    }
}

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn node_key(n: &str) -> Key {
    Key::new("platform", ["nodes", n]).unwrap()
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

/// Node `n` with `roles`, as the controller stores it.
async fn node(e: &Env, n: &str, roles: Value) {
    let record = json!({"metadata": {"name": n, "scope": {"kind": "platform"}, "uid": uuid::Uuid::now_v7()},
        "spec": {"roles": roles},
        "status": {"phase": "active"}});
    e.store
        .put(
            node_key(n),
            serde_json::to_vec(&record).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

fn paused(reason: &str) -> SchedulerStatus {
    SchedulerStatus {
        state: SchedulerRunState::Paused,
        reason: Some(reason.into()),
        since: Some(time::OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap()),
    }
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

/// The stored record of node `n`.
async fn stored(e: &Env, n: &str) -> Value {
    serde_json::from_slice(&e.store.get(&node_key(n)).await.unwrap().unwrap().value).unwrap()
}

/// The leader's node shows its scheduler paused, with the reason and the time it said, in a read
/// and a list (an update's answer: below); the `controller` role is `error` for `store_unanswered`, as it
/// was for `waiting_for_nodes` before (Q358 b: that one leaves the role as it is).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leaders_node_shows_a_paused_scheduler() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["controller"])).await;
    e.told.set(Some(paused("store_unanswered")));
    let want = json!({"state": "paused", "reason": "store_unanswered",
                      "since": "2026-12-14T10:00:00Z"});
    let (s, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["scheduler"], want, "{v}");
    let health = entry(&v, "controller")["health"].clone();
    assert_eq!(
        (&health["state"], &health["reason"], &health["since"]),
        (
            &json!("error"),
            &json!("store_unanswered"),
            &json!("2026-12-14T10:00:00Z")
        ),
        "{v}"
    );
    let (_, list) = call(&e.app, "GET", "/v1/platform/nodes", None).await;
    assert_eq!(list["items"][0]["status"]["scheduler"], want, "{list}");
    // Waiting for the nodes of a new lead: shown, the role as its member record says.
    e.told.set(Some(paused("waiting_for_nodes")));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert_eq!(
        v["status"]["scheduler"]["reason"], "waiting_for_nodes",
        "{v}"
    );
    assert_ne!(entry(&v, "controller")["health"]["state"], "error", "{v}");
    e.store.shutdown().await.unwrap();
}

/// Q360 a: while it places, the leader's node shows `{"state": "placing"}` and nothing more, so
/// that an absent field means one thing: not the leader's answer about its own node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leaders_node_shows_placing() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["controller"])).await;
    e.told.set(Some(SchedulerStatus {
        state: SchedulerRunState::Placing,
        reason: None,
        since: None,
    }));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert_eq!(v["status"]["scheduler"], json!({"state": "placing"}), "{v}");
    assert_ne!(entry(&v, "controller")["health"]["state"], "error", "{v}");
    e.store.shutdown().await.unwrap();
}

/// No other node shows it, and no controller whose scheduler does not lead (its handle empty),
/// nor an API that names no node of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_other_node_and_no_other_controller_shows_it() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["controller"])).await;
    node(&e, "m2", json!(["controller"])).await;
    e.told.set(Some(paused("store_unanswered")));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m2", None).await;
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    assert_ne!(entry(&v, "controller")["health"]["state"], "error", "{v}");
    let (_, list) = call(&e.app, "GET", "/v1/platform/nodes", None).await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for item in items {
        let shows = item["status"].get("scheduler").is_some();
        assert_eq!(shows, item["metadata"]["name"] == "m1", "{item}");
    }
    // A controller that does not lead: nothing told.
    e.told.set(None);
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
    // An API that names no node of its own.
    let e = env(None).await;
    node(&e, "m1", json!(["controller"])).await;
    e.told.set(Some(paused("store_unanswered")));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// #571 AS-3: display only. A controller program that does not answer for its scheduler (here one
/// that knows of none) takes nothing else away: its node is shown without the field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_shown_without_an_answer_about_the_scheduler() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let seam = torngat_seam::Seam::serving(store.clone(), Some(name("m1"))).for_operators();
    let asked = seam.scheduler_state().await;
    assert!(
        matches!(asked, Err(torngat_seam::OpError::Unimplemented(_))),
        "{asked:?}"
    );
    let e = Env {
        app: testing::both_sides(AppState {
            seam,
            ..testing::state(&store, dir.path())
        }),
        store,
        told: SaidScheduler::on(&SchedulerSays::default()),
        _dir: dir,
    };
    node(&e, "m1", json!(["controller"])).await;
    let (s, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["metadata"]["name"], "m1");
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    let (s, list) = call(&e.app, "GET", "/v1/platform/nodes", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    e.store.shutdown().await.unwrap();
}

/// A node update whose body carries `status.scheduler` is refused (an update takes no status), and
/// the field is not stored; the answer to one without it shows the leader's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_drops_a_scheduler_status_a_client_sends() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["compute"])).await;
    let (_, cur) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert!(cur["status"].get("scheduler").is_none(), "{cur}");
    let fake = json!({"scheduler": {"state": "paused", "reason": "store_unanswered",
                                    "since": "2000-01-01T00:00:00Z"}});
    let body = json!({"etag": cur["metadata"]["etag"], "spec": cur["spec"], "status": fake});
    let (s, v) = call(&e.app, "PATCH", "/v1/platform/nodes/m1", Some(body)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let body = json!({"etag": cur["metadata"]["etag"], "spec": cur["spec"]});
    let (s, v) = call(&e.app, "PATCH", "/v1/platform/nodes/m1", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    assert!(stored(&e, "m1").await["status"].get("scheduler").is_none());
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert!(v["status"].get("scheduler").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// The leader's node shows the field whether or not its record holds the `controller` role (the
/// role's health needs the role; the field does not), in a read and in an update's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_the_controller_role_still_shows_the_field() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["compute"])).await;
    e.told.set(Some(paused("store_unanswered")));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    assert_eq!(v["status"]["scheduler"]["state"], "paused", "{v}");
    assert_eq!(entry(&v, "controller"), Value::Null, "{v}");
    let body = json!({"etag": v["metadata"]["etag"], "spec": v["spec"]});
    let (s, up) = call(&e.app, "PATCH", "/v1/platform/nodes/m1", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{up}");
    assert_eq!(
        up["status"]["scheduler"]["reason"], "store_unanswered",
        "{up}"
    );
    e.store.shutdown().await.unwrap();
}

/// #157 PR B2: never stored. While the leader's scheduler is paused, a node update writes the
/// record without it (its answer shows it); the stored record never holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduler_status_is_never_stored_by_an_update() {
    let e = env(Some("m1")).await;
    node(&e, "m1", json!(["compute"])).await;
    e.told.set(Some(paused("store_unanswered")));
    let (_, cur) = call(&e.app, "GET", "/v1/platform/nodes/m1", None).await;
    let mut spec = cur["spec"].clone();
    spec["roles"] = json!(["compute", "storage"]);
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let (s, v) = call(&e.app, "PATCH", "/v1/platform/nodes/m1", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["scheduler"]["state"], "paused", "{v}");
    let stored = stored(&e, "m1").await;
    assert_eq!(stored["spec"]["roles"], json!(["compute", "storage"]));
    assert!(stored["status"].get("scheduler").is_none(), "{stored}");
    e.store.shutdown().await.unwrap();
}

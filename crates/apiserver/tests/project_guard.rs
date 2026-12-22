//! What is made in a project is made in the project the request saw, which exists and is not being
//! deleted (#555), through the API and against a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_apiserver::{router, testing};
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

const WEB: &str = "/v1/orgs/acme/projects/web";
/// The instance that [`creates`] makes.
const VM: &str = "/v1/orgs/acme/projects/web/instances/new";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

impl Env {
    /// The platform's volume type `fast`, and no organization or project.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        let app = router(testing::state(&store, dir.path()));
        let e = Self {
            app,
            store,
            _dir: dir,
        };
        let fast = json!({
            "metadata": {"name": "fast", "scope": {"kind": "platform"}, "uid": Uuid::now_v7()},
            "spec": {"pools": []},
        });
        e.put("platform", &["volumetypes", "fast"], &fast).await;
        e
    }

    /// [`Env::new`], with the project `acme/web`.
    async fn with_project() -> Self {
        let e = Self::new().await;
        testing::write_project(&e.store, "acme", "web").await;
        e
    }

    async fn web_uid(&self) -> Uuid {
        let (s, v) = self.call("GET", WEB, None).await;
        assert_eq!(s, 200, "{v}");
        v["metadata"]["uid"].as_str().unwrap().parse().unwrap()
    }

    /// The uid in the state key of `acme/web`.
    async fn state_uid(&self) -> Uuid {
        let v = self.store.get(&web_state()).await.unwrap().unwrap();
        StateKey::decode(TenancyKind::Project, &v.value)
            .unwrap()
            .uid
    }

    async fn put_state(&self, value: Vec<u8>) {
        let put = self.store.put(web_state(), value, Precondition::None);
        put.await.unwrap();
    }

    /// Makes `acme/web` the project of `uid`, `deleting` or active, or no project; its record stays
    /// as it is (no create reads it).
    async fn set_state(&self, uid: Option<Uuid>, deleting: bool) {
        let Some(uid) = uid else {
            return self.remove(web_state().as_str()).await;
        };
        let state = if deleting {
            State::Deleting(time::OffsetDateTime::now_utc())
        } else {
            State::Active
        };
        self.put_state(StateKey { uid, state }.encode().unwrap())
            .await;
    }

    async fn remove(&self, key: &str) {
        let (keyspace, segs) = key.split_once('/').unwrap();
        let key = Key::new(keyspace, segs.split('/')).unwrap();
        let removed = self.store.delete(key, Precondition::None);
        removed.await.unwrap();
    }

    /// The one request record under `ops/<segment>`.
    async fn record(&self, segment: &str) -> (String, u64, Value) {
        let mut all = self.stored().await;
        all.retain(|(k, ..)| k.starts_with(&format!("ops/{segment}/")));
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    /// Creates [`VM`]; the create's operation.
    async fn create_instance(&self) -> Value {
        let (uri, body) = creates().swap_remove(0);
        let (s, op) = self.call("POST", &uri, Some(body)).await;
        assert_eq!(s, 200, "{op}");
        op
    }

    /// Puts [`VM`] on a node, as the scheduler does.
    async fn place(&self) {
        let segs = ["orgs", "acme", "projects", "web", "instances", "new"];
        let key = Key::new("compute", segs).unwrap();
        let v = self.store.get(&key).await.unwrap().unwrap();
        let mut vm: Value = serde_json::from_slice(&v.value).unwrap();
        vm["status"]["node"] = json!("n1");
        vm["status"]["node_uid"] = json!(Uuid::now_v7());
        self.put("compute", &segs, &vm).await;
    }

    async fn put(&self, keyspace: &str, segs: &[&str], value: &Value) {
        let key = Key::new(keyspace, segs.iter().copied()).unwrap();
        let value = value.to_string().into_bytes();
        let put = self.store.put(key, value, Precondition::None);
        put.await.unwrap();
    }

    /// The status code and the body of the answer.
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Every key of the resources, operations and request records, with its revision and value.
    async fn stored(&self) -> Vec<(String, u64, Value)> {
        let mut all = Vec::new();
        for keyspace in ["compute", "storage", "images", "network", "ops"] {
            let whole = Prefix::new(keyspace, []).unwrap();
            for (k, v) in self.store.list(&whole, None, 1000).await.unwrap() {
                let value = serde_json::from_slice(&v.value).unwrap();
                all.push((k.as_str().to_owned(), v.revision, value));
            }
        }
        all
    }
}

/// The state key of the project `acme/web`.
fn web_state() -> Key {
    Key::new("tenancy", ["state", "orgs", "acme", "projects", "web"]).unwrap()
}

/// The address of the operation `op`.
fn operation(op: &Value) -> String {
    format!("/v1/operations/{}", op["id"].as_str().unwrap())
}

/// Every create in a project: its address, without a request id, and its body. Those that take a
/// request id come first.
fn creates() -> Vec<(String, Value)> {
    let source = json!({"url": "https://cloud.example/a.raw",
                        "checksum": {"sha256": "0".repeat(64)}});
    [
        (
            "instances?instance_id=",
            json!({"vcpus": 1, "memory_mib": 512}),
        ),
        (
            "volumes?volume_id=",
            json!({"volume_type": "fast", "size_gib": 1}),
        ),
        (
            "images?image_id=",
            json!({"source": source, "volume_type": "fast"}),
        ),
        (
            "networks?network_id=",
            json!({"private": {"cidr": "10.0.0.0/24"}}),
        ),
    ]
    .map(|(uri, spec)| (format!("{WEB}/{uri}new"), json!({"spec": spec})))
    .into()
}

/// How many of [`creates`] take a request id.
const WITH_REQUEST_ID: usize = 2;

/// A create in a project that does not exist is refused, whatever is made, and leaves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_in_a_missing_project_is_refused() {
    let e = Env::new().await;
    let mut wrong = Vec::new();
    for (uri, body) in creates() {
        let (s, v) = e.call("POST", &uri, Some(body)).await;
        if (s, v["error"]["message"].as_str()) != (404, Some("orgs/acme/projects/web not found")) {
            wrong.push(format!("{uri}: {s} {v}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
    assert_eq!(e.stored().await, []);
    e.store.shutdown().await.unwrap();
}

/// The same with a request id: it is not claimed either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_id_is_not_claimed_in_a_missing_project() {
    let e = Env::new().await;
    for (uri, body) in &creates()[..WITH_REQUEST_ID] {
        let uri = format!("{uri}&request_id={}", Uuid::now_v7());
        let (s, v) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!((s, e.stored().await), (404, vec![]), "{uri}: {v}");
    }
    e.store.shutdown().await.unwrap();
}
/// A create in a project that is being deleted is refused, whatever is made, also the one sent
/// again with the request id of a create made before; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_in_a_project_being_deleted_is_refused() {
    let e = Env::with_project().await;
    let id = Uuid::now_v7();
    for (uri, body) in &creates()[..WITH_REQUEST_ID] {
        let uri = format!("{uri}&request_id={id}").replace("=new", "=before");
        let (s, v) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!(s, 200, "{uri}: {v}");
    }
    let before = e.stored().await;
    e.set_state(Some(e.web_uid().await), true).await;
    let mut sent = creates();
    for (uri, body) in &creates()[..WITH_REQUEST_ID] {
        let again = format!("{uri}&request_id={id}").replace("=new", "=before");
        sent.push((again, body.clone()));
        let new = format!("{uri}&request_id={}", Uuid::now_v7());
        sent.push((new, body.clone()));
    }
    for (uri, body) in sent {
        let (s, v) = e.call("POST", &uri, Some(body)).await;
        assert_eq!(s, 400, "{uri}: {v}");
        let want = json!({"code": 400, "status": "FAILED_PRECONDITION",
            "message": "orgs/acme/projects/web is being deleted"});
        assert_eq!(v["error"], want, "{uri}");
    }
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A create that made nothing, its name being taken, leaves no record of its request id: the id
/// sent for another name then makes that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_create_claims_no_request_id() {
    let e = Env::with_project().await;
    for (uri, body) in &creates()[..WITH_REQUEST_ID] {
        let (s, v) = e.call("POST", uri, Some(body.clone())).await;
        assert_eq!(s, 200, "{uri}: {v}");
        let before = e.stored().await;
        let with_id = format!("{uri}&request_id={}", Uuid::now_v7());
        let (s, v) = e.call("POST", &with_id, Some(body.clone())).await;
        assert_eq!(
            (s, &v["error"]["status"]),
            (409, &json!("ALREADY_EXISTS")),
            "{v}"
        );
        assert_eq!(e.stored().await, before, "{uri}");
        let other = with_id.replace("=new", "=other");
        let (s, v) = e.call("POST", &other, Some(body.clone())).await;
        assert_eq!(s, 200, "{uri}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// What a create with a request id makes, and the record of the id, are written at one revision:
/// no cut leaves one without the other. The record names the project by its uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_and_its_request_record_are_one_write() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let kinds = [("requests", "compute"), ("volumerequests", "storage")];
    for ((uri, body), (record, keyspace)) in creates().into_iter().zip(kinds) {
        let id = Uuid::now_v7();
        let segs = [record, "orgs", "acme", "projects", "web", &id.to_string()];
        let key = Key::new("ops", segs).unwrap();
        // Held once the create's first write to the record is done.
        let (reached, release) = e.store.pause_after_next_put(key.clone());
        let with_id = format!("{uri}&request_id={id}");
        let made = e.call("POST", &with_id, Some(body));
        let while_held = async {
            reached.await.unwrap();
            let stored = e.stored().await;
            release.send(()).unwrap();
            stored
        };
        let ((s, v), stored) = tokio::join!(made, while_held);
        assert_eq!(s, 200, "{uri}: {v}");
        let one = |starts: &str| {
            let mut found = stored.iter().filter(|(k, ..)| k.starts_with(starts));
            let (_, revision, value) = found.next().unwrap_or_else(|| panic!("no {starts}"));
            (*revision, value.clone())
        };
        let (at, claim) = one(key.as_str());
        assert_eq!(claim["project_uid"], json!(uid), "{claim}");
        assert_eq!(one(keyspace).0, at, "{uri}");
        if keyspace == "compute" {
            assert_eq!(one("ops/operations/").0, at, "{uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The record of a request id used in an earlier project of the name (or by a version that recorded
/// neither the project nor a format version) says nothing in the project there is now: the create is made, and the
/// record is then its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_record_of_an_earlier_project_is_not_replayed() {
    let e = Env::with_project().await;
    let id = Uuid::now_v7();
    for (without_uid, record) in [(false, "requests"), (true, "requests")]
        .into_iter()
        .chain([(false, "volumerequests"), (true, "volumerequests")])
    {
        let (uri, body) = &creates()[usize::from(record != "requests")];
        let uri = format!("{uri}&request_id={id}");
        let (s, first) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!(s, 200, "{uri}: {first}");
        let (s, again) = e.call("POST", &uri, Some(body.clone())).await;
        let what = |v: &Value| [v["id"].clone(), v["metadata"]["uid"].clone()];
        assert_eq!((s, what(&again)), (200, what(&first)), "{uri}");

        // What it made is deleted, and the project with it; another one gets the name.
        for (key, ..) in e.stored().await {
            if !key.contains("requests/") {
                e.remove(&key).await;
            }
        }
        if without_uid {
            let (key, _, mut old) = e.record(record).await;
            for field in ["project_uid", "v"] {
                old.as_object_mut().unwrap().remove(field).unwrap();
            }
            let (keyspace, segs) = key.split_once('/').unwrap();
            let segs: Vec<_> = segs.split('/').collect();
            e.put(keyspace, &segs, &old).await;
        } else {
            e.set_state(Some(Uuid::now_v7()), false).await;
        }

        let (s, new) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!(s, 200, "{uri}, without: {without_uid}: {new}");
        assert_ne!(what(&new), what(&first), "{uri}");
        let (s, again) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!((s, what(&again)), (200, what(&new)), "{uri}");
        assert_eq!(
            e.record(record).await.2["project_uid"],
            json!(e.state_uid().await)
        );
        for (key, ..) in e.stored().await {
            e.remove(&key).await;
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The request id of an instance's create sent again with anything else asked, its spec, its labels
/// or its user data, is refused, and makes nothing. What was asked is what counts, not the instance
/// as it is now. The record does not keep the user data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_s_request_id_with_another_body_is_refused() {
    let e = Env::with_project().await;
    let uri = format!("{}&request_id={}", creates()[0].0, Uuid::now_v7());
    let body = json!({"spec": {"vcpus": 1, "memory_mib": 512, "user_data": "#cloud-config of one"},
        "labels": {"env": "dev"}});
    let (s, first) = e.call("POST", &uri, Some(body.clone())).await;
    assert_eq!(s, 200, "{first}");
    let record = e.record("requests").await.2.to_string();
    assert!(!record.contains("cloud-config"), "{record}");
    let changed = json!({"labels": {"env": "prod"}});
    let (s, v) = e.call("PATCH", VM, Some(changed)).await;
    assert_eq!(s, 200, "{v}");

    let before = e.stored().await;
    let with = |pointer: &str, value: Value| {
        let mut other = body.clone();
        *other.pointer_mut(pointer).unwrap() = value;
        other
    };
    for other in [
        with("/spec/vcpus", json!(2)),
        with("/spec/user_data", json!("#cloud-config of two")),
        with("/spec/user_data", Value::Null),
        with("/labels", json!({"env": "prod"})),
    ] {
        let (s, v) = e.call("POST", &uri, Some(other.clone())).await;
        let want = "request_id was already used for a different request";
        assert_eq!((s, &v["error"]["message"]), (400, &json!(want)), "{other}");
    }
    let (s, again) = e.call("POST", &uri, Some(body)).await;
    assert_eq!((s, &again["id"]), (200, &first["id"]), "{again}");
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A record that does not decode is not taken for an id that was not used: the create is refused,
/// and makes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_request_record_is_not_an_unused_id() {
    let e = Env::with_project().await;
    let id = Uuid::now_v7().to_string();
    for record in ["requests", "volumerequests"] {
        let segs = [record, "orgs", "acme", "projects", "web", &id];
        e.put("ops", &segs, &json!({"target": 7})).await;
    }
    let before = e.stored().await;
    for (uri, body) in &creates()[..WITH_REQUEST_ID] {
        let uri = format!("{uri}&request_id={id}");
        let (s, v) = e.call("POST", &uri, Some(body.clone())).await;
        assert_eq!(s, 500, "{uri}: {v}");
    }
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// The operation of a create names its project by its uid, and still does once a delete of the
/// instance has cancelled it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_operation_keeps_its_project_s_uid() {
    let e = Env::with_project().await;
    let uid = json!(e.web_uid().await);
    let create = e.create_instance().await;
    assert_eq!(create["project_uid"], uid, "{create}");
    let (s, v) = e.call("DELETE", VM, None).await;
    assert_eq!(s, 200, "{v}");
    let (_, now) = e.call("GET", &operation(&create), None).await;
    assert_eq!(now["error"]["code"], "CANCELLED", "{now}");
    assert_eq!(now["project_uid"], uid, "{now}");
    e.store.shutdown().await.unwrap();
}

/// The operation of a delete, answered and stored, names its project by its uid, of an instance on
/// a node and of one on none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_s_operation_carries_its_project_s_uid() {
    let e = Env::with_project().await;
    let uid = json!(e.web_uid().await);
    for placed in [false, true] {
        e.create_instance().await;
        if placed {
            e.place().await;
        }
        let (s, op) = e.call("DELETE", VM, None).await;
        assert_eq!((s, &op["project_uid"]), (200, &uid), "{op}");
        assert_eq!(op["done"], !placed, "{op}");
        let (_, stored) = e.call("GET", &operation(&op), None).await;
        assert_eq!(stored, op);
    }
    e.store.shutdown().await.unwrap();
}

/// A delete reads its project after its instance: the uid it records is of the project that holds
/// the instance it deletes, not of an earlier one of that name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_reads_its_project_after_its_instance() {
    let e = Env::with_project().await;
    e.create_instance().await;
    let segs = ["orgs", "acme", "projects", "web", "instances", "new"];
    let (reached, release) = e.store.pause_next_get(Key::new("compute", segs).unwrap());
    let new = Uuid::now_v7();
    let made_again = async {
        reached.await.unwrap();
        e.set_state(Some(new), false).await;
        release.send(()).unwrap();
    };
    let ((s, op), ()) = tokio::join!(e.call("DELETE", VM, None), made_again);
    assert_eq!((s, &op["project_uid"]), (200, &json!(new)), "{op}");
    e.store.shutdown().await.unwrap();
}

/// An instance is deleted in a project that is being deleted, which could not become empty
/// otherwise, and in one that is not there (an instance from before projects were objects): only
/// then its operation has no project uid. Not where the project's state cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_is_deleted_in_a_project_being_deleted_or_missing() {
    for placed in [false, true] {
        let e = Env::with_project().await;
        let uid = e.web_uid().await;
        for (state, want) in [(Some(uid), json!(uid)), (None, Value::Null)] {
            e.set_state(Some(uid), false).await;
            e.create_instance().await;
            if placed {
                e.place().await;
            }
            e.put_state(b"{\"v\": 2}".to_vec()).await;
            let before = e.stored().await;
            let (s, v) = e.call("DELETE", VM, None).await;
            assert_eq!((s, e.stored().await), (503, before), "{v}");

            e.set_state(state, true).await;
            let (s, op) = e.call("DELETE", VM, None).await;
            assert_eq!((s, &op["project_uid"]), (200, &want), "{op}");
            let (s, vm) = e.call("GET", VM, None).await;
            assert_eq!(s, if placed { 200 } else { 404 }, "{vm}");
            for (key, ..) in e.stored().await {
                e.remove(&key).await;
            }
        }
        e.store.shutdown().await.unwrap();
    }
}

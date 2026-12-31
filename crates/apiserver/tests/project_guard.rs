//! What is made in a project is made in the project the request saw, which exists and is not being
//! deleted, and a project or an organization is deleted only when nothing is in it, and leaves
//! nothing (#555): through the API and against a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_apiserver::testing;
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
        let app = testing::both_sides(testing::state(&store, dir.path()));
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
    format!("/v1/{}", op["name"].as_str().unwrap())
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
const WITH_REQUEST_ID: usize = 3;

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
    let kinds = [
        ("requests", "compute"),
        ("volumerequests", "storage"),
        ("imagerequests", "images"),
    ];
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
        // The create of a volume has no operation.
        if keyspace != "storage" {
            let id = claim["operation"].as_str().unwrap();
            let own = format!("ops/operations/orgs/acme/projects/web/{id}");
            assert_eq!(one(&own).0, at, "{uri}");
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
        .chain([(false, "imagerequests"), (true, "imagerequests")])
    {
        let records = ["requests", "volumerequests", "imagerequests"];
        let of = records.iter().position(|r| *r == record).unwrap();
        let (uri, body) = &creates()[of];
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
    for record in ["requests", "volumerequests", "imagerequests"] {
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

/// A delete reads its project after its instance, and deletes nothing when that is not the project
/// it was let in for: the uid it records is of the project that holds the instance it deletes, never
/// of another one of that name.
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
    let ((s, v), ()) = tokio::join!(e.call("DELETE", VM, None), made_again);
    assert_eq!((s, &v["error"]["status"]), (409, &json!("ABORTED")), "{v}");
    let why = v["error"]["message"].as_str().unwrap();
    assert!(why.contains("read it again"), "{v}");
    let (s, vm) = e.call("GET", VM, None).await;
    assert_eq!(
        (s, &vm["metadata"]["delete_time"]),
        (200, &Value::Null),
        "{vm}"
    );
    // Sent again, it is about the project there is.
    let (s, op) = e.call("DELETE", VM, None).await;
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
// ---------- deletes ----------

const ORG: &str = "/v1/platform/organizations/acme";
const NEW_ORG: &str = "/v1/platform/organizations?organization_id=acme";
const NEW_WEB: &str = "/v1/orgs/acme/projects?project_id=web";

impl Env {
    /// The code and the message of the answer (`""` when it is not a refusal).
    async fn answer(&self, method: &str, uri: &str) -> (u16, String) {
        let body = (method == "POST").then(|| json!({"spec": {}}));
        let (s, v) = self.call(method, uri, body).await;
        let message = v["error"]["message"].as_str().unwrap_or_default();
        (s, message.to_owned())
    }

    async fn ok(&self, method: &str, uri: &str) {
        assert_eq!(self.answer(method, uri).await.0, 200, "{method} {uri}");
    }

    /// Makes every object of [`creates`], those that take one with the request id `id`.
    async fn fill(&self, id: Uuid) {
        for (i, (uri, body)) in creates().into_iter().enumerate() {
            let uri = match i {
                ..WITH_REQUEST_ID => format!("{uri}&request_id={id}"),
                _ => uri,
            };
            let (s, v) = self.call("POST", &uri, Some(body)).await;
            assert_eq!(s, 200, "{uri}: {v}");
        }
    }

    /// Deletes every object that [`Env::fill`] made; the project is then empty.
    async fn empty(&self) {
        for (uri, _) in creates() {
            self.ok("DELETE", &one(&uri)).await;
        }
    }

    /// Every key of the store that names `acme/web`, but the project's own record and state key.
    async fn of_web(&self) -> Vec<String> {
        let mut found = Vec::new();
        for keyspace in [
            "compute", "storage", "images", "network", "iam", "ops", "tenancy", "platform", "keys",
        ] {
            let whole = Prefix::new(keyspace, []).unwrap();
            for (k, _) in self.store.list(&whole, None, 10_000).await.unwrap() {
                let key = k.as_str();
                let own = key == "tenancy/orgs/acme/projects/web" || k == web_state();
                if key.contains("orgs/acme/projects/web") && !own {
                    found.push(key.to_owned());
                }
            }
        }
        found
    }

    /// Makes [`VM`] and takes its record out of the store: what [`Env::put_vm`] puts back in a
    /// project being deleted, where no create of the API lands.
    async fn set_aside_instance(&self) -> Value {
        self.create_instance().await;
        let vm = self.store.get(&vm_key()).await.unwrap().unwrap();
        self.remove(vm_key().as_str()).await;
        serde_json::from_slice(&vm.value).unwrap()
    }

    async fn put_vm(&self, vm: &Value) {
        let value = vm.to_string().into_bytes();
        let put = self.store.put(vm_key(), value, Precondition::None);
        put.await.unwrap();
    }

    /// All that the store holds of organizations and projects, as text.
    async fn tenancy_text(&self) -> String {
        let all = Prefix::new("tenancy", []).unwrap();
        let rows = self.store.list(&all, None, 1000).await.unwrap();
        let text = |(_, v): &(Key, torngat_store::Versioned)| {
            String::from_utf8_lossy(&v.value).into_owned()
        };
        rows.iter().map(text).collect()
    }

    /// Ends the project as its delete does and stops before it clears anything.
    async fn end_uncleared(&self) {
        self.remove("tenancy/orgs/acme/projects/web").await;
        self.remove(web_state().as_str()).await;
    }

    /// `n` ended operations of `acme/web`, as a deleted project left them.
    async fn leave_operations(&self, n: usize) {
        // Which do not decode: they go like the others.
        let any = Precondition::None;
        let puts = (0..n).map(|i| {
            let key = web_op(&format!("old-{i:05}"));
            self.store.put(key, b"{".to_vec(), any)
        });
        for put in futures_util::future::join_all(puts).await {
            put.unwrap();
        }
    }

    /// `n` role bindings on `acme/web`, which do not decode: they go like the others.
    async fn leave_bindings(&self, n: usize) {
        let puts = (0..n).map(|i| {
            let key = web_binding(&format!("{i:05}"));
            self.store.put(key, b"[".to_vec(), Precondition::None)
        });
        for put in futures_util::future::join_all(puts).await {
            put.unwrap();
        }
    }
}

fn web_binding(id: &str) -> Key {
    Key::new("iam", ["orgs", "acme", "projects", "web", "bindings", id]).unwrap()
}

fn web_op(id: &str) -> Key {
    Key::new("ops", ["operations", "orgs", "acme", "projects", "web", id]).unwrap()
}

fn vm_key() -> Key {
    let segs = ["orgs", "acme", "projects", "web", "instances", "new"];
    Key::new("compute", segs).unwrap()
}

fn web_record() -> Key {
    Key::new("tenancy", ["orgs", "acme", "projects", "web"]).unwrap()
}

/// The address of the object that the create `uri` makes.
fn one(uri: &str) -> String {
    format!("{}/new", uri.split('?').next().unwrap())
}

/// The etag as it goes in an address.
fn quoted(etag: &Value) -> String {
    etag.as_str().unwrap().replace('"', "%22")
}

/// The address of the project's delete, for the project of `uid`.
fn delete_of(uid: Uuid) -> String {
    format!("{WEB}?uid={uid}")
}

/// Every collection of a project, from the route table, keeps it from being deleted while it holds
/// one object, and the refusal names it; the object and the request records stay, and the project
/// is active again. A collection added without a body in [`creates`] fails here. Only the role
/// bindings and the tags on it do not hold it back: they go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_project_collection_blocks_its_project_s_delete() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let table = torngat_apiserver::routes::table();
    let mut collections = 0;
    for r in table.routes() {
        let below = r.path.strip_prefix("/v1/orgs/{org}/projects/{project}/");
        let Some(collection) = below.filter(|c| {
            r.verb == torngat_apiserver::routes::Verb::Post && !c.contains(['/', '{', ':'])
        }) else {
            continue;
        };
        if matches!(collection, "roleBindings" | "tagBindings") {
            continue;
        }
        collections += 1;
        let start = format!("{WEB}/{collection}?");
        let (uri, body) = creates()
            .into_iter()
            .find(|(uri, _)| uri.starts_with(&start))
            .unwrap_or_else(|| panic!("no body in `creates` for {collection}"));
        let (s, v) = e.call("POST", &uri, Some(body)).await;
        assert_eq!(s, 200, "{uri}: {v}");
        let before = e.stored().await;
        let want = format!(
            "orgs/acme/projects/web is not empty, delete what is in it first: {collection}"
        );
        assert_eq!(e.answer("DELETE", &delete_of(uid)).await, (400, want));
        assert_eq!(e.stored().await, before, "{collection}");
        assert_eq!(
            e.call("GET", WEB, None).await.1["status"]["phase"],
            "active"
        );
        e.ok("DELETE", &one(&uri)).await;
    }
    assert_eq!(collections, creates().len());
    e.leave_bindings(1).await;
    e.ok("DELETE", &delete_of(uid)).await;
    assert_eq!(e.answer("GET", WEB).await.0, 404);
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// A refused delete names every collection that is not empty, and removes nothing: no volume, no
/// request record, no operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_names_what_remains() {
    let e = Env::with_project().await;
    e.fill(Uuid::now_v7()).await;
    let before = e.stored().await;
    let (s, why) = e.answer("DELETE", &delete_of(e.web_uid().await)).await;
    let want = "orgs/acme/projects/web is not empty, delete what is in it first: \
                instances, images, volumes, networks";
    assert_eq!((s, why.as_str()), (400, want));
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// The delete of a project or an organization in use writes nothing at all: no create in it is
/// refused, nor tried again, because of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_delete_writes_nothing() {
    let e = Env::new().await;
    e.ok("POST", NEW_ORG).await;
    e.ok("POST", NEW_WEB).await;
    e.create_instance().await;
    let before = e.store.export().await.unwrap();
    for uri in [ORG, &delete_of(e.web_uid().await)] {
        let (s, why) = e.answer("DELETE", uri).await;
        assert_eq!(s, 400, "{why}");
        assert_eq!(e.store.export().await.unwrap(), before, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// Every key that names a project holds what is in it, which keeps it from being deleted, or what
/// goes with it. Nothing else of the store names a project by its path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_key_of_a_project_is_counted_or_removed() {
    let e = Env::with_project().await;
    e.fill(Uuid::now_v7()).await;
    e.leave_bindings(1).await;
    let web = "orgs/acme/projects/web/";
    let counted = ["compute", "images", "storage", "network"].map(|k| format!("{k}/{web}"));
    let removed = [
        "ops/requests/",
        "ops/volumerequests/",
        "ops/imagerequests/",
        "ops/operations/",
        "iam/",
    ];
    let removed = removed.map(|f| format!("{f}{web}"));
    let all = e.of_web().await;
    for known in counted.iter().chain(&removed) {
        assert!(all.iter().any(|k| k.starts_with(known)), "{known}: {all:?}");
    }
    let known = |k: &String| counted.iter().chain(&removed).any(|p| k.starts_with(p));
    let unknown: Vec<_> = all.iter().filter(|k| !known(k)).collect();
    assert_eq!(unknown, Vec::<&String>::new());
    e.store.shutdown().await.unwrap();
}

/// The request records of a project, of its instances, volumes and images, go with it, and so do its
/// operations: no key and no value in the store holds what its tenant sent any more. The object
/// deleted alone leaves them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_records_go_with_their_project() {
    let e = Env::with_project().await;
    let id = Uuid::now_v7();
    for (uri, mut body) in creates().into_iter().take(WITH_REQUEST_ID) {
        body["labels"] = json!({"customer": "secret-label"});
        if uri.contains("instances") {
            body["spec"]["ssh_keys"] = json!([
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINQ9QFLifAUDeIhOKWd3Wirj6tesOrGlrJtQ4rm3nxA4 secret-comment"
            ]);
            body["spec"]["user_data"] = json!("guess me");
        }
        let (s, v) = e
            .call("POST", &format!("{uri}&request_id={id}"), Some(body))
            .await;
        assert_eq!(s, 200, "{v}");
        e.ok("DELETE", &one(&uri)).await;
    }
    let texts = |all: &[(String, u64, Value)]| {
        let text = |(k, _, v): &(String, u64, Value)| format!("{k} {v}");
        let all: String = all.iter().map(text).collect();
        ["secret-label", "secret-comment", "user_data_sha256"].map(|t| all.contains(t))
    };
    assert_eq!(texts(&e.stored().await), [true; 3]);
    e.ok("DELETE", &delete_of(e.web_uid().await)).await;
    assert_eq!(e.stored().await, []);
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// A project made again under the name of a deleted one is another one, with nothing of the first:
/// no object, no request id used, no operation. Every operation of the first one held its uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_made_again_finds_nothing_of_the_old_one() {
    let e = Env::with_project().await;
    let (uid, id) = (e.web_uid().await, Uuid::now_v7());
    e.fill(id).await;
    e.empty().await;
    let mut operations = e.stored().await;
    operations.retain(|(k, ..)| k.starts_with("ops/operations/"));
    // Of the creates of the instance and of the image, cancelled, and of their deletes and the volume's.
    assert_eq!(operations.len(), 5, "{operations:?}");
    assert!(
        operations
            .iter()
            .all(|(.., op)| op["project_uid"] == json!(uid)),
        "{operations:?}"
    );
    e.ok("DELETE", &delete_of(uid)).await;
    e.ok("POST", NEW_WEB).await;
    let new = e.web_uid().await;
    assert_ne!(new, uid);
    assert_eq!(e.of_web().await, Vec::<String>::new());
    for (.., op) in &operations {
        assert_eq!(e.answer("GET", &operation(op)).await.0, 404);
    }
    for (uri, _) in creates() {
        let list = uri.split('?').next().unwrap();
        assert_eq!(e.call("GET", list, None).await.1, json!({"items": []}));
    }
    e.fill(id).await;
    let records = e.stored().await;
    let mut records = records.iter().filter(|(k, ..)| k.contains("requests/"));
    assert!(records.all(|(.., r)| r["project_uid"] == json!(new)));
    e.store.shutdown().await.unwrap();
}

/// The suspension of the organization `acme`, or of its project `web`.
fn suspension_of(uri: &str) -> Key {
    let (org, web) = (Name::new("acme").unwrap(), Name::new("web").unwrap());
    if uri == ORG {
        torngat_seam::holds::org_key(&org).unwrap()
    } else {
        torngat_seam::holds::project_key(&org, &web).unwrap()
    }
}

/// A suspension goes by its key, so by the name of what it suspends (#552). It is never left for a later
/// project of the name: a suspended one is not deleted, nor is a suspended organization, and the refusal
/// writes nothing, whatever the record holds. Once the suspension ends the delete goes, and the
/// project made again has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_of_an_earlier_project_holds_nothing() {
    let e = Env::new().await;
    e.ok("POST", NEW_ORG).await;
    e.ok("POST", NEW_WEB).await;
    let uid = e.web_uid().await;
    for uri in [&delete_of(uid), ORG] {
        let suspension = suspension_of(uri);
        let put = e.store.put(
            suspension.clone(),
            b"no record".to_vec(),
            Precondition::None,
        );
        put.await.unwrap();
        let before = e.store.export().await.unwrap();
        let (s, why) = e.answer("DELETE", uri).await;
        // The customer's own delete is refused by the gate, as every change (g2).
        assert_eq!(s, if uri == ORG { 400 } else { 403 }, "{why}");
        assert!(
            why.ends_with("is suspended by the platform's operator"),
            "{why}"
        );
        assert_eq!(e.store.export().await.unwrap(), before, "{uri}");
        e.remove(suspension.as_str()).await;
        e.ok("DELETE", uri).await;
        if uri != ORG {
            e.ok("POST", NEW_WEB).await;
            assert_ne!(e.web_uid().await, uid);
            assert_eq!(e.store.get(&suspension).await.unwrap(), None);
            e.ok("DELETE", &delete_of(e.web_uid().await)).await;
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A suspension that comes while a delete holds its mark stops it: the project, or the organization, is
/// active again, with its uid, and suspended. So does one found by a delete that goes on with one cut
/// after its mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_after_the_mark_puts_the_project_back() {
    for (of_org, cut) in [(false, false), (false, true), (true, false), (true, true)] {
        let e = Env::new().await;
        e.ok("POST", NEW_ORG).await;
        let at = if of_org {
            ORG
        } else {
            e.ok("POST", NEW_WEB).await;
            WEB
        };
        let (_, made) = e.call("GET", at, None).await;
        let uid: Uuid = made["metadata"]["uid"].as_str().unwrap().parse().unwrap();
        let (uri, state) = if of_org {
            let segs = ["state", "organizations", "acme"];
            (ORG.to_owned(), Key::new("tenancy", segs).unwrap())
        } else {
            (delete_of(uid), web_state())
        };
        let any = Precondition::None;
        let suspension = e.store.put(suspension_of(&uri), b"no record".to_vec(), any);
        let (s, why) = if cut {
            let deleting = State::Deleting(time::OffsetDateTime::now_utc());
            let mark = StateKey {
                uid,
                state: deleting,
            };
            let mark = e.store.put(state.clone(), mark.encode().unwrap(), any);
            mark.await.unwrap();
            // Once the gate let the delete in: it refuses one of what is suspended already.
            let (reached, release) = e.store.pause_next_get(state);
            let meanwhile = async {
                reached.await.unwrap();
                suspension.await.unwrap();
                release.send(()).unwrap();
            };
            tokio::join!(e.answer("DELETE", &uri), meanwhile).0
        } else {
            let (reached, release) = e.store.pause_after_next_put(state);
            let meanwhile = async {
                reached.await.unwrap();
                suspension.await.unwrap();
                release.send(()).unwrap();
            };
            tokio::join!(e.answer("DELETE", &uri), meanwhile).0
        };
        assert_eq!(s, 400, "{why}");
        assert!(
            why.ends_with("is suspended by the platform's operator"),
            "{why}"
        );
        let (_, now) = e.call("GET", at, None).await;
        assert_eq!(now["status"]["phase"], "active", "{at}, cut: {cut}");
        assert_eq!(now["metadata"]["uid"], json!(uid));
        e.store.shutdown().await.unwrap();
    }
}

/// A suspension that refused a delete's last write and is resumed before the delete asks why: the delete
/// goes on, and leaves no project `deleting`, nor an organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_lifted_during_a_delete_does_not_leave_it_half_done() {
    for of_org in [false, true] {
        let e = Env::with_project().await;
        let uri = delete_of(e.web_uid().await);
        let (uri, at) = if of_org {
            e.ok("DELETE", &uri).await;
            (ORG.to_owned(), ORG)
        } else {
            (uri, WEB)
        };
        let (_, made) = e.call("GET", at, None).await;
        let uid: Uuid = made["metadata"]["uid"].as_str().unwrap().parse().unwrap();
        let state = if of_org {
            Key::new("tenancy", ["state", "organizations", "acme"]).unwrap()
        } else {
            web_state()
        };
        let deleting = State::Deleting(time::OffsetDateTime::now_utc());
        let mark = StateKey {
            uid,
            state: deleting,
        };
        let any = Precondition::None;
        let mark = e.store.put(state.clone(), mark.encode().unwrap(), any);
        mark.await.unwrap();
        let suspension = suspension_of(&uri);
        let put = e.store.put(suspension.clone(), b"no record".to_vec(), any);
        // Once the gate let the delete in: it refuses one of what is suspended already.
        let (let_in, go_on) = e.store.pause_next_get(state);
        let resume = async {
            let_in.await.unwrap();
            put.await.unwrap();
            // The delete goes on after its mark: it asks for the suspension first at its end.
            let (reached, release) = e.store.pause_next_get(suspension.clone());
            go_on.send(()).unwrap();
            reached.await.unwrap();
            e.remove(suspension.as_str()).await;
            release.send(()).unwrap();
        };
        let ((s, why), ()) = tokio::join!(e.answer("DELETE", &uri), resume);
        assert_eq!(s, 200, "{why}");
        assert_eq!(e.answer("GET", at).await.0, 404);
        e.store.shutdown().await.unwrap();
    }
}

/// A project's delete names the uid: without it, or with another one, nothing is written. Nor with
/// an etag that is not the project's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_without_a_uid_is_refused() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let etag = |v: &Value| quoted(&v["metadata"]["etag"]);
    let old = etag(&e.call("GET", WEB, None).await.1);
    let (s, v) = e
        .call("PATCH", WEB, Some(json!({"labels": {"a": "b"}})))
        .await;
    assert_eq!(s, 200, "{v}");
    let before = e.store.get(&web_state()).await.unwrap();
    for (uri, want) in [
        (WEB.to_owned(), 400),
        (format!("{WEB}?uid=1"), 400),
        (delete_of(Uuid::now_v7()), 409),
        (format!("{}&etag={old}", delete_of(uid)), 409),
    ] {
        let (s, why) = e.answer("DELETE", &uri).await;
        assert_eq!(s, want, "{uri}: {why}");
    }
    assert_eq!(e.store.get(&web_state()).await.unwrap(), before);
    e.ok("DELETE", &format!("{}&etag={}", delete_of(uid), etag(&v)))
        .await;
    e.store.shutdown().await.unwrap();
}

/// A delete cut after its mark, the controller stopped or no longer leading, leaves the project
/// `deleting`, its name taken and everything in place. Sent again it ends it; with something in the
/// project, it is active again. An instance can be deleted meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_cut_after_its_mark_is_continued() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    e.create_instance().await;
    e.set_state(Some(uid), true).await;
    let (s, why) = e.answer("DELETE", &delete_of(uid)).await;
    assert_eq!(s, 400, "{why}");
    assert_eq!(
        e.call("GET", WEB, None).await.1["status"]["phase"],
        "active"
    );

    e.set_state(Some(uid), true).await;
    e.ok("DELETE", VM).await;
    let before = e.stored().await;
    assert_eq!(e.answer("POST", NEW_WEB).await.0, 409);
    assert_eq!(e.stored().await, before);
    e.ok("DELETE", &delete_of(uid)).await;
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.ok("POST", NEW_WEB).await;
    e.store.shutdown().await.unwrap();
}

/// A delete that finds something in the project after its mark, and whose put back comes too late
/// as another delete put it back, or ended it, since: it writes nothing, neither over the mark of a
/// later delete nor in the project made again, and answers what is so now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_back_that_comes_too_late_writes_nothing() {
    let not_empty = "orgs/acme/projects/web is not empty, delete what is in it first: instances";
    let another = "orgs/acme/projects/web has another uid: it is not the one to delete";
    let none = "orgs/acme/projects/web not found";
    for (i, want) in [(400, not_empty), (404, none), (409, another)]
        .into_iter()
        .enumerate()
    {
        let e = Env::with_project().await;
        let uid = e.web_uid().await;
        let vm = e.set_aside_instance().await;
        let (reached, release) = e.store.pause_after_next_put(web_state());
        let others = async {
            reached.await.unwrap();
            if i == 0 {
                e.put_vm(&vm).await;
                assert_eq!(e.answer("DELETE", &delete_of(uid)).await.0, 400);
                // Marked again by a third delete.
                e.set_state(Some(uid), true).await;
            } else {
                e.ok("DELETE", &delete_of(uid)).await;
                if i == 2 {
                    e.ok("POST", NEW_WEB).await;
                }
                e.put_vm(&vm).await;
            }
            let before = e.store.export().await.unwrap();
            release.send(()).unwrap();
            before
        };
        let uri = delete_of(uid);
        let ((s, why), before) = tokio::join!(e.answer("DELETE", &uri), others);
        assert_eq!((s, why.as_str()), want);
        assert_eq!(e.store.export().await.unwrap(), before, "{want:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// While the delete holds its mark nothing is removed yet, and nothing can be made. What another
/// request does in that time decides the end: the project put back by a delete that found
/// something in it is not deleted, though it is empty by then; one that is deleted, or deleted and
/// made again, is not deleted a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_put_back_stops_an_older_delete() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Meanwhile {
        PutBack,
        Deleted,
        MadeAgain,
    }
    for meanwhile in [Meanwhile::PutBack, Meanwhile::Deleted, Meanwhile::MadeAgain] {
        let e = Env::with_project().await;
        let uid = e.web_uid().await;
        let vm = e.set_aside_instance().await;
        let (reached, release) = e.store.pause_after_next_put(web_state());
        let uri = delete_of(uid);
        let others = async {
            reached.await.unwrap();
            e.put_vm(&vm).await;
            let (uri, body) = creates().swap_remove(1);
            let (s, v) = e.call("POST", &uri, Some(body)).await;
            assert_eq!(s, 400, "{v}");
            if meanwhile == Meanwhile::PutBack {
                assert_eq!(e.answer("DELETE", &delete_of(uid)).await.0, 400);
            }
            e.ok("DELETE", VM).await;
            if meanwhile != Meanwhile::PutBack {
                e.ok("DELETE", &delete_of(uid)).await;
            }
            if meanwhile == Meanwhile::MadeAgain {
                e.ok("POST", NEW_WEB).await;
                e.create_instance().await;
            }
            let before = (e.store.get(&web_state()).await.unwrap(), e.stored().await);
            release.send(()).unwrap();
            before
        };
        let ((s, why), before) = tokio::join!(e.answer("DELETE", &uri), others);
        let want = match meanwhile {
            Meanwhile::PutBack => (409, "orgs/acme/projects/web changed: read it again"),
            Meanwhile::Deleted => (404, "orgs/acme/projects/web not found"),
            Meanwhile::MadeAgain => (
                409,
                "orgs/acme/projects/web has another uid: it is not the one to delete",
            ),
        };
        assert_eq!((s, why.as_str()), want, "{meanwhile:?}");
        let after = (e.store.get(&web_state()).await.unwrap(), e.stored().await);
        assert_eq!(after, before, "{meanwhile:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// A delete that read the state of the old project does not mark the new one of the name, and one
/// sent again after an answer that was lost does not delete it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_delete_does_not_mark_the_new_project() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let etag = e.call("GET", WEB, None).await.1["metadata"]["etag"].clone();
    // With an etag, the delete reads the record after the state key and before it marks.
    let (reached, release) = e.store.pause_next_get(web_record());
    let uri = format!("{}&etag={}", delete_of(uid), quoted(&etag));
    let made_again = async {
        reached.await.unwrap();
        e.ok("DELETE", &delete_of(uid)).await;
        e.ok("POST", NEW_WEB).await;
        let new = e.store.get(&web_state()).await.unwrap();
        release.send(()).unwrap();
        new
    };
    let ((s, why), new) = tokio::join!(e.answer("DELETE", &uri), made_again);
    assert_eq!(s, 409, "{why}");
    let again = e.answer("DELETE", &delete_of(uid)).await;
    let want = "orgs/acme/projects/web has another uid: it is not the one to delete";
    assert_eq!(again, (409, want.to_owned()));
    assert_eq!(e.store.get(&web_state()).await.unwrap(), new);
    e.store.shutdown().await.unwrap();
}

/// A delete that read the state of the old project, and then what is in the new one of the name, does
/// not ask to delete that: it says that the name is another project's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_delete_does_not_list_what_is_in_the_new_project() {
    let e = Env::with_project().await;
    let uri = delete_of(e.web_uid().await);
    let (reached, release) = e.store.pause_after_next_get(web_state());
    let made_again = async {
        reached.await.unwrap();
        e.ok("DELETE", &uri).await;
        e.ok("POST", NEW_WEB).await;
        e.create_instance().await;
        let before = e.store.export().await.unwrap();
        release.send(()).unwrap();
        before
    };
    let (old, before) = tokio::join!(e.answer("DELETE", &uri), made_again);
    let want = "orgs/acme/projects/web has another uid: it is not the one to delete";
    assert_eq!(old, (409, want.to_owned()));
    assert_eq!(e.store.export().await.unwrap(), before);
    e.store.shutdown().await.unwrap();
}

/// A change of the project between the delete's look at its etag and its mark stops the delete: the
/// project changed is not the one the caller read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_before_the_mark_stops_a_delete_with_an_etag() {
    let e = Env::with_project().await;
    let etag = e.call("GET", WEB, None).await.1["metadata"]["etag"].clone();
    let (reached, release) = e.store.pause_after_next_get(web_record());
    let uri = format!("{}&etag={}", delete_of(e.web_uid().await), quoted(&etag));
    let change = async {
        reached.await.unwrap();
        let labels = json!({"labels": {"a": "b"}});
        assert_eq!(e.call("PATCH", WEB, Some(labels)).await.0, 200);
        let before = e.store.export().await.unwrap();
        release.send(()).unwrap();
        before
    };
    let ((s, why), before) = tokio::join!(e.answer("DELETE", &uri), change);
    assert_eq!(s, 409, "{why}");
    assert_eq!(e.store.export().await.unwrap(), before);
    e.store.shutdown().await.unwrap();
}

/// A delete with an etag that finds no record reads the state again: the project ended since, by
/// another delete, is `404`; one that has a state and no record is damaged, `503`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_went_with_its_project_is_not_damage() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let etag = e.call("GET", WEB, None).await.1["metadata"]["etag"].clone();
    let uri = format!("{}&etag={}", delete_of(uid), quoted(&etag));
    let (reached, release) = e.store.pause_next_get(web_record());
    let ended = async {
        reached.await.unwrap();
        e.ok("DELETE", &delete_of(uid)).await;
        release.send(()).unwrap();
    };
    let ((s, why), ()) = tokio::join!(e.answer("DELETE", &uri), ended);
    let none = "orgs/acme/projects/web not found";
    assert_eq!((s, why.as_str()), (404, none));

    e.set_state(Some(uid), false).await;
    assert_eq!(e.answer("DELETE", &uri).await.0, 503);
    e.store.shutdown().await.unwrap();
}

/// A name under which there are resources from before projects were objects: its delete is `404` and
/// removes none of their request records and operations. Those go once no resource is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_of_a_name_without_a_project_leaves_its_resources_records() {
    let e = Env::with_project().await;
    e.create_instance().await;
    e.leave_operations(3).await;
    e.end_uncleared().await;
    let before = e.store.export().await.unwrap();
    let uri = delete_of(Uuid::now_v7());
    assert_eq!(e.answer("DELETE", &uri).await.0, 404);
    assert_eq!(e.store.export().await.unwrap(), before);
    e.remove(vm_key().as_str()).await;
    assert_eq!(e.answer("DELETE", &uri).await.0, 404);
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// A clean-up that takes too long stops, and its delete says so: the first one that the object is
/// deleted, a repeated one `503` with `Retry-After`; sent again it goes on, and is `404` at its end.
/// The record with an organization's texts is gone before the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_says_that_its_clean_up_is_not_finished() {
    // Longer than a delete clears.
    let held = async |e: &Env, uri: &str| {
        let (reached, release) = e.store.pause_after_next_put(web_op("old-00000"));
        let hold = async {
            reached.await.unwrap();
            assert!(!e.tenancy_text().await.contains("secret"));
            tokio::time::sleep(std::time::Duration::from_millis(10_100)).await;
            release.send(()).unwrap();
        };
        let (answer, ()) = tokio::join!(e.call("DELETE", uri, None), hold);
        assert_eq!(e.of_web().await.len(), 4);
        answer
    };
    let organization = async {
        let e = Env::new().await;
        let uri = format!("{NEW_ORG}&request_id={}", Uuid::now_v7());
        let body = json!({"spec": {"display_name": "secret"}});
        assert_eq!(e.call("POST", &uri, Some(body)).await.0, 200);
        assert!(e.tenancy_text().await.contains("secret"));
        e.leave_operations(20).await;
        let (s, v) = held(&e, ORG).await;
        assert_eq!(s, 200, "{v}");
        let why = v["cleanup"].as_str().unwrap();
        assert!(why.contains("send the same delete again"), "{why}");
        assert_eq!(e.answer("DELETE", ORG).await.0, 404);
        assert_eq!(e.of_web().await, Vec::<String>::new());
        e.store.shutdown().await.unwrap();
    };
    let first = async {
        let e = Env::with_project().await;
        let uri = delete_of(e.web_uid().await);
        e.leave_operations(20).await;
        let (s, v) = held(&e, &uri).await;
        let why = v["cleanup"].as_str().unwrap_or_default();
        assert!(why.contains("send the same delete again"), "{v}");
        assert_eq!((s, &v), (200, &json!({"cleanup": why})));
        assert_eq!(e.answer("DELETE", &uri).await.0, 404);
        assert_eq!(e.of_web().await, Vec::<String>::new());
        e.store.shutdown().await.unwrap();
    };
    let project = async {
        let e = Env::with_project().await;
        let uri = delete_of(e.web_uid().await);
        e.leave_operations(20).await;
        e.end_uncleared().await;
        let (s, v) = held(&e, &uri).await;
        assert_eq!(s, 503, "{v}");
        assert_eq!(e.answer("DELETE", &uri).await.0, 404);
        assert_eq!(e.of_web().await, Vec::<String>::new());
        e.store.shutdown().await.unwrap();
    };
    tokio::join!(organization, first, project);
}

/// Creates sent at the same time as deletes: what a create made is in a project that is there, and
/// where the project is gone, nothing of it is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_racing_a_delete_leave_nothing_in_a_deleted_project() {
    let e = Env::with_project().await;
    let mut deleted = 0;
    for round in 0..12 {
        let uid = e.web_uid().await;
        let made = creates()
            .into_iter()
            .enumerate()
            .map(async |(i, (uri, body))| {
                tokio::time::sleep(std::time::Duration::from_millis(5 + i as u64 * 2)).await;
                let uri = match i {
                    ..WITH_REQUEST_ID => format!("{uri}&request_id={}", Uuid::now_v7()),
                    _ => uri,
                };
                (uri.clone(), e.call("POST", &uri, Some(body)).await)
            });
        let uri = delete_of(uid);
        // The creates of the first round start once the mark is written, so that delete succeeds.
        let marked = (round == 0).then(|| e.store.pause_after_next_put(web_state()));
        let made = async {
            if let Some((reached, release)) = marked {
                reached.await.unwrap();
                release.send(()).unwrap();
            }
            futures_util::future::join_all(made).await
        };
        // Later from round to round: before the creates, among them, after them.
        let delete = async {
            tokio::time::sleep(std::time::Duration::from_millis(round)).await;
            e.answer("DELETE", &uri).await
        };
        let (made, (s, why)) = tokio::join!(made, delete);
        for (uri, (code, v)) in &made {
            assert!([200, 400, 404].contains(code), "{uri}: {v}");
            assert!(*code != 200 || s != 200, "{uri} made in a deleted project");
        }
        if s == 200 {
            deleted += 1;
            assert_eq!(e.of_web().await, Vec::<String>::new());
            e.ok("POST", NEW_WEB).await;
            continue;
        }
        assert_eq!(s, 400, "{why}");
        for (uri, (code, _)) in &made {
            if *code == 200 {
                e.ok("DELETE", &one(uri)).await;
            }
        }
    }
    assert!(deleted > 0);
    e.store.shutdown().await.unwrap();
}

/// A volume's create whose second write, the time in its request's record, comes late, after its
/// volume and the project were deleted, also when the project was made again: it writes nothing,
/// and answers that the volume is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_s_late_write_leaves_nothing_in_a_deleted_project() {
    for made_again in [false, true] {
        let e = Env::with_project().await;
        let uid = e.web_uid().await;
        let segs = ["orgs", "acme", "projects", "web", "volumes", "new"];
        let volume = Key::new("storage", segs).unwrap();
        let (reached, release) = e.store.pause_after_next_put(volume);
        let (uri, body) = creates().swap_remove(1);
        let uri = format!("{uri}&request_id={}", Uuid::now_v7());
        let meanwhile = async {
            reached.await.unwrap();
            e.ok("DELETE", &one(&uri)).await;
            e.ok("DELETE", &delete_of(uid)).await;
            if made_again {
                e.ok("POST", NEW_WEB).await;
            }
            release.send(()).unwrap();
        };
        let ((s, v), ()) = tokio::join!(e.call("POST", &uri, Some(body)), meanwhile);
        assert_eq!(s, 404, "{v}");
        assert_eq!(e.of_web().await, Vec::<String>::new(), "{made_again}");
        e.store.shutdown().await.unwrap();
    }
}

/// What a delete cut after its end left is removed by a create of the name, before the project is
/// made: request records and operations, also those that do not decode. An operation of a resource
/// from before projects were objects, still pending, stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_clears_what_a_delete_left() {
    let e = Env::with_project().await;
    e.fill(Uuid::now_v7()).await;
    e.empty().await;
    e.leave_operations(40).await;
    let pending = json!({"id": Uuid::now_v7(), "target": "t", "done": false});
    let segs = [
        "operations",
        "orgs",
        "acme",
        "projects",
        "web",
        "old-00020x",
    ];
    e.put("ops", &segs, &pending).await;
    e.end_uncleared().await;
    assert!(e.of_web().await.len() > 40);
    e.ok("POST", NEW_WEB).await;
    assert_eq!(e.of_web().await, [web_op("old-00020x").as_str()]);
    e.store.shutdown().await.unwrap();
}

/// The role bindings on a project go with it, more than one read of a decision takes and whether
/// they decode or not: at its delete, at the one sent again after a cut clean-up, and at a create of
/// the name, before the project is made. None goes before the project has ended, and none of its
/// organization or of another project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_s_role_bindings_go_with_it() {
    let e = Env::with_project().await;
    let others = [
        &["orgs", "acme", "bindings", "x"][..],
        &["orgs", "acme", "projects", "web-2", "bindings", "x"],
        &["orgs", "acme-2", "projects", "web", "bindings", "x"],
    ];
    for other in others {
        e.put("iam", other, &json!([])).await;
    }
    let bindings = async || {
        let all = Prefix::new("iam", []).unwrap();
        let rows = e.store.list(&all, None, 1000).await.unwrap().len();
        rows - others.len()
    };
    let delete = delete_of(e.web_uid().await);
    e.leave_bindings(257).await;
    e.create_instance().await;
    assert_eq!(e.answer("DELETE", &delete).await.0, 400);
    assert_eq!(bindings().await, 257, "the project is still there");
    e.ok("DELETE", VM).await;
    e.ok("DELETE", &delete).await;
    assert_eq!(bindings().await, 0);

    e.leave_bindings(20).await;
    assert_eq!(e.answer("DELETE", &delete).await.0, 404);
    assert_eq!(bindings().await, 0);

    e.leave_bindings(257).await;
    e.ok("POST", NEW_WEB).await;
    assert_eq!(bindings().await, 0);
    e.store.shutdown().await.unwrap();
}

/// A clean-up cut between two pages, or late: what is left goes with the create of the name, and
/// the old delete then removes no role binding of the new project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_clean_up_removes_no_role_binding_of_the_new_project() {
    let e = Env::with_project().await;
    e.leave_bindings(20).await;
    let (reached, release) = e.store.pause_after_next_put(web_binding("00000"));
    let uri = delete_of(e.web_uid().await);
    let made_again = async {
        reached.await.unwrap();
        assert_eq!(e.of_web().await.len(), 4, "one page is removed");
        e.ok("POST", NEW_WEB).await;
        assert_eq!(e.of_web().await, Vec::<String>::new());
        // Under an id that the old delete is still to come to.
        e.leave_bindings(18).await;
        release.send(()).unwrap();
    };
    let ((s, why), ()) = tokio::join!(e.answer("DELETE", &uri), made_again);
    assert_eq!(s, 200, "{why}");
    assert_eq!(e.of_web().await.len(), 18);
    e.store.shutdown().await.unwrap();
}

/// A create that would clear more than 1,024 keys makes nothing yet: it answers `503` with
/// `Retry-After`, and sent again goes on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_that_cannot_clear_everything_is_sent_again() {
    let e = Env::with_project().await;
    e.leave_operations(1030).await;
    e.end_uncleared().await;
    let req = Request::builder()
        .method("POST")
        .uri(NEW_WEB)
        .extension(testing::admin())
        .header("content-type", "application/json")
        .body(Body::from(r#"{"spec": {}}"#))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "1");
    assert_eq!(e.of_web().await.len(), 6);
    assert_eq!(e.answer("GET", WEB).await.0, 404);
    e.ok("POST", NEW_WEB).await;
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// The pages that an old delete still has to clear remove nothing once the name has a new project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_after_the_name_is_taken_removes_nothing() {
    let e = Env::with_project().await;
    e.leave_operations(20).await;
    // The delete waits once its first page is removed, which sorts before all that the new
    // project gets.
    let first = ["requests", "orgs", "acme", "projects", "web", "0"];
    e.put("ops", &first, &json!({})).await;
    let first = Key::new("ops", first).unwrap();
    let (reached, release) = e.store.pause_after_next_put(first);
    let uri = delete_of(e.web_uid().await);
    let made_again = async {
        reached.await.unwrap();
        e.ok("POST", NEW_WEB).await;
        e.fill(Uuid::now_v7()).await;
        let new = e.stored().await;
        release.send(()).unwrap();
        new
    };
    let ((s, why), new) = tokio::join!(e.answer("DELETE", &uri), made_again);
    assert_eq!(s, 200, "{why}");
    assert_eq!(e.stored().await, new);
    e.store.shutdown().await.unwrap();
}

/// A delete sent again after a cut clean-up answers `404`, and removes what was left: of a
/// project, and of an organization, whose projects' leftovers go too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_clean_up_goes_on_with_the_delete_sent_again() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    e.leave_operations(20).await;
    e.end_uncleared().await;
    assert_eq!(e.answer("DELETE", &delete_of(uid)).await.0, 404);
    assert_eq!(e.of_web().await, Vec::<String>::new());

    e.leave_operations(20).await;
    e.put(
        "ops",
        &["requests", "orgs", "acme", "projects", "api", "x"],
        &json!({}),
    )
    .await;
    // Directly under the organization, before and after the projects.
    for own in ["a", "users"] {
        let own = ["requests", "orgs", "acme", own, "x"];
        e.put("ops", &own, &json!({})).await;
    }
    // Another organization's, which the delete must not touch.
    let other = ["requests", "orgs", "acme-2", "projects", "web", "x"];
    e.put("ops", &other, &json!({})).await;
    e.ok("DELETE", ORG).await;
    let left: Vec<_> = e.stored().await.into_iter().map(|(k, ..)| k).collect();
    assert_eq!(left, ["ops/requests/orgs/acme-2/projects/web/x"]);
    e.leave_operations(1).await;
    assert_eq!(e.answer("DELETE", ORG).await.0, 404);
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// An organization is deleted only when nothing is in it: no project, and no resource of a project
/// that is only a name (from before projects were objects). Its request record, with the texts it
/// was made with, goes; that of another organization stays, and one that does not decode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_with_a_project_is_not_deleted() {
    let e = Env::new().await;
    let secret = json!({"spec": {"display_name": "Secret"}, "labels": {"a": "secret"}});
    let with_id = format!("{NEW_ORG}&request_id={}", Uuid::now_v7());
    let (s, v) = e.call("POST", &with_id, Some(secret.clone())).await;
    assert_eq!(s, 200, "{v}");
    let uid = v["metadata"]["uid"].as_str().unwrap().to_owned();
    let other = with_id
        .replace("=acme&", "=other&")
        .replace("request_id=0", "request_id=1");
    e.ok("POST", &other).await;
    let damaged = ["requests", "organizations", "0"];
    e.put("tenancy", &damaged, &json!({"v": 2})).await;
    e.ok("POST", NEW_WEB).await;
    let refused = |left: &str| {
        let why = format!("orgs/acme is not empty, delete what is in it first: {left}");
        (400, why)
    };
    assert_eq!(e.answer("DELETE", ORG).await, refused("projects"));
    e.ok("DELETE", &delete_of(e.web_uid().await)).await;
    let nameless = ["orgs", "acme", "projects", "old", "volumes", "v"];
    e.put("storage", &nameless, &json!({})).await;
    assert_eq!(
        e.answer("DELETE", ORG).await,
        refused("projects/old/volumes")
    );
    e.remove("storage/orgs/acme/projects/old/volumes/v").await;

    let wrong = format!("{ORG}?uid={}", Uuid::now_v7());
    assert_eq!(e.answer("DELETE", &wrong).await.0, 409);
    assert_eq!(
        e.call("GET", ORG, None).await.1["status"]["phase"],
        "active"
    );
    e.ok("DELETE", &format!("{ORG}?uid={uid}")).await;
    let all = Prefix::new("tenancy", []).unwrap();
    let rows = e.store.list(&all, None, 100).await.unwrap();
    assert!(rows.iter().all(|(k, v)| {
        let value = String::from_utf8_lossy(&v.value).to_lowercase();
        !value.contains("secret") && !k.as_str().ends_with("organizations/acme")
            || k.as_str() == "tenancy/state/organizations/acme"
    }));
    // The state keys of both, and of `other` its record and its request's; the damaged one.
    assert_eq!(rows.len(), 5, "{rows:?}");
    let list = e.call("GET", "/v1/platform/organizations", None).await.1;
    assert_eq!(list["items"].as_array().unwrap().len(), 1, "{list}");
    e.store.shutdown().await.unwrap();
}

/// Identity providers do not keep an organization from being deleted. All that `iam` holds of it
/// goes with it, whether it decodes or not: its providers, the names of deleted ones, the role
/// bindings on it and on its projects, its own roles and tag keys, its service accounts, their keys and
/// how many there are; nothing of another one, and nothing before it is gone. An organization made next,
/// under another name, has none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_leaves_nothing_in_iam() {
    let e = Env::with_project().await;
    let in_iam = async || {
        let all = Prefix::new("iam", []).unwrap();
        let rows = e.store.list(&all, None, 1000).await.unwrap();
        let row = |(k, v): (Key, torngat_store::Versioned)| (k.as_str().to_owned(), v.revision);
        rows.into_iter().map(row).collect::<Vec<_>>()
    };
    let keys = async || {
        let rows = in_iam().await.into_iter();
        rows.map(|(k, _)| k).collect::<Vec<_>>()
    };
    let put = async |path: &str| {
        let segs: Vec<_> = path.split('/').collect();
        e.put("iam", &segs, &json!([])).await;
    };
    let others = [
        "gone/orgs/acme-2/providers/corp",
        "orgs/acme-2/providers/corp",
        "platform/state",
    ];
    for other in others {
        put(other).await;
    }
    let others = others.map(|k| format!("iam/{k}"));
    let new_in = |org: &str| format!("/v1/orgs/{org}/identityProviders?identity_provider_id=corp");
    let corp = json!({"spec": {"issuer": "https://idp.example", "audiences": ["torngat"]}});
    testing::open_super_admin(&e.store, "acme").await;
    let (s, v) = e.call("POST", &new_in("acme"), Some(corp.clone())).await;
    assert_eq!(s, 200, "{v}");
    put("orgs/acme/bindings/x").await;
    put("orgs/acme/roles/ops").await;
    put("orgs/acme/serviceaccounts/app").await;
    put(&format!("orgs/acme/accountkeys/{0}/{0}", "0f".repeat(16))).await;
    put("orgs/acme/accountkeycount").await;
    for local in ["users/u", "usernames/ann", "accounts/u", "codes/u"] {
        put(&format!("orgs/acme/local/{local}")).await;
    }
    for local in ["groups/g", "groupnames/ops"] {
        put(&format!("orgs/acme/local/{local}")).await;
    }
    put("orgs/acme/projects/web/bindings/x").await;
    let env = json!({"name": "env", "values": [{"name": "prod"}]});
    let (s, v) = e.call("POST", "/v1/orgs/acme/tagKeys", Some(env)).await;
    assert_eq!(s, 200, "{v}");
    // More than one page.
    for i in 0..20 {
        put(&format!("gone/orgs/acme/providers/old-{i}")).await;
    }
    let before = in_iam().await;
    // The others', the super admin and its code, the provider and when it was made, the role
    // bindings, the role, the tag key, the account with its key and the count, the local user, their
    // group, the names.
    assert_eq!(
        before.len(),
        3 + 2 + 2 + 2 + 1 + 1 + 3 + 4 + 2 + 20,
        "{before:?}"
    );
    assert_eq!(e.answer("DELETE", ORG).await.0, 400);
    e.ok("DELETE", &delete_of(e.web_uid().await)).await;
    // The role binding on the project went with it, and nothing else.
    let mut without = before;
    without.retain(|(k, _)| k != "iam/orgs/acme/projects/web/bindings/x");
    assert_eq!(without.len(), 3 + 2 + 2 + 1 + 1 + 1 + 3 + 4 + 2 + 20);
    assert_eq!(in_iam().await, without);
    // Left by a clean-up that was cut.
    put("orgs/acme/projects/web/bindings/x").await;

    assert_eq!(e.call("DELETE", ORG, None).await, (200, json!({})));
    assert_eq!(keys().await, others);
    // Left by a clean-up that was cut.
    put("orgs/acme/providers/corp").await;
    put("gone/orgs/acme/providers/old").await;
    put("orgs/acme/roles/ops").await;
    assert_eq!(e.answer("DELETE", ORG).await.0, 404);
    assert_eq!(keys().await, others);

    e.ok("POST", &NEW_ORG.replace("=acme", "=next")).await;
    let list = e.call("GET", "/v1/orgs/next/identityProviders", None);
    assert_eq!(list.await, (200, json!({"items": []})));
    testing::open_super_admin(&e.store, "next").await;
    let (s, v) = e.call("POST", &new_in("next"), Some(corp)).await;
    assert_eq!(s, 200, "{v}");
    e.store.shutdown().await.unwrap();
}

/// The tags of a project are one record, and go with it, whether they can be read or not: a project
/// made again under the name has none. Its organization's stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_project_leaves_no_tags() {
    let e = Env::with_project().await;
    let kept = ["orgs", "acme", "tags"];
    let gone = ["orgs", "acme", "projects", "web", "tags"];
    for at in [&kept[..], &gone] {
        e.put("iam", at, &json!({"v": 9})).await;
    }
    e.ok("DELETE", &delete_of(e.web_uid().await)).await;
    let tags = async |at: &[&str]| {
        let key = Key::new("iam", at.iter().copied()).unwrap();
        e.store.get(&key).await.unwrap()
    };
    assert!(tags(&gone).await.is_none());
    assert!(tags(&kept).await.is_some());
    e.store.shutdown().await.unwrap();
}

/// The name of a deleted organization is never given again, whatever is sent: its `gone` state
/// stays as its delete wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_s_name_is_refused_for_ever() {
    let e = Env::new().await;
    let with_id = format!("{NEW_ORG}&request_id={}", Uuid::now_v7());
    e.ok("POST", &with_id).await;
    let uid = e.call("GET", ORG, None).await.1["metadata"]["uid"].clone();
    let with_uid = format!("{ORG}?uid={}", uid.as_str().unwrap());
    e.ok("DELETE", ORG).await;
    let state = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let gone = e.store.get(&state).await.unwrap().unwrap();
    let key = StateKey::decode(TenancyKind::Organization, &gone.value).unwrap();
    assert_eq!(json!(key.uid), uid);
    assert!(matches!(key.state, State::Gone(_)), "{key:?}");
    let taken = "orgs/acme belonged to a deleted organization and cannot be used again";
    for (method, uri, want) in [
        ("POST", NEW_ORG, (409, taken)),
        ("POST", with_id.as_str(), (409, taken)),
        ("POST", NEW_WEB, (404, "orgs/acme not found")),
        ("GET", "/v1/orgs/acme", (404, "orgs/acme not found")),
        ("DELETE", ORG, (404, "orgs/acme not found")),
        ("DELETE", with_uid.as_str(), (404, "orgs/acme not found")),
    ] {
        let (s, why) = e.answer(method, uri).await;
        assert_eq!((s, why.as_str()), want, "{method} {uri}");
        assert_eq!(e.store.get(&state).await.unwrap().unwrap(), gone, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// A state key that cannot be read is neither deleted nor marked: `503`, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_whose_state_cannot_be_read_is_not_deleted() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    e.leave_operations(1).await;
    e.put_state(b"{\"v\": 2}".to_vec()).await;
    let before = (e.store.get(&web_state()).await.unwrap(), e.of_web().await);
    assert_eq!(e.answer("DELETE", &delete_of(uid)).await.0, 503);
    let after = (e.store.get(&web_state()).await.unwrap(), e.of_web().await);
    assert_eq!(after, before);
    e.store.shutdown().await.unwrap();
}

/// #553: the platform's own organization is read, listed and changed, and holds projects, like any
/// other; it is not deleted, also when it is empty, and takes no identity provider. A refusal
/// writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_organization_is_not_deleted_and_takes_no_provider() {
    const SYSTEM: &str = "/v1/platform/organizations/system";
    let e = Env::new().await;
    let found = torngat_apiserver::ensure_platform_organization(&e.store).await;
    assert_eq!(
        found.unwrap(),
        torngat_apiserver::PlatformOrganization::Made
    );
    let (s, system) = e.call("GET", SYSTEM, None).await;
    assert_eq!((s, &system["status"]["phase"]), (200, &json!("active")));
    let before = e.store.export().await.unwrap();
    let refused = |why: &str| {
        let own = "orgs/system is the platform's own organization";
        (400, format!("{own}: {why}"))
    };
    let uid = system["metadata"]["uid"].as_str().unwrap();
    for uri in [SYSTEM.to_owned(), format!("{SYSTEM}?uid={uid}")] {
        assert_eq!(
            e.answer("DELETE", &uri).await,
            refused("it cannot be deleted")
        );
    }
    let provider = json!({"spec": {
        "issuer": "https://login.example.com",
        "audiences": ["torngat"],
    }});
    let uri = "/v1/orgs/system/identityProviders?identity_provider_id=corp";
    let (s, v) = e.call("POST", uri, Some(provider)).await;
    let why = "it has no identity provider of its own, the people in it are the platform's";
    let text = v["error"]["message"].as_str().unwrap().to_owned();
    assert_eq!((s, text), refused(why));
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert_eq!(e.store.export().await.unwrap(), before);
    // The name is taken as before.
    let again = "/v1/platform/organizations?organization_id=system";
    assert_eq!(e.answer("POST", again).await.0, 400);
    let project = "/v1/orgs/system/projects";
    e.ok("POST", &format!("{project}?project_id=tools")).await;
    let (_, tools) = e.call("GET", &format!("{project}/tools"), None).await;
    let uid = tools["metadata"]["uid"].as_str().unwrap();
    e.ok("DELETE", &format!("{project}/tools?uid={uid}")).await;
    let (s, _) = e
        .call(
            "PATCH",
            "/v1/orgs/system",
            Some(json!({"spec": {"display_name": "Us"}})),
        )
        .await;
    assert_eq!(s, 200);
}

// ---------- the project's key goes with it (#555 R3-3c) ----------

impl Env {
    /// The key record of the project `uid`.
    async fn project_key(&self, uid: Uuid) -> Option<Value> {
        let at = Key::new("keys", ["projects", &uid.to_string()]).unwrap();
        let v = self.store.get(&at).await.unwrap()?;
        Some(serde_json::from_slice(&v.value).unwrap())
    }

    /// The key record of a volume of `acme/web`, `wrapped` or a tombstone, as the controller program
    /// writes it.
    async fn volume_key(&self, volume: Uuid, wrapped: Value) {
        let scope = json!({"kind": "project", "org": "acme", "project": "web"});
        let record = json!({"scope": scope, "name": "data", "project_key": Uuid::now_v7(),
                            "wrapped": wrapped});
        self.put("keys", &["volumes", &volume.to_string()], &record)
            .await;
    }

    async fn phase(&self) -> Value {
        self.call("GET", WEB, None).await.1["status"]["phase"].take()
    }
}

/// A project's delete leaves a tombstone in the place of its key, and the project made next under
/// the name is another: it takes a volume, and its delete leaves its own tombstone and the first
/// one as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_leaves_the_tombstone_of_the_project_s_key() {
    let e = Env::with_project().await;
    let old = e.web_uid().await;
    e.ok("DELETE", &delete_of(old)).await;
    let tombstone = e.project_key(old).await.unwrap();
    assert!(tombstone["destroyed"].is_string(), "{tombstone}");

    e.ok("POST", NEW_WEB).await;
    let new = e.web_uid().await;
    assert_ne!(new, old);
    assert_eq!(e.project_key(new).await, None);
    let (uri, body) = creates().swap_remove(1);
    let (s, v) = e.call("POST", &uri, Some(body)).await;
    assert_eq!(s, 200, "{v}");
    e.ok("DELETE", &one(&uri)).await;
    e.ok("DELETE", &delete_of(new)).await;
    assert!(e.project_key(new).await.is_some());
    assert_eq!(e.project_key(old).await, Some(tombstone));
    e.store.shutdown().await.unwrap();
}

/// A delete that the controller program refuses, as a volume's key of the project is still there or
/// a volume's key record cannot be read, says why (of the second not which volume: it may be another
/// organization's) and leaves the project active, with all it had;
/// the same delete sent again once that is gone ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_refused_for_a_volume_s_key_puts_the_project_back() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    e.leave_operations(1).await;
    let left = e.of_web().await;
    let volume = Uuid::now_v7();
    for (wrapped, want) in [
        (json!("c0ffee"), "still has the key of volume"),
        (json!(7), "cannot be read"),
    ] {
        e.volume_key(volume, wrapped).await;
        let (s, v) = e.call("DELETE", &delete_of(uid), None).await;
        assert_eq!(
            (s, &v["error"]["status"]),
            (400, &json!("FAILED_PRECONDITION"))
        );
        let why = v["error"]["message"].as_str().unwrap();
        assert!(why.contains(want), "{why}");
        let its_own = want != "cannot be read";
        assert_eq!(why.contains(&volume.to_string()), its_own, "{why}");
        assert_eq!(e.phase().await, "active", "{why}");
        assert_eq!(e.web_uid().await, uid);
        assert_eq!(e.project_key(uid).await, None);
        assert_eq!(e.of_web().await, left);
        let (uri, body) = creates().swap_remove(3);
        assert_eq!(e.call("POST", &uri, Some(body)).await.0, 200);
        e.ok("DELETE", &one(&uri)).await;
        assert_eq!(e.of_web().await, left);
    }
    e.volume_key(volume, Value::Null).await;
    e.ok("DELETE", &delete_of(uid)).await;
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// A project whose key record cannot be read is not deleted: an internal error, its reason in the
/// log only, and the project stays marked. The delete sent again once the record is right goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_stopped_by_damage_stays_marked_and_goes_on() {
    let e = Env::with_project().await;
    let uid = e.web_uid().await;
    let at = uid.to_string();
    e.put("keys", &["projects", &at], &json!({"v": 9})).await;
    let (s, why) = e.answer("DELETE", &delete_of(uid)).await;
    assert_eq!((s, why.as_str()), (500, "internal error"));
    assert_eq!(e.phase().await, "deleting");
    assert_eq!(e.project_key(uid).await, Some(json!({"v": 9})));
    e.remove(&format!("keys/projects/{uid}")).await;
    e.ok("DELETE", &delete_of(uid)).await;
    e.store.shutdown().await.unwrap();
}

/// An end whose answer did not come is not a refusal: the project may be gone, so the delete writes
/// nothing more and does not put it back. Sent again, it ends well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_whose_answer_is_lost_is_not_put_back() {
    let mut e = Env::with_project().await;
    let uid = e.web_uid().await;
    e.leave_operations(1).await;
    // As a delete cut after its mark, so that the end is this one's only write.
    e.set_state(Some(uid), true).await;
    let second = std::time::Duration::from_secs(1);
    let hasty = e.store.clone().with_timeouts(10 * second, second);
    let hasty = testing::both_sides(testing::state(&hasty, e._dir.path()));
    let app = std::mem::replace(&mut e.app, hasty);
    let at = Key::new("keys", ["projects", &uid.to_string()]).unwrap();
    let (reached, release) = e.store.pause_after_next_get(at);
    let writes = e.store.op_counts().1;
    let stall = async {
        reached.await.unwrap();
        let until = tokio::time::Instant::now() + 4 * second;
        e.store.stall_apply_until(until).unwrap();
        release.send(()).unwrap();
    };
    let uri = delete_of(uid);
    let ((s, _), ()) = tokio::join!(e.answer("DELETE", &uri), stall);
    assert_eq!(s, 503);
    assert_eq!(
        e.store.op_counts().1,
        writes + 1,
        "the end, and no put back"
    );
    e.app = app;
    // Answered once the end, which was on its way, is applied.
    let (s, why) = loop {
        match e.answer("DELETE", &delete_of(uid)).await {
            (503, _) => {}
            other => break other,
        }
    };
    assert_eq!((s, why.as_str()), (404, "orgs/acme/projects/web not found"));
    assert!(e.project_key(uid).await.is_some());
    assert_eq!(e.of_web().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

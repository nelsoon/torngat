//! What is made in a project is made in the project the request saw, which exists and is not being
//! deleted (#555), through the API and against a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::{router, testing};
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

const WEB: &str = "/v1/orgs/acme/projects/web";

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

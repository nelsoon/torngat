//! A node's roles come only from an administrator: a node that joined has none and gets no
//! instance; `compute`, set through the API, makes the scheduler place on it, and taking it away
//! places nothing new and stops nothing; nothing a node reports sets or keeps a role.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Env, env, n};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tonic::transport::Channel;
use torngat_agent::{AgentConfig, FakeRuntime, NodeKey, Runtime};
use torngat_api::node::{Node, Role};
use torngat_apiserver::testing::{TOKEN, state};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RegisterRequest;
use torngat_proto::v1::control_client::ControlClient;
use tower::ServiceExt;

const DAY: time::Duration = time::Duration::hours(24);
const BASE: &str = "/v1/orgs/acme/projects/web/instances";

async fn call(
    api: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TOKEN}"));
    let req = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            b.body(Body::from(v.to_string())).unwrap()
        }
        None => b.body(Body::empty()).unwrap(),
    };
    let r = api.clone().oneshot(req).await.unwrap();
    let s = r.status();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// A node that really joined (token, CSR, certificate) and runs an agent on `runtime`.
async fn join_and_run(e: &Env, name: &str, runtime: FakeRuntime) -> AgentConfig {
    let text = e.token(None, DAY, None).await;
    let key = torngat_pki::ca::node_key().unwrap().serialize_pem();
    let creds = torngat_agent::join::join(
        &e.join,
        &text,
        &n(name),
        &NodeKey::File(key.as_bytes().to_vec()),
        false,
        torngat_agent::inventory::DiskProtection::NoMarker,
    )
    .await
    .unwrap();
    let cfg = AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: creds.ca_pem.into_bytes(),
        cert_pem: creds.cert_chain_pem.into_bytes(),
        key: NodeKey::File(key.into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
    };
    tokio::spawn(torngat_agent::run(
        cfg.clone(),
        runtime,
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    e.wait_active(name).await;
    cfg
}

async fn stored(e: &Env, node: &str) -> Node {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&v.value).unwrap()
}

/// Sets `node`'s roles through the API, as `torngat node set-roles` does: read again if a
/// registration changed the node in between (409).
async fn set_roles(api: &axum::Router, node: &str, roles: Value) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{node}");
    let mut last = (StatusCode::CONFLICT, Value::Null);
    for _ in 0..4 {
        let (s, cur) = call(api, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::OK);
        let mut spec = cur["spec"].clone();
        spec["roles"] = roles.clone();
        let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
        last = call(api, "PATCH", &uri, Some(body)).await;
        if last.0 != StatusCode::CONFLICT {
            break;
        }
    }
    last
}

async fn register(c: &mut ControlClient<Channel>, status: Value) -> Result<(), tonic::Status> {
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
    })
    .await
    .map(|_| ())
}

async fn create_instance(api: &axum::Router, id: &str) {
    let (s, v) = call(
        api,
        "POST",
        &format!("{BASE}?instance_id={id}"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn on_node(api: &axum::Router, id: &str) -> Option<String> {
    let (s, v) = call(api, "GET", &format!("{BASE}/{id}"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["status"]["node"].as_str().map(str::to_owned)
}

async fn placed_on(api: &axum::Router, id: &str, node: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while on_node(api, id).await.as_deref() != Some(node) {
        assert!(Instant::now() < deadline, "{id} was not placed on {node}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The scheduler passes every 100 ms: this long is many passes.
async fn several_passes() {
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_node_has_no_role_until_an_administrator_gives_compute() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::router(state(&e.store, dir.path()));
    let runtime = FakeRuntime::default();
    join_and_run(&e, "n2", runtime.clone()).await;
    assert!(stored(&e, "n2").await.spec.roles.is_empty());

    // Nothing is placed on a node without a role.
    create_instance(&api, "vm-1").await;
    several_passes().await;
    assert_eq!(on_node(&api, "vm-1").await, None);
    assert!(runtime.running().await.is_empty());

    // With `compute` it is.
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    placed_on(&api, "vm-1", "n2").await;

    // `compute` is not taken away while the instance is on the node: it keeps running. (Taking
    // `compute` away with an instance running used to be allowed here; the agreed behaviour is
    // now that it means draining the node, which does not exist yet.)
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    assert_eq!(on_node(&api, "vm-1").await.as_deref(), Some("n2"));
    several_passes().await;
    assert_eq!(runtime.running().await.len(), 1);

    // Once the instance is deleted and gone, it is allowed, and a new instance stays pending.
    let (s, v) = call(&api, "DELETE", &format!("{BASE}/vm-1"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, _) = call(&api, "GET", &format!("{BASE}/vm-1"), None).await;
        if s == StatusCode::NOT_FOUND {
            break;
        }
        assert!(Instant::now() < deadline, "vm-1 was never removed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    create_instance(&api, "vm-2").await;
    several_passes().await;
    assert_eq!(on_node(&api, "vm-2").await, None);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_cannot_carry_or_keep_roles() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::router(state(&e.store, dir.path()));
    let cfg = join_and_run(&e, "n2", FakeRuntime::default()).await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    // Whether it is refused or its extra fields ignored, the node still has no role.
    let tries = [
        json!({"agent_version": "9.9.9", "roles": ["compute"]}),
        json!({"agent_version": "9.9.9", "spec": {"roles": ["compute", "controller"]}}),
    ];
    for t in tries {
        let _ = register(&mut c, t.clone()).await;
        assert!(stored(&e, "n2").await.spec.roles.is_empty(), "{t:?}");
    }

    // A role an administrator gave is kept by the node's later registrations, with or without
    // what it says about roles.
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for (i, t) in [
        json!({"agent_version": "9.9.9"}),
        json!({"agent_version": "9.9.10", "roles": []}),
        json!({"agent_version": "9.9.11", "spec": {"roles": []}}),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = register(&mut c, t.clone()).await;
        let node = stored(&e, "n2").await;
        assert_eq!(node.spec.roles, [Role::Compute].into(), "try {i}");
    }
    e.store.shutdown().await.unwrap();
}

/// A node's boot check is server-set (`docs/SECURITY-NOTES.md`, **boot proof**): what a node
/// reports of it is never stored with the node, so the API shows only the controller's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_cannot_set_a_boot_check() {
    let e = env(Vec::new(), false).await;
    let cfg = join_and_run(&e, "n2", FakeRuntime::default()).await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let claim = json!({"agent_version": "9.9.9", "boot": {"time": "2026-12-01T10:00:00Z",
        "result": "passed", "pcr7": "00".repeat(32), "pcr11": "00".repeat(32)}});
    register(&mut c, claim).await.unwrap();
    let node = stored(&e, "n2").await;
    assert_eq!(node.status.agent_version.as_deref(), Some("9.9.9"));
    assert_eq!(node.status.boot, None);
    e.store.shutdown().await.unwrap();
}

//! A node's target host version is set only by an administrator, through the API; a node reads
//! its own through `GetHostTarget` and nothing it sends changes it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{env, n, node_cfg};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tonic::Code;
use tonic::transport::Channel;
use torngat_api::node::Node;
use torngat_apiserver::testing::{admin, state};
use torngat_proto::API_VERSION;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{HostTargetRequest, RegisterRequest};
use tower::ServiceExt;

async fn call(
    api: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .extension(admin());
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

/// Sets (`Some`) or clears (`None`) `node`'s target through the API, as `torngat node
/// set-host-version` does.
async fn set_target(api: &axum::Router, node: &str, version: Option<&str>) {
    let uri = format!("/v1/platform/nodes/{node}");
    let (s, cur) = call(api, "GET", &uri, None).await;
    assert_eq!(s, StatusCode::OK);
    let mut spec = cur["spec"].clone();
    // The explicit clear is the empty string.
    spec["host_version"] = json!(version.unwrap_or(""));
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let (s, v) = call(api, "PATCH", &uri, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn stored(e: &common::Env, node: &str) -> Node {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&v.value).unwrap()
}

/// What the node sees, as the agent's client function returns it.
async fn answer(cfg: &torngat_agent::AgentConfig) -> torngat_agent::host::Target {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    torngat_agent::host::target(&mut c).await.unwrap()
}

async fn target(cfg: &torngat_agent::AgentConfig) -> Option<String> {
    answer(cfg).await.version.map(|v| v.to_string())
}

async fn register(c: &mut ControlClient<Channel>, status: &Value) -> Result<(), tonic::Status> {
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(status).unwrap(),
        ..Default::default()
    })
    .await
    .map(|_| ())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_reads_its_own_target_and_no_other() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let n1 = node_cfg(&e, "n1", "active").await;
    let n2 = node_cfg(&e, "n2", "active").await;

    // No target: the answer is empty on the wire, `None` for the agent.
    let mut c1 = torngat_agent::connect(&n1).await.unwrap();
    let r = c1.get_host_target(HostTargetRequest {}).await.unwrap();
    assert_eq!(r.into_inner().version, "");
    assert_eq!(target(&n1).await, None);

    // Each node gets its own, and the other's change does not reach it.
    set_target(&api, "n1", Some("2026.2.0")).await;
    assert_eq!(target(&n1).await.as_deref(), Some("2026.2.0"));
    assert_eq!(target(&n2).await, None);
    set_target(&api, "n2", Some("2026.3.1")).await;
    assert_eq!(target(&n1).await.as_deref(), Some("2026.2.0"));
    assert_eq!(target(&n2).await.as_deref(), Some("2026.3.1"));
    let r = c1.get_host_target(HostTargetRequest {}).await.unwrap();
    assert_eq!(r.into_inner().version, "2026.2.0");

    // Cleared, it is gone for that node only.
    set_target(&api, "n1", None).await;
    assert_eq!(target(&n1).await, None);
    assert_eq!(target(&n2).await.as_deref(), Some("2026.3.1"));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_carries_the_generation_of_the_record() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let n1 = node_cfg(&e, "n1", "active").await;
    let g0 = answer(&n1).await.generation;
    assert_eq!(g0, stored(&e, "n1").await.metadata.generation);
    // Each change of the setting (set, replace, clear) moves it, and the answer says which
    // record it was read at.
    let mut seen = vec![g0];
    for v in [Some("2026.2.0"), Some("2026.2.1"), None] {
        set_target(&api, "n1", v).await;
        let a = answer(&n1).await;
        assert_eq!(a.version.map(|v| v.to_string()).as_deref(), v);
        assert_eq!(a.generation, stored(&e, "n1").await.metadata.generation);
        assert!(a.generation > *seen.last().unwrap(), "{seen:?} {a:?}");
        seen.push(a.generation);
    }
    // Asking again changes nothing.
    assert_eq!(answer(&n1).await.generation, *seen.last().unwrap());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_target_is_refused_to_a_caller_that_is_not_a_node_in_service() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));

    // A certificate of the cluster's CA for a key no node was enrolled with: as for every
    // control call, refused.
    let issued = e.ca.issue_node(&n("ghost")).unwrap();
    let ghost = torngat_agent::AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    };
    let mut c = torngat_agent::connect(&ghost).await.unwrap();
    let denied = c.get_host_target(HostTargetRequest {}).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied, "{denied}");

    // Enrolled, but not registered yet (`joining`, or no record: an identity an earlier release
    // left), or being removed: the same refusal as a volume key's. (#167 PR 6, owner's decision
    // Q266 a: the phase `failed` is gone, and with it its row.)
    for (name, phase) in [("n1", "decommissioned"), ("n3", "joining")] {
        let cfg = node_cfg(&e, name, phase).await;
        let mut c = torngat_agent::connect(&cfg).await.unwrap();
        let denied = c.get_host_target(HostTargetRequest {}).await.unwrap_err();
        assert_eq!(denied.code(), Code::FailedPrecondition, "{phase}: {denied}");
    }
    // A record that still says `failed` (written by an earlier release) cannot be read: it is
    // refused too, as a record that does not decode (`INTERNAL`), never served (fails closed).
    let cfg = node_cfg(&e, "n2", "failed").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let denied = c.get_host_target(HostTargetRequest {}).await.unwrap_err();
    assert_eq!(denied.code(), Code::Internal, "{denied}");
    let issued = e.ca.issue_node(&n("n4")).unwrap();
    torngat_controller::identity::enroll(
        &e.store,
        &n("n4"),
        &issued
            .identity(torngat_pki::KeyStorage::File, common::node_uid("n4"))
            .unwrap(),
    )
    .await
    .unwrap();
    let unregistered = torngat_agent::AgentConfig {
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        ..ghost
    };
    let mut c = torngat_agent::connect(&unregistered).await.unwrap();
    let denied = c.get_host_target(HostTargetRequest {}).await.unwrap_err();
    assert_eq!(denied.code(), Code::FailedPrecondition, "{denied}");

    // The agent takes only a release version from the answer.
    let cfg = node_cfg(&e, "n5", "active").await;
    set_target(&api, "n5", Some("2026.2.0")).await;
    let key = torngat_controller::keys::node(&n("n5")).unwrap();
    let cur = e.store.get(&key).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&cur.value).unwrap();
    v["spec"]["host_version"] = json!("2026.02.0");
    e.store
        .put(
            key,
            serde_json::to_vec(&v).unwrap(),
            torngat_store::Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    assert!(torngat_agent::host::target(&mut c).await.is_err());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_cannot_set_change_or_clear_the_target() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    // Whether a report is refused or its extra fields ignored, a node without a target has none
    // afterwards, and one with a target keeps exactly it. Register must not refuse them all (or
    // the test would pass for nothing): a body it accepts changes what it does write, the
    // reported agent version.
    let tries = [
        json!({"agent_version": "9.9.1", "host_version": "2026.9.0"}),
        json!({"agent_version": "9.9.2", "spec": {"host_version": "2026.9.0"}}),
        json!({"agent_version": "9.9.3", "host": {"os_version": "2026.9.0"}}),
        json!({"agent_version": "9.9.4", "host_version": null, "spec": {}}),
    ];
    for round in 0..2 {
        let mut accepted = 0;
        for t in &tries {
            if register(&mut c, t).await.is_ok() {
                accepted += 1;
                let node = stored(&e, "n1").await;
                assert_eq!(
                    node.status.agent_version,
                    t["agent_version"].as_str().map(Into::into)
                );
            }
            let node = stored(&e, "n1").await;
            let want = (round == 1).then_some("2026.2.0");
            assert_eq!(node.spec.host_version.as_deref(), want, "{t}");
        }
        assert!(accepted > 0, "Register refused every body");
        if round == 0 {
            set_target(&api, "n1", Some("2026.2.0")).await;
        }
    }
    assert_eq!(target(&cfg).await.as_deref(), Some("2026.2.0"));
    e.store.shutdown().await.unwrap();
}

/// The stage command's own client of the target, `ControllerTargets`, as it reaches a controller:
/// the target an administrator set, none, and a controller it cannot reach (a failure, not "an old
/// controller": that mapping of `UNIMPLEMENTED` is tested with the code, `system::tests`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stage_commands_client_reads_the_target() {
    use torngat_agent::stage::TargetSource;
    use torngat_agent::stage::system::ControllerTargets;
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let mut client = ControllerTargets(cfg.clone());
    let none = client.fetch().await.unwrap();
    assert_eq!(none.version, None);
    set_target(&api, "n1", Some("2026.2.0")).await;
    let set = client.fetch().await.unwrap();
    assert_eq!(
        set.version.map(|v| v.to_string()).as_deref(),
        Some("2026.2.0")
    );
    // A controller that does not answer is a failure to learn the target, not an old controller.
    let mut gone = cfg.clone();
    gone.controller_url = "https://127.0.0.1:1".into();
    let r = ControllerTargets(gone).fetch().await;
    assert!(
        matches!(r, Err(torngat_agent::stage::TargetError::Failed(_))),
        "{r:?}"
    );
    e.store.shutdown().await.unwrap();
}

/// An explicit clear (`"host_version": ""`) on a node that has no target, without an etag: the
/// code accepts it as a no-op (it changes nothing, so no etag is needed), and the node still has
/// no target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clear_without_an_etag_on_a_node_with_no_target_is_accepted_and_changes_nothing() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = node_cfg(&e, "n1", "active").await;
    let uri = "/v1/platform/nodes/n1";
    let (s, cur) = call(&api, "GET", uri, None).await;
    assert_eq!(s, StatusCode::OK);
    let mut spec = cur["spec"].clone();
    spec["host_version"] = json!("");
    let (s, v) = call(&api, "PATCH", uri, Some(json!({"spec": spec}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], Value::Null, "{v}");
    assert_eq!(stored(&e, "n1").await.spec.host_version, None);
    assert_eq!(target(&cfg).await, None);
    e.store.shutdown().await.unwrap();
}

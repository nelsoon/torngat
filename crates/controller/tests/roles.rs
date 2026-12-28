//! A node's roles come only from an administrator: a node that joined has none and gets no
//! instance; `compute`, set through the API, makes the scheduler place on it, and taking it away
//! places nothing new and stops nothing; nothing a node reports sets or keeps a role. The
//! automatic setup, an administrator's setting, gives its roles to a new node at its join only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Env, env, n};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tonic::transport::Channel;
use torngat_agent::{AgentConfig, FakeRuntime, NodeKey, Runtime, Stopped};
use torngat_api::node::{Node, Role};
use torngat_apiserver::testing::{admin, state};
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

/// A node that really joined (token, CSR, certificate) and runs an agent, on `runtime` while the roles
/// it keeps and its instances have it run guests, else on none, as `torngatd` chooses it. An agent with a
/// runtime that its roles do not give it ends at each comparison, and soon has no sync stream left to
/// open (#139).
async fn join_and_run(e: &Env, name: &str, runtime: FakeRuntime) -> AgentConfig {
    let cfg = joined(e, name).await;
    // As `torngatd` runs it, keeping its roles and started again when they change: it reports
    // its compute side, without which its `compute` takes no instance (#167 PR 6). At most 8
    // times: a test whose agent keeps stopping fails on that and does not spin.
    let kept = common::keeping(e, cfg.clone(), name);
    let dir = kept.follow.as_ref().unwrap().dir.clone();
    tokio::spawn(async move {
        for _ in 0..8 {
            let roles = torngat_agent::roles::read(&dir);
            let guests = torngat_agent::roles::guests(roles.as_ref(), &runtime.instances_kept());
            let runtime = guests.run().then(|| runtime.clone());
            if start(&kept, runtime).await.ok() != Some(Stopped::Roles) {
                return;
            }
        }
        panic!("the agent stopped for new roles 8 times");
    });
    e.wait_active(name).await;
    cfg
}

/// The configuration of a node that really joined (token, CSR, certificate); no agent runs yet.
async fn joined(e: &Env, name: &str) -> AgentConfig {
    let text = e.token(None, DAY, None).await;
    joined_with(e, name, &text).await.unwrap()
}

/// [`joined`], with the join token `text`: the join's refusal, if it is refused.
async fn joined_with(
    e: &Env,
    name: &str,
    text: &str,
) -> Result<AgentConfig, torngat_agent::join::JoinError> {
    let key = torngat_pki::ca::node_key().unwrap().serialize_pem();
    let creds = torngat_agent::join::join(
        &e.join,
        text,
        &n(name),
        &NodeKey::File(key.as_bytes().to_vec()),
        false,
        torngat_agent::inventory::DiskProtection::NoMarker,
    )
    .await?;
    Ok(AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: creds.ca_pem.into_bytes(),
        cert_pem: creds.cert_chain_pem.into_bytes(),
        key: NodeKey::File(key.into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    })
}

/// `cfg` as `torngatd` runs its agent: it keeps its roles (and its list and fence) in `dir`.
fn keeping(cfg: &AgentConfig, name: &str, dir: &std::path::Path) -> AgentConfig {
    AgentConfig {
        follow: Some(torngat_agent::controllers::Follow {
            node: name.into(),
            dir: dir.to_path_buf(),
            own: None,
            loopback: true,
            member: false,
            speaks: torngat_proto::protocol::Speaks::THIS_RELEASE,
        }),
        ..cfg.clone()
    }
}

/// The agent of `cfg` on `runtime` (`None`: the node constructed no guest path, as `torngatd`
/// does without `compute`), on a host root of its own with hardware acceleration
/// ([`common::host_root`]).
fn start<R: Runtime>(cfg: &AgentConfig, runtime: R) -> tokio::task::JoinHandle<Stopped> {
    tokio::spawn(common::run_on(
        cfg.clone(),
        runtime,
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ))
}

/// The roles the node keeps in `dir`, as written.
fn kept_roles(dir: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(dir.join(torngat_agent::roles::ROLES_FILE)).ok()
}

/// Waits until the node keeps `want` in `dir`.
async fn keeps(dir: &std::path::Path, want: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while kept_roles(dir).as_deref() != Some(want) {
        assert!(
            Instant::now() < deadline,
            "the node keeps {:?}, not {want}",
            kept_roles(dir)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the agent `h` ends, which it does only when it must start again.
async fn ends(h: tokio::task::JoinHandle<Stopped>) -> Stopped {
    ends_within(h, Duration::from_secs(15)).await
}

/// Waits until the agent `h` ends, for at most `limit`.
async fn ends_within(h: tokio::task::JoinHandle<Stopped>, limit: Duration) -> Stopped {
    tokio::time::timeout(limit, h)
        .await
        .unwrap_or_else(|_| panic!("the agent ends within {limit:?}"))
        .unwrap()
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

/// Changes `node`'s spec through the API with its etag, as `torngat node` does: read again while
/// other writes (the node's own reports) move it, which answers 409. Any other answer is the result,
/// and so is a 409 that lasts.
async fn change_node(
    api: &axum::Router,
    node: &str,
    change: impl Fn(&mut Value),
) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{node}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, cur) = call(api, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::OK);
        let mut spec = cur["spec"].clone();
        change(&mut spec);
        let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
        let answer = call(api, "PATCH", &uri, Some(body)).await;
        if answer.0 != StatusCode::CONFLICT || Instant::now() >= deadline {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Sets `node`'s roles through the API.
async fn set_roles(api: &axum::Router, node: &str, roles: Value) -> (StatusCode, Value) {
    change_node(api, node, |spec| spec["roles"] = roles.clone()).await
}

async fn register(c: &mut ControlClient<Channel>, status: Value) -> Result<(), tonic::Status> {
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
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
    let path = format!("/v1/platform/placement/instances?org=acme&project=web&name={id}");
    let (s, v) = call(api, "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["name"], id, "{v}");
    v["items"][0]["node"].as_str().map(str::to_owned)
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
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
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

    // `compute` taken away while the instance is on the node opens its removal, which stops
    // nothing (owner's decisions Q28 a, Q228 a, #240 RR-6): it stays on the node and keeps
    // running. Given back, the removal is cancelled.
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["role_removals"][0]["role"], "compute", "{v}");
    assert_eq!(on_node(&api, "vm-1").await.as_deref(), Some("n2"));
    several_passes().await;
    assert_eq!(on_node(&api, "vm-1").await.as_deref(), Some("n2"));
    assert_eq!(runtime.running().await.len(), 1);
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");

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
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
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
    // No agent runs: its own report would take the claim's place before it is read (#139).
    let cfg = joined(&e, "n2").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let claim = json!({"agent_version": "9.9.9", "boot": {"time": "2026-12-01T10:00:00Z",
        "result": "passed", "pcr7": "00".repeat(32), "pcr11": "00".repeat(32)}});
    register(&mut c, claim).await.unwrap();
    let node = stored(&e, "n2").await;
    assert_eq!(node.status.agent_version.as_deref(), Some("9.9.9"));
    assert_eq!(node.status.boot, None);
    e.store.shutdown().await.unwrap();
}

/// Roles of a node record, as the node is told them (`NodeRoles`, version 1).
fn told(roles: &[&str]) -> String {
    format!(r#"{{"version":1,"roles":{}}}"#, json!(roles))
}

/// Waits until `runtime` runs an instance.
async fn runs_one(runtime: &FakeRuntime) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while runtime.running().await.is_empty() {
        assert!(Instant::now() < deadline, "the instance was never started");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A node that joined has no role, keeps that, and runs no guest path; once an administrator
/// gives it `compute` it keeps the new roles and its agent ends, to start again with its guest
/// paths, which `torngatd` reads from what it kept. Instances are then placed and started on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_runs_its_guest_paths_once_it_is_told_compute() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    keeps(data.path(), &told(&[])).await;
    assert!(!torngat_agent::roles::compute(data.path()));
    several_passes().await;
    assert!(!first.is_finished(), "nothing to start again for");

    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    assert_eq!(kept_roles(data.path()), Some(told(&["compute"])));
    // What `torngatd` reads to start it again.
    assert!(torngat_agent::roles::compute(data.path()));

    let runtime = FakeRuntime::default();
    let again = start(&cfg, Some(runtime.clone()));
    create_instance(&api, "vm-1").await;
    placed_on(&api, "vm-1", "n2").await;
    runs_one(&runtime).await;
    assert!(!again.is_finished(), "the same roles: it runs on");
    e.store.shutdown().await.unwrap();
}

/// `compute` lost with an instance on the node (the scheduler's race with an administrator, or a
/// hostile leader of the node's cluster): written straight to the store, past the API's check.
/// The leader's removal pass opens its removal (#240 RR-6), told to the node with its roles. The
/// node keeps the roles and its guest paths while the instance is there: it stops nothing and
/// runs on. Once the instance is deleted and gone, its agent ends, to start again without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_without_compute_stop_no_instance() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let second = start(&cfg, Some(runtime.clone()));
    create_instance(&api, "vm-1").await;
    placed_on(&api, "vm-1", "n2").await;
    runs_one(&runtime).await;

    // `compute` taken away in the store itself, the instance still on the node.
    let mut node = stored(&e, "n2").await;
    node.spec.roles.clear();
    e.store
        .put(
            torngat_controller::keys::node(&n("n2")).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    // The leader's removal pass opens removal 1 (an instance is assigned to the node), told
    // with the roles.
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    several_passes().await;
    assert!(
        !second.is_finished(),
        "an instance remains: the guest paths stay"
    );
    assert_eq!(runtime.running().await.len(), 1, "stopped by nothing");

    // Deleted: the agent stops it and the controller removes it; with none left, the agent ends
    // to drop its guest paths.
    let (s, v) = call(&api, "DELETE", &format!("{BASE}/vm-1"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(second).await, Stopped::Roles);
    assert!(runtime.running().await.is_empty());
    assert!(!guests(data.path(), &runtime), "started again without them");
    e.store.shutdown().await.unwrap();
}

/// Waits until instance `id` is in `phase`; returns it.
async fn in_phase(api: &axum::Router, id: &str, phase: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, v) = call(api, "GET", &format!("{BASE}/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        if v["status"]["phase"] == phase {
            return v;
        }
        assert!(Instant::now() < deadline, "{id} never {phase}: {v}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Asks through the API that instance `id` is started or stopped, once the operation before is done.
async fn power(api: &axum::Router, id: &str, state: &str) {
    let method = match state {
        "running" => "start",
        "stopped" => "stop",
        _ => panic!("{state}"),
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, v) = call(api, "POST", &format!("{BASE}/{id}:{method}"), None).await;
        if s == StatusCode::OK {
            assert_eq!(v["verb"], method, "{v}");
            return;
        }
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert!(Instant::now() < deadline, "{id} is never free: {v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Puts instance `id` of `acme/web` on `node`, `scheduled`, in the store itself, as the
/// scheduler's race would.
async fn put_on(e: &Env, id: &str, node: &str) {
    put_as(e, id, node, |_| {}).await;
}

/// [`put_on`], the record changed by `change` before.
async fn put_as(
    e: &Env,
    id: &str,
    node: &str,
    change: impl Fn(&mut torngat_api::compute::Instance),
) {
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let key = torngat_controller::keys::instance(&scope, &n(id)).unwrap();
    let mut vm: torngat_api::compute::Instance =
        serde_json::from_slice(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
    change(&mut vm);
    vm.status.node = Some(n(node));
    // On the node by its id, as the scheduler places it (#181).
    vm.status.node_uid = Some(stored(e, node).await.metadata.uid);
    vm.status.phase = torngat_api::compute::InstancePhase::Scheduled;
    vm.metadata.etag = None;
    e.store
        .put(
            key,
            serde_json::to_vec(&vm).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// Waits until instance `id` is gone.
async fn gone(api: &axum::Router, id: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while call(api, "GET", &format!("{BASE}/{id}"), None).await.0 != StatusCode::NOT_FOUND {
        assert!(Instant::now() < deadline, "{id} was never removed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A node whose `compute` is being removed (its kept roles lack it, instances remain) starts no
/// instance. A stopped one is taken off it by the leader's removal pass, so turned on again it is
/// placed nowhere; placed on the node all the same (as the scheduler's race would), it is not
/// started there, and the node reports why; nor is one placed on it since. A running one can
/// still be stopped and deleted, and once none remains its guest paths drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_compute_is_being_removed_starts_no_instance() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let second = start(&cfg, Some(runtime.clone()));
    for id in ["vm-1", "vm-2"] {
        create_instance(&api, id).await;
        in_phase(&api, id, "running").await;
    }
    power(&api, "vm-2", "stopped").await;
    in_phase(&api, "vm-2", "stopped").await;

    // `compute` taken away (#240 RR-6: its removal 1 opens, told to the node with its roles).
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    // A third, made now: no node has `compute`, so the scheduler places it nowhere. Made before,
    // the scheduler could place it on n2 first, and the write below would then overwrite the
    // node's report of it.
    create_instance(&api, "vm-3").await;

    // A stopped instance is taken off the node by the leader's removal pass (RR-6), so turned on
    // again it is not started there: no node has `compute`, and it is placed nowhere.
    let deadline = Instant::now() + Duration::from_secs(15);
    while on_node(&api, "vm-2").await.is_some() {
        assert!(Instant::now() < deadline, "vm-2 was never taken off n2");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    power(&api, "vm-2", "running").await;
    several_passes().await;
    assert_eq!(on_node(&api, "vm-2").await, None);
    let why = "this node's compute role is being removed";
    // Placed on the node all the same (as the scheduler's race would), the node does not start
    // it, and says why; nor one placed on it now.
    for id in ["vm-2", "vm-3"] {
        put_on(&e, id, "n2").await;
        let vm = in_phase(&api, id, "failed").await;
        assert!(
            vm["status"]["message"].as_str().unwrap().contains(why),
            "{vm}"
        );
    }
    assert_eq!(runtime.running().await.len(), 1, "only vm-1 runs");
    assert!(!second.is_finished());

    // The running one is still stopped and deleted on request; once the node has no instance of
    // its own the guest paths drop (the agent run ends, and starts again without them, as
    // `torngatd` does). The node then reports its compute side `off`, and the two it never
    // started, being deleted, are taken off it so that their deletes finish (owner's decision
    // Q268 a).
    power(&api, "vm-1", "stopped").await;
    in_phase(&api, "vm-1", "stopped").await;
    assert!(runtime.running().await.is_empty());
    for id in ["vm-1", "vm-2", "vm-3"] {
        let (s, v) = call(&api, "DELETE", &format!("{BASE}/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    assert_eq!(ends(second).await, Stopped::Roles);
    assert!(!guests(data.path(), &runtime));
    let third = start(&cfg, None::<FakeRuntime>);
    for id in ["vm-1", "vm-2", "vm-3"] {
        gone(&api, id).await;
    }
    third.abort();
    e.store.shutdown().await.unwrap();
}

/// `compute` given back to a node that held its starts: an instance it did not start (reported
/// failed) is started and reported running, without the agent starting again. (The stopped one is
/// taken off the node by the leader's removal pass, #240 RR-6; turned on, it is placed nowhere,
/// so it is put back on the node as the scheduler's race would, to be held there.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compute_given_back_starts_what_was_held() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let second = start(&cfg, Some(runtime.clone()));
    for id in ["vm-1", "vm-2"] {
        create_instance(&api, id).await;
        in_phase(&api, id, "running").await;
    }
    power(&api, "vm-2", "stopped").await;
    in_phase(&api, "vm-2", "stopped").await;
    let mut node = stored(&e, "n2").await;
    node.spec.roles.clear();
    e.store
        .put(
            torngat_controller::keys::node(&n("n2")).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while on_node(&api, "vm-2").await.is_some() {
        assert!(Instant::now() < deadline, "vm-2 was never taken off n2");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    power(&api, "vm-2", "running").await;
    several_passes().await;
    assert_eq!(on_node(&api, "vm-2").await, None, "no node has compute");
    put_on(&e, "vm-2", "n2").await;
    let vm = in_phase(&api, "vm-2", "failed").await;
    assert!(
        vm["status"]["message"]
            .as_str()
            .unwrap()
            .contains("this node's compute role is being removed"),
        "{vm}"
    );
    assert_eq!(runtime.running().await.len(), 1);

    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    in_phase(&api, "vm-2", "running").await;
    assert_eq!(on_node(&api, "vm-2").await.as_deref(), Some("n2"));
    assert_eq!(runtime.running().await.len(), 2);
    assert!(!second.is_finished(), "it ran its guest paths all along");
    e.store.shutdown().await.unwrap();
}

/// What [`Recording`] saw.
#[derive(Default)]
struct Seen {
    /// The names of the instances of its last pass.
    last: Option<Vec<String>>,
    /// The names and generations of the instances it was last to forget the others of.
    kept: Option<Vec<(String, u64)>>,
    /// While set, its passes are not done.
    refuses: bool,
    /// Its tables emptied since that pass.
    cleared: bool,
    /// Emptyings asked for.
    clears: u32,
    /// The first emptyings that fail.
    fails: u32,
}

/// A datapath that keeps what it was asked to do.
#[derive(Clone, Default)]
struct Recording(std::sync::Arc<std::sync::Mutex<Seen>>);

impl Recording {
    fn failing(fails: u32) -> Self {
        let r = Self::default();
        r.0.lock().unwrap().fails = fails;
        r
    }

    fn last(&self) -> Option<Vec<String>> {
        self.0.lock().unwrap().last.clone()
    }
}

impl torngat_agent::net::Network for Recording {
    async fn apply(
        &mut self,
        instances: &[torngat_api::compute::Instance],
        _: &torngat_api::network::NodeNetworks,
    ) -> bool {
        let mut seen = self.0.lock().unwrap();
        seen.last = Some(
            instances
                .iter()
                .map(|i| i.metadata.name.to_string())
                .collect(),
        );
        seen.cleared = false;
        !seen.refuses
    }

    fn forget_guests(&mut self, instances: &[torngat_api::compute::Instance]) {
        let each = instances
            .iter()
            .map(|i| (i.metadata.name.to_string(), i.metadata.generation));
        self.0.lock().unwrap().kept = Some(each.collect());
    }

    async fn clear(&mut self) -> Result<(), String> {
        let mut seen = self.0.lock().unwrap();
        seen.clears += 1;
        if seen.clears <= seen.fails {
            return Err("read-only".into());
        }
        seen.cleared = true;
        Ok(())
    }
}

/// The last instance gone on a node whose `compute` is being removed: its datapath gets a pass
/// without it (its metadata, user data included, leaves the table), then its tables are emptied,
/// before the agent starts again without its guest paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_instance_gone_leaves_the_datapath_before_the_restart() {
    let datapath = last_instance_gone(Recording::default()).await;
    let seen = datapath.0.lock().unwrap();
    assert_eq!(seen.last, Some(vec![]), "vm-1 left in the datapath");
    assert!(seen.cleared, "its tables emptied after its last pass");
    assert_eq!(seen.clears, 1);
}

/// Tables that cannot be emptied keep the agent with its guest paths: it tries again at its next
/// pass, and starts again without them only once they are emptied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tables_that_cannot_be_emptied_delay_the_restart() {
    let datapath = last_instance_gone(Recording::failing(1)).await;
    let seen = datapath.0.lock().unwrap();
    assert!(seen.cleared, "the restart waits for its tables emptied");
    assert_eq!(seen.clears, 2, "tried again until emptied, then no more");
}

/// A node whose tables cannot be emptied, given `compute` back before its restart, starts
/// instances again: what held its starts while it was to drop its guest paths goes with that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compute_given_back_while_the_tables_cannot_be_emptied_starts_instances() {
    let datapath = last_instance_gone_then(Recording::failing(u32::MAX), true).await;
    assert!(!datapath.0.lock().unwrap().cleared);
}

/// A node, `n2`, with `compute`, an agent that can be started again, and what it asks for.
struct Guests {
    e: Env,
    /// The API's, and the node's.
    dirs: (tempfile::TempDir, tempfile::TempDir),
    api: axum::Router,
    cfg: AgentConfig,
    runtime: FakeRuntime,
    datapath: Recording,
}

impl Guests {
    async fn new() -> Self {
        let e = env(Vec::new(), false).await;
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let api = torngat_apiserver::router(state(&e.store, dir.path()));
        let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
        let first = start(&cfg, None::<FakeRuntime>);
        e.wait_active("n2").await;
        let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(ends(first).await, Stopped::Roles);
        Self {
            e,
            dirs: (dir, data),
            api,
            cfg,
            runtime: FakeRuntime::default(),
            datapath: Recording::default(),
        }
    }

    fn agent(&self) -> tokio::task::JoinHandle<Stopped> {
        tokio::spawn(torngat_agent::run_kept(
            torngat_agent::Kept::with_host_root(common::host_root(&self.cfg)),
            self.cfg.clone(),
            Some(self.runtime.clone()),
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            torngat_agent::import::QemuImg::default(),
            self.datapath.clone(),
        ))
    }

    /// Creates instance `id`, which runs here; returns its uid.
    async fn runs(&self, id: &str) -> uuid::Uuid {
        create_instance(&self.api, id).await;
        let vm = in_phase(&self.api, id, "running").await;
        self.shows(&[id]).await;
        vm["metadata"]["uid"].as_str().unwrap().parse().unwrap()
    }

    /// Puts instance `id` here, to run, with a uid that ends as `uid`; returns its uid.
    async fn twin(&self, id: &str, uid: uuid::Uuid) -> uuid::Uuid {
        let mut other = *uid.as_bytes();
        other[0] ^= 1;
        let other = uuid::Uuid::from_bytes(other);
        // Stopped until its record is changed, so on no node.
        let body = json!({"spec": {"vcpus": 1, "memory_mib": 256, "power_state": "stopped"}});
        let path = format!("{BASE}?instance_id={id}");
        let (s, v) = call(&self.api, "POST", &path, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        put_as(&self.e, id, "n2", |vm| {
            vm.metadata.uid = other;
            vm.spec.power_state = torngat_api::compute::PowerState::Running;
        })
        .await;
        other
    }

    /// Waits until the last pass of the datapath had `want`.
    async fn shows(&self, want: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(15) + torngat_agent::STORAGE_RETRY;
        while self.datapath.last().is_none_or(|last| last != want) {
            assert!(Instant::now() < deadline, "{:?}", self.datapath.last());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Waits until `uid` was started `times`.
    async fn started(&self, uid: uuid::Uuid, times: u32) {
        let deadline = Instant::now() + Duration::from_secs(20) + torngat_agent::STORAGE_RETRY;
        while self.runtime.starts(uid) < times {
            assert!(Instant::now() < deadline, "not started {times} times");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Two instances whose uids end alike have one name for their interfaces on a node (#571). The one
/// that runs keeps it: the other is not started, says why and stays out of the datapath, also
/// after both were off (the node restarted): the one that ran here goes first, whatever their
/// order. Once it is gone, the other starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_never_takes_the_interfaces_of_another() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-2").await;
    let other = g.twin("vm-1", uid).await;
    let refused = in_phase(&g.api, "vm-1", "failed").await;
    let why = refused["status"]["message"].as_str().unwrap();
    assert_eq!(why, torngat_agent::runtime::INTERFACES_TAKEN);
    assert_eq!(g.runtime.running().await, [uid]);
    several_passes().await;
    g.shows(&["vm-2"]).await;

    running.abort();
    let _ = running.await;
    g.runtime.node_restarted();
    let running = g.agent();
    g.started(uid, 2).await;
    g.shows(&["vm-2"]).await;
    assert_eq!(g.runtime.starts(other), 0);

    let (s, v) = call(&g.api, "DELETE", &format!("{BASE}/vm-2"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    g.started(other, 1).await;
    in_phase(&g.api, "vm-1", "running").await;
    g.shows(&["vm-1"]).await;
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// An agent started again while the instance runs, which cannot learn at first what runs, leaves
/// the datapath as it is: it does not know whose the interfaces are. Once it can, it goes on, and
/// the one that runs still has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_datapath_waits_while_it_is_not_known_whose_an_interface_is() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-2").await;
    let other = g.twin("vm-1", uid).await;
    in_phase(&g.api, "vm-1", "failed").await;
    running.abort();
    let _ = running.await;

    g.runtime.unlisted(true);
    g.datapath.0.lock().unwrap().last = None;
    let looks = g.runtime.looks();
    let running = g.agent();
    let deadline = Instant::now() + Duration::from_secs(20) + torngat_agent::STORAGE_RETRY;
    // The first pass ended once the second began.
    while g.runtime.looks() < looks + 2 {
        assert!(Instant::now() < deadline, "no second pass");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(g.datapath.last(), None);

    g.runtime.unlisted(false);
    g.shows(&["vm-2"]).await;
    assert_eq!((g.runtime.starts(uid), g.runtime.starts(other)), (1, 0));
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// What the guest of an instance of before got from the metadata service (it can hold a key removed
/// since) is forgotten as a pass takes its view, also in one that does not get to the datapath: here
/// two instances have one name for their interfaces, and it is not known which runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_older_generation_gave_is_forgotten_before_the_rest_of_the_pass() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-1").await;
    g.twin("vm-2", uid).await;
    in_phase(&g.api, "vm-2", "failed").await;
    running.abort();
    let _ = running.await;
    power(&g.api, "vm-1", "stopped").await;
    let mut want = Vec::new();
    for id in ["vm-1", "vm-2"] {
        let (_, vm) = call(&g.api, "GET", &format!("{BASE}/{id}"), None).await;
        let generation = vm["metadata"]["generation"].as_u64().unwrap();
        assert!(id != "vm-1" || generation > 1, "{vm}");
        want.push((id.to_owned(), generation));
    }

    g.runtime.unlisted(true);
    g.datapath.0.lock().unwrap().last = None;
    let looks = g.runtime.looks();
    let running = g.agent();
    let deadline = Instant::now() + Duration::from_secs(20) + torngat_agent::STORAGE_RETRY;
    loop {
        let mut kept = g.datapath.0.lock().unwrap().kept.clone();
        // In no order that counts.
        kept.iter_mut().for_each(|k| k.sort());
        if kept.as_ref() == Some(&want) {
            break;
        }
        assert!(Instant::now() < deadline, "never told: {kept:?}, {want:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The first pass ended once the second began: it did not get to the datapath.
    while g.runtime.looks() < looks + 2 {
        assert!(Instant::now() < deadline, "no second pass");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(g.datapath.last(), None);
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// An instance no longer assigned to the node that does not stop keeps its interfaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unassigned_instance_that_does_not_stop_keeps_its_interfaces() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("nostop-1").await;
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let key = torngat_controller::keys::instance(&scope, &n("nostop-1")).unwrap();
    let any = torngat_store::Precondition::None;
    g.e.store.delete(key, any).await.unwrap();
    g.shows(&[]).await;
    let other = g.twin("vm-1", uid).await;
    in_phase(&g.api, "vm-1", "failed").await;
    several_passes().await;
    assert_eq!(g.runtime.running().await, [uid]);
    assert_eq!(g.runtime.starts(other), 0);
    g.shows(&[]).await;
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// A node whose `compute` is being removed says so of an instance it does not start, also while it
/// cannot list what runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compute_being_removed_is_said_while_what_runs_cannot_be_listed() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-1").await;
    let (s, v) = set_roles(&g.api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        g.dirs.1.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    g.runtime.unlisted(true);
    create_instance(&g.api, "vm-2").await;
    put_on(&g.e, "vm-2", "n2").await;
    let vm = in_phase(&g.api, "vm-2", "failed").await;
    let why = vm["status"]["message"].as_str();
    assert_eq!(why, Some(torngat_agent::runtime::COMPUTE_BEING_REMOVED));
    g.runtime.unlisted(false);
    several_passes().await;
    assert_eq!(g.runtime.running().await, [uid]);
    assert_eq!(g.runtime.starts(uid), 1);
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// An instance whose process ended is started again on a node where nothing else happens (#701),
/// and says so until it has run for a while. One that was stopped is not. A list of what runs that
/// fails is not taken for their end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_whose_process_ended_is_started_again() {
    // For a failure (#139): the agent's sessions, and the passes whose list failed.
    tracing_subscriber::fmt()
        .with_env_filter("torngat_agent=info")
        .with_test_writer()
        .init();
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-1").await;
    create_instance(&g.api, "vm-2").await;
    let vm = in_phase(&g.api, "vm-2", "running").await;
    let stopped = vm["metadata"]["uid"].as_str().unwrap().parse().unwrap();
    power(&g.api, "vm-2", "stopped").await;
    in_phase(&g.api, "vm-2", "stopped").await;
    // The passes of that change are over.
    several_passes().await;

    g.runtime.unlisted(true);
    let looks = g.runtime.looks();
    let deadline = Instant::now() + 4 * torngat_agent::STORAGE_RETRY;
    while g.runtime.looks() < looks + 2 {
        assert!(Instant::now() < deadline, "nothing looks at what runs");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, vm) = call(&g.api, "GET", &format!("{BASE}/vm-1"), None).await;
    assert_eq!(vm["status"]["phase"], "running", "{vm}");
    g.runtime.unlisted(false);

    g.runtime.ends(uid);
    let (api, looks, ended) = (g.api.clone(), g.runtime.looks(), Instant::now());
    let vm = tokio::spawn(async move { in_phase(&api, "vm-1", "starting").await }).await;
    let vm = vm.unwrap_or_else(|_| {
        let (starts, looks) = (g.runtime.starts(uid), g.runtime.looks() - looks);
        panic!(
            "{:?} after its end: {starts} starts, {looks} looks since",
            ended.elapsed()
        )
    });
    let why = vm["status"]["message"].as_str();
    assert_eq!(why, Some(torngat_agent::runtime::PROCESS_ENDED));
    g.started(uid, 2).await;
    // For the hold of its next start, doubled.
    tokio::time::sleep(2 * torngat_agent::STORAGE_RETRY).await;
    let vm = in_phase(&g.api, "vm-1", "running").await;
    assert!(vm["status"]["message"].as_str().is_none_or(str::is_empty));
    assert_eq!((g.runtime.starts(uid), g.runtime.starts(stopped)), (2, 1));
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// An instance that ends as soon as it started is started less and less often, however many
/// passes come between, and goes on saying why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_that_ends_again_and_again_is_started_less_often() {
    let g = Guests::new().await;
    let running = g.agent();
    create_instance(&g.api, "ends-1").await;
    let vm = in_phase(&g.api, "ends-1", "starting").await;
    let uid = vm["metadata"]["uid"].as_str().unwrap().parse().unwrap();
    g.started(uid, 2).await;
    let second = Instant::now();
    for i in 0..5 {
        let id = format!("vm-{i}");
        create_instance(&g.api, &id).await;
        in_phase(&g.api, &id, "running").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    g.started(uid, 3).await;
    // Held for 20 seconds from its second start, which was seen a moment after it was made.
    let held = second.elapsed();
    assert!(held > Duration::from_secs(18), "{held:?}");
    let (_, vm) = call(&g.api, "GET", &format!("{BASE}/ends-1"), None).await;
    assert_eq!(vm["status"]["phase"], "starting", "{vm}");
    let why = vm["status"]["message"].as_str();
    assert_eq!(why, Some(torngat_agent::runtime::PROCESS_ENDED));
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// An instance whose process ends while its node's `compute` is being removed is not started,
/// and says why. Given back, it is, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_that_ends_while_compute_is_removed_waits_for_it() {
    let g = Guests::new().await;
    let running = g.agent();
    let uid = g.runs("vm-1").await;
    let (s, v) = set_roles(&g.api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let removal =
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#;
    keeps(g.dirs.1.path(), removal).await;
    several_passes().await;

    g.runtime.ends(uid);
    let vm = in_phase(&g.api, "vm-1", "failed").await;
    let why = vm["status"]["message"].as_str();
    assert_eq!(why, Some(torngat_agent::runtime::COMPUTE_BEING_REMOVED));
    tokio::time::sleep(2 * torngat_agent::STORAGE_RETRY + Duration::from_secs(1)).await;
    assert_eq!(g.runtime.starts(uid), 1);

    let (s, v) = set_roles(&g.api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    in_phase(&g.api, "vm-1", "running").await;
    several_passes().await;
    assert_eq!(g.runtime.starts(uid), 2);
    assert!(!running.is_finished());
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// The names of an instance that was stopped stay taken until the datapath has removed its ports:
/// another whose uid ends alike is not started before, in the same pass or while that fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_names_of_a_stopped_instance_stay_taken_until_the_datapath_is_done() {
    let g = Guests::new().await;
    // The one that runs comes before the other in a pass, by name and by uid.
    let later = uuid::Uuid::now_v7();
    let first = g.twin("vm-1", later).await;
    let running = g.agent();
    in_phase(&g.api, "vm-1", "running").await;
    assert_eq!(g.twin("vm-2", first).await, later);
    in_phase(&g.api, "vm-2", "failed").await;

    g.datapath.0.lock().unwrap().refuses = true;
    power(&g.api, "vm-1", "stopped").await;
    in_phase(&g.api, "vm-1", "stopped").await;
    tokio::time::sleep(torngat_agent::STORAGE_RETRY + Duration::from_secs(2)).await;
    assert_eq!(g.runtime.starts(later), 0, "started with the other's ports");
    let vm = in_phase(&g.api, "vm-2", "failed").await;
    let why = vm["status"]["message"].as_str();
    assert_eq!(why, Some(torngat_agent::runtime::INTERFACES_TAKEN));

    g.datapath.0.lock().unwrap().refuses = false;
    g.started(later, 1).await;
    in_phase(&g.api, "vm-2", "running").await;
    running.abort();
    g.e.store.shutdown().await.unwrap();
}

/// What node `node` reported of its compute side, as stored.
async fn stored_compute(e: &Env, node: &str) -> Option<torngat_api::node::ComputeReport> {
    stored(e, node).await.status.compute
}

/// Waits until node `node`'s stored compute report is `want`.
async fn reports_compute(e: &Env, node: &str, want: torngat_api::node::ComputeReport) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let got = stored_compute(e, node).await;
        if got.as_ref() == Some(&want) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{node} reports {got:?}, not {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A compute report of `state`, `instances` and `unfinished` (no removal).
fn compute_report(
    state: torngat_api::node::ComputeState,
    instances: u64,
    unfinished: Option<&str>,
) -> torngat_api::node::ComputeReport {
    torngat_api::node::ComputeReport {
        state,
        instances: Some(instances),
        removal: None,
        swept: None,
        unfinished: unfinished.map(str::to_owned),
        error: None,
    }
}

/// RR-5 (#240): a forced sweep is a task beside the session, never a wait in its loop, which
/// keeps reading the stream: while the guests' step holds (as its 120 s would), the node takes
/// the roles the controller sends, and reports what it runs. The node here starts with roles kept
/// that carry a removal of `compute` forced (no controller of this release tells it one: that is
/// RR-6), so it sweeps from its start, as after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_does_not_hold_the_session_s_loop() {
    use torngat_api::node::ComputeState::Off;
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    std::fs::write(
        data.path().join(torngat_agent::roles::ROLES_FILE),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":true}]}"#,
    )
    .unwrap();
    let sweeper = torngat_agent::FakeSweeper::with_units(["torngat-vm-a.service"]);
    sweeper.hold();
    let agent = tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_sweeper(std::sync::Arc::new(sweeper.clone())),
        cfg.clone(),
        None::<FakeRuntime>,
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    e.wait_active("n2").await;
    // The roles of its record (none) are taken, then a change of them, during the sweep.
    keeps(data.path(), &told(&[])).await;
    let (s, v) = set_roles(&api, "n2", json!(["storage"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(data.path(), &told(&["storage"])).await;
    reports_compute(&e, "n2", compute_report(Off, 0, None)).await;
    assert_eq!(
        sweeper.steps(),
        [torngat_agent::sweep::FakeStep::Ask(
            torngat_agent::sweep::FORCED_STOP_GRACE
        )],
        "still in its guests' step"
    );
    // Released, it runs to its end in this run of the agent.
    sweeper.release();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sweeper.units().is_empty() {
        assert!(Instant::now() < deadline, "the sweep never ended");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!agent.is_finished());
    agent.abort();
    e.store.shutdown().await.unwrap();
}

/// RR-5 (#240): tables that cannot be emptied keep the node's part of the removal of `compute`
/// in progress: once its last instance is gone it reports them unfinished (held, no instance,
/// `unfinished: tables`), keeps its guest paths and tries again; emptied, the agent starts again
/// without them and the node reports itself off, with nothing unfinished.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tables_that_cannot_be_emptied_keep_the_removal_in_progress() {
    use torngat_api::node::ComputeState::{Active, Held, Off};
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let datapath = Recording::failing(u32::MAX);
    // On a host root with hardware acceleration ([`common::host_root`]), as every agent of these
    // tests that takes instances.
    let second = tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(common::host_root(&cfg)),
        cfg.clone(),
        Some(runtime.clone()),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        datapath.clone(),
    ));
    create_instance(&api, "vm-1").await;
    in_phase(&api, "vm-1", "running").await;
    reports_compute(&e, "n2", compute_report(Active, 1, None)).await;
    // Taken away with the instance on the node (#240 RR-6): its removal 1 opens, and the node is
    // told it with its roles and reports it.
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    let removing = |r: torngat_api::node::ComputeReport| torngat_api::node::ComputeReport {
        removal: Some(1),
        ..r
    };
    reports_compute(&e, "n2", removing(compute_report(Held, 1, None))).await;
    let (s, v) = call(&api, "DELETE", &format!("{BASE}/vm-1"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    reports_compute(&e, "n2", removing(compute_report(Held, 0, Some("tables")))).await;
    assert!(!second.is_finished(), "its guest paths are kept");
    // The tables can be emptied again: at its next try the agent starts again without them.
    datapath.0.lock().unwrap().fails = 0;
    assert_eq!(
        ends_within(
            second,
            Duration::from_secs(15) + torngat_agent::STORAGE_RETRY
        )
        .await,
        Stopped::Roles
    );
    let third = start(&cfg, None::<FakeRuntime>);
    reports_compute(&e, "n2", compute_report(Off, 0, None)).await;
    third.abort();
    e.store.shutdown().await.unwrap();
}

/// `compute` taken away while a pass starts the node's first instance (#503 PR 1): the restart is
/// decided when the node acts on its roles, after that pass, not when they arrive. The instance
/// then runs, so the node keeps its guest paths: its tables are not emptied and its agent does
/// not end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_that_arrive_during_a_start_restart_nothing_once_the_instance_runs() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    let datapath = Recording::default();
    let second = tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(common::host_root(&cfg)),
        cfg.clone(),
        Some(runtime.clone()),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        datapath.clone(),
    ));
    create_instance(&api, "vm-1").await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while runtime.holding() == 0 {
        assert!(Instant::now() < deadline, "the start of vm-1 never began");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Taken away while the start is held: the node keeps the new roles (the stream is read).
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    assert_eq!(runtime.holding(), 1, "the start is still held");
    hold.add_permits(100);
    runs_one(&runtime).await;
    several_passes().await;
    several_passes().await;
    assert_eq!(
        datapath.0.lock().unwrap().clears,
        0,
        "tables emptied under a running instance"
    );
    assert!(
        !second.is_finished(),
        "the agent ended for its roles with an instance running"
    );
    assert_eq!(runtime.running().await.len(), 1);
    e.store.shutdown().await.unwrap();
}

/// Owner's decision Q462 a (#503 PR 1): `compute` removed and its force started while a pass holds
/// a start. The hold is read right before each start, so that pass starts nothing more. The sweep
/// that runs meanwhile is not clean (a start was in flight): no `swept` goes out while that start
/// may still make a VM. The next sweep, after the start ended, stops its unit and reports swept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_force_during_a_start_holds_the_next_start_and_the_swept() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    let sweeper = torngat_agent::FakeSweeper::default();
    let kept = torngat_agent::Kept::with_host_root_and_sweeper(
        common::host_root(&cfg),
        std::sync::Arc::new(sweeper.clone()),
    );
    let held = kept.held_revisions().unwrap();
    let agent = tokio::spawn(torngat_agent::run_kept(
        kept,
        cfg.clone(),
        Some(runtime.clone()),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    // A first pass held at the start of vm-0; vm-1 and vm-2 come meanwhile, for the next pass.
    create_instance(&api, "vm-0").await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while runtime.holding() == 0 {
        assert!(Instant::now() < deadline, "the start of vm-0 never began");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut later = Vec::new();
    for id in ["vm-1", "vm-2"] {
        create_instance(&api, id).await;
        placed_on(&api, id, "n2").await;
        let (s, v) = call(&api, "GET", &format!("{BASE}/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let uid: uuid::Uuid = v["metadata"]["uid"].as_str().unwrap().parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while held(torngat_proto::v1::Kind::Instance, &uid.to_string()).is_none() {
            assert!(Instant::now() < deadline, "the node never read {id}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        later.push(uid);
    }
    // vm-0 starts (its VM unit runs), and the next pass holds at the start of vm-1 or vm-2.
    hold.add_permits(1);
    let deadline = Instant::now() + Duration::from_secs(15);
    while runtime.running().await.len() != 1 || runtime.holding() != 1 {
        assert!(
            Instant::now() < deadline,
            "the second pass never held a start"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sweeper.runs("torngat-vm-0.service");
    // `compute` taken away (its removal 1 opens), and that removal forced with no wait: the
    // leader's round starts the force.
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/platform/nodes/n2:forceRemoveRole",
        Some(json!({"role": "compute", "number": 1, "wait_seconds": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":true}]}"#,
    )
    .await;
    // The first sweep ends while the start is held: it is not clean, nothing is reported swept.
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sweeper
        .steps()
        .contains(&torngat_agent::sweep::FakeStep::Left)
    {
        assert!(Instant::now() < deadline, "the first sweep never ended");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Its outcome reported: swept, or not finished (`units`).
    let deadline = Instant::now() + Duration::from_secs(15);
    let first = loop {
        let c = stored_compute(&e, "n2").await;
        if let Some(c) = c.filter(|c| c.swept.is_some() || c.unfinished.is_some()) {
            break c;
        }
        assert!(
            Instant::now() < deadline,
            "the first sweep was never reported"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(first.swept, None, "swept while a start was in flight");
    assert_eq!(first.unfinished.as_deref(), Some("units"));
    let swept = || async { stored_compute(&e, "n2").await.and_then(|c| c.swept) };
    assert_eq!(runtime.holding(), 1, "the start is still held");
    // The start ends (its VM unit runs); that pass starts nothing more.
    hold.add_permits(100);
    sweeper.runs("torngat-vm-1.service");
    several_passes().await;
    several_passes().await;
    assert_eq!(
        later.iter().map(|u| runtime.starts(*u)).sum::<u32>(),
        1,
        "a start after the force in that pass"
    );
    // The next sweep sees no start: it stops the units, and the removal is reported swept.
    let deadline = Instant::now() + Duration::from_secs(40);
    while swept().await != Some(1) {
        assert!(Instant::now() < deadline, "never swept");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(sweeper.units().is_empty(), "swept with a VM unit running");
    agent.abort();
    e.store.shutdown().await.unwrap();
}

/// Runs the agent of a node with `compute` and an instance on `datapath`, then removes its
/// `compute` and its instance, and waits for the agent to end for its roles.
async fn last_instance_gone(datapath: Recording) -> Recording {
    last_instance_gone_then(datapath, false).await
}

/// [`last_instance_gone`]; with `give_back`, once a first emptying of its tables failed, gives
/// the node `compute` back instead and expects a new instance to run there, the agent going on.
async fn last_instance_gone_then(datapath: Recording, give_back: bool) -> Recording {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    // On a host root with hardware acceleration ([`common::host_root`]), as every agent of these
    // tests that takes instances.
    let second = tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(common::host_root(&cfg)),
        cfg.clone(),
        Some(runtime.clone()),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        datapath.clone(),
    ));
    create_instance(&api, "vm-1").await;
    in_phase(&api, "vm-1", "running").await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while datapath.last() != Some(vec!["vm-1".to_owned()]) {
        assert!(Instant::now() < deadline, "{:?}", datapath.last());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // `compute` taken away (#240 RR-6: its removal 1 opens, told to the node with its roles).
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    keeps(
        data.path(),
        r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
    )
    .await;
    let (s, v) = call(&api, "DELETE", &format!("{BASE}/vm-1"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut limit = Duration::from_secs(15);
    if datapath.0.lock().unwrap().fails > 0 {
        // Its first emptying failed: the agent goes on; its next try is a retry interval
        // (`STORAGE_RETRY`) away, within a wider limit.
        limit += torngat_agent::STORAGE_RETRY;
        let deadline = Instant::now() + Duration::from_secs(15);
        while datapath.0.lock().unwrap().clears == 0 {
            assert!(Instant::now() < deadline, "no emptying asked for");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !second.is_finished(),
            "the agent ended with its tables not emptied"
        );
    }
    if give_back {
        let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        create_instance(&api, "vm-2").await;
        in_phase(&api, "vm-2", "running").await;
        assert_eq!(on_node(&api, "vm-2").await.as_deref(), Some("n2"));
        assert!(!second.is_finished(), "it kept its guest paths");
        e.store.shutdown().await.unwrap();
        return datapath;
    }
    assert_eq!(ends_within(second, limit).await, Stopped::Roles);
    e.store.shutdown().await.unwrap();
    datapath
}

/// Whether `torngatd` starts the agent with its guest paths: the roles kept in `dir`, and the
/// instances `runtime` keeps state of.
fn guests(dir: &std::path::Path, runtime: &FakeRuntime) -> bool {
    let roles = torngat_agent::roles::read(dir);
    torngat_agent::roles::guests(roles.as_ref(), &runtime.instances_kept()).run()
}

/// A node that restarts with an instance and without its roles kept (one updated before its
/// controllers, which send none): its guest paths run from the instance's state on the node, and
/// the instance is started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_with_an_instance_starts_it_again_without_roles_kept() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    let first = start(&cfg, None::<FakeRuntime>);
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ends(first).await, Stopped::Roles);
    let runtime = FakeRuntime::default();
    let second = start(&cfg, Some(runtime.clone()));
    create_instance(&api, "vm-1").await;
    placed_on(&api, "vm-1", "n2").await;
    runs_one(&runtime).await;

    // The node restarts: nothing runs, the instance's state stays, and no roles are kept.
    second.abort();
    let _ = second.await;
    runtime.node_restarted();
    std::fs::remove_file(data.path().join(torngat_agent::roles::ROLES_FILE)).unwrap();
    assert!(
        guests(data.path(), &runtime),
        "an instance of its own: its guest paths"
    );
    let third = start(&cfg, Some(runtime.clone()));
    runs_one(&runtime).await;
    let (_, v) = call(&api, "GET", &format!("{BASE}/vm-1"), None).await;
    let uid = uuid::Uuid::parse_str(v["metadata"]["uid"].as_str().unwrap()).unwrap();
    assert_eq!(runtime.starts(uid), 2, "started again");
    keeps(data.path(), &told(&["compute"])).await;
    several_passes().await;
    assert!(!third.is_finished());
    e.store.shutdown().await.unwrap();
}

/// A session that ends for the node's roles writes no ready marker: the agent that starts again
/// writes it at its own first comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_ends_for_its_roles_writes_no_ready_marker() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = keeping(&joined(&e, "n2").await, "n2", data.path());
    // Registered, and given `compute`, before its agent first runs.
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    register(&mut c, json!({"agent_version": "9.9.9"}))
        .await
        .unwrap();
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ready = data.path().join("ready");
    let with_marker = |runtime: Option<FakeRuntime>| {
        tokio::spawn(torngat_agent::run_with(
            cfg.clone(),
            runtime,
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            torngat_agent::import::QemuImg::default(),
            torngat_agent::net::Off,
            Some(ready.clone()),
        ))
    };
    assert_eq!(ends(with_marker(None)).await, Stopped::Roles);
    assert!(
        !ready.exists(),
        "written by a session that ended for its roles"
    );
    let again = with_marker(Some(FakeRuntime::default()));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() {
        assert!(Instant::now() < deadline, "never written");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!again.is_finished());
    e.store.shutdown().await.unwrap();
}

/// Whether a `Sync` stream opened with `pages` is sent roles in its comparison, and which.
async fn roles_sent(
    c: &mut ControlClient<Channel>,
    pages: Vec<torngat_proto::v1::SyncUp>,
) -> Result<Option<String>, tonic::Status> {
    use torngat_proto::v1::{Kind, sync_down::Msg};
    let mut down = c.sync(tokio_stream::iter(pages)).await?.into_inner();
    let mut roles = None;
    loop {
        let d = tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("a comparison within 20 s")?
            .expect("the stream ended before its comparison");
        match d.msg {
            Some(Msg::Put(p)) if p.kind == Kind::Roles as i32 => {
                roles = Some(String::from_utf8(p.json).unwrap());
            }
            Some(Msg::Compared(_)) => return Ok(roles),
            _ => {}
        }
    }
}

/// A node of the earlier release does not declare the kind `ROLES` and is
/// sent none (the rest of its stream as before); a node of this release is sent its record's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_the_kind_is_sent_no_roles() {
    use torngat_proto::v1::Kind;
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    // No agent of its own: the test's streams would replace its stream, and it theirs.
    let cfg = joined(&e, "n2").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    register(&mut c, json!({"agent_version": "9.9.9"}))
        .await
        .unwrap();
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for declares in [false, true] {
        let mut pages = torngat_agent::Synced::new().open();
        if !declares {
            pages[0].kinds.retain(|k| *k != Kind::Roles as i32);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let sent = loop {
            match roles_sent(&mut c, pages.clone()).await {
                Ok(r) => break r,
                Err(s) if s.code() == tonic::Code::Unavailable && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(s) => panic!("{s:?}"),
            }
        };
        assert_eq!(sent, declares.then(|| told(&["compute"])));
    }
    e.store.shutdown().await.unwrap();
}

/// A join makes the node's record (#167, owner's decision Q263 a): no role, phase `joining`,
/// listed by the API before the node ever connects. Its first `Register` makes it `active` and
/// keeps the spec an administrator set in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_node_is_joining_until_its_first_registration() {
    use torngat_api::node::NodePhase;
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = joined(&e, "n2").await;
    let node = stored(&e, "n2").await;
    assert_eq!(node.status.phase, NodePhase::Joining);
    assert!(node.spec.roles.is_empty());
    let (s, v) = call(&api, "GET", "/v1/platform/nodes/n2", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["phase"], "joining", "{v}");

    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(stored(&e, "n2").await.status.phase, NodePhase::Joining);
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    register(&mut c, json!({"agent_version": "9.9.9"}))
        .await
        .unwrap();
    let node = stored(&e, "n2").await;
    assert_eq!(node.status.phase, NodePhase::Active);
    assert_eq!(node.spec.roles, [Role::Compute].into());
    e.store.shutdown().await.unwrap();
}

/// Nothing serves a `joining` node (#167): given `compute` before it registers, it gets no
/// instance and no host target, and its heartbeat is refused "register first" (owner's decision
/// Q272 b), so it is not counted live. Its volume keys and the controller keys are refused by the
/// same phase (`identity::in_service`, `controller_keys::eligible`: `active` only; their tests in
/// `storage.rs` and `identity.rs`). Once it registers, the instance is placed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_placed_on_a_joining_node() {
    use torngat_proto::v1::{HeartbeatRequest, HostTargetRequest};
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = joined(&e, "n2").await;
    assert_eq!(
        stored(&e, "n2").await.status.phase,
        torngat_api::node::NodePhase::Joining
    );
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    create_instance(&api, "vm-1").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let s = c.heartbeat(HeartbeatRequest::default()).await.unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (tonic::Code::FailedPrecondition, "register first")
    );
    let s = c.get_host_target(HostTargetRequest {}).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s:?}");
    several_passes().await;
    assert_eq!(on_node(&api, "vm-1").await, None);

    let runtime = FakeRuntime::default();
    start(&common::keeping(&e, cfg.clone(), "n2"), runtime.clone());
    e.wait_active("n2").await;
    placed_on(&api, "vm-1", "n2").await;
    e.store.shutdown().await.unwrap();
}

/// #167 PR 6: a real agent on a host without hardware acceleration (no `dev/kvm` under its host
/// root) reports `no_acceleration` once it keeps `compute`; the API shows the error and nothing
/// is placed on the node. The same node on a host with it takes the instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_without_acceleration_reports_it_and_gets_no_instance() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = common::keeping(&e, joined(&e, "n2").await, "n2");
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    create_instance(&api, "vm-1").await;
    let bare = tempfile::tempdir().unwrap();
    let first = tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(bare.path().to_path_buf()),
        cfg.clone(),
        FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let error = stored_compute(&e, "n2").await.and_then(|c| c.error);
        if error.as_deref() == Some(torngat_api::node::COMPUTE_ERROR_NO_ACCELERATION) {
            break;
        }
        assert!(Instant::now() < deadline, "never reported: {error:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    several_passes().await;
    assert_eq!(on_node(&api, "vm-1").await, None);
    let (s, v) = call(&api, "GET", "/v1/platform/nodes/n2", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let compute = &v["status"]["roles"][0];
    assert_eq!(
        (
            &compute["role"],
            &compute["placement"]["effective"],
            &compute["placement"]["from"],
            &compute["health"]["state"],
            &compute["health"]["reason"],
        ),
        (
            &json!("compute"),
            &json!("ineligible"),
            &json!("health"),
            &json!("error"),
            &json!("no_acceleration"),
        ),
        "{v}"
    );

    // Its host given acceleration (the agent started again on a root with `dev/kvm`): placed.
    first.abort();
    let _ = first.await;
    start(&cfg, FakeRuntime::default());
    placed_on(&api, "vm-1", "n2").await;
    e.store.shutdown().await.unwrap();
}

/// Sets the roles new nodes receive at their join (#167, the automatic setup) through the API.
async fn set_new_nodes(api: &axum::Router, roles: Value) {
    let (s, v) = call(
        api,
        "PUT",
        "/v1/platform/settings/newnodes",
        Some(json!({ "roles": roles })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// #167 (owner's decision Q252 a): with the automatic setup holding `compute`, a node that joins
/// has `compute` in its record from its join's write, and once it registers an instance is placed
/// and started there with no administrator call for that node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_gets_the_roles_of_the_setup() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    set_new_nodes(&api, json!(["compute"])).await;
    let cfg = joined(&e, "n2").await;
    let node = stored(&e, "n2").await;
    assert_eq!(node.spec.roles, [Role::Compute].into());
    assert_eq!(node.status.phase, torngat_api::node::NodePhase::Joining);

    let runtime = FakeRuntime::default();
    start(&common::keeping(&e, cfg.clone(), "n2"), runtime.clone());
    e.wait_active("n2").await;
    create_instance(&api, "vm-1").await;
    placed_on(&api, "vm-1", "n2").await;
    runs_one(&runtime).await;
    assert_eq!(stored(&e, "n2").await.spec.roles, [Role::Compute].into());
    e.store.shutdown().await.unwrap();
}

/// #167, case 2: the setting turned on later gives nothing to a node that has a record: not at
/// its registrations, not when its agent starts again, not by any pass of the controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_exists_is_never_given_roles_by_the_setup() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = joined(&e, "n2").await;
    assert!(stored(&e, "n2").await.spec.roles.is_empty());
    let first = start(&cfg, FakeRuntime::default());
    e.wait_active("n2").await;

    set_new_nodes(&api, json!(["compute", "storage"])).await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    register(&mut c, json!({"agent_version": "9.9.9"}))
        .await
        .unwrap();
    first.abort();
    start(&cfg, FakeRuntime::default());
    several_passes().await;
    assert!(stored(&e, "n2").await.spec.roles.is_empty());
    // A node that joins now gets them.
    joined(&e, "n3").await;
    assert_eq!(
        stored(&e, "n3").await.spec.roles,
        [Role::Compute, Role::Storage].into()
    );
    assert!(stored(&e, "n2").await.spec.roles.is_empty());
    e.store.shutdown().await.unwrap();
}

/// #167, case 3: the setup gave `compute` at the join; an administrator takes it away. The node's
/// agent starts again, and a controller that starts over the same store (its own node index,
/// passes and tables, as a new leader builds them) serves the node: the role stays away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operators_change_is_not_undone_by_the_setup() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    set_new_nodes(&api, json!(["compute"])).await;
    let cfg = joined(&e, "n2").await;
    assert_eq!(stored(&e, "n2").await.spec.roles, [Role::Compute].into());
    let first = start(&cfg, FakeRuntime::default());
    e.wait_active("n2").await;
    let (s, v) = set_roles(&api, "n2", json!([])).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // The agent starts again.
    first.abort();
    let again = start(&cfg, FakeRuntime::default());
    several_passes().await;
    assert!(stored(&e, "n2").await.spec.roles.is_empty());

    // Another controller serves the node.
    let ctl = torngat_controller::Controller::new(
        e.store.clone(),
        std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = listener.local_addr().unwrap();
    let tls = torngat_controller::TlsConfig {
        cert: e.cert.clone(),
        client_ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
    };
    tokio::spawn(torngat_controller::serve(
        ctl.clone(),
        listener,
        tls,
        torngat_controller::Stop::never(),
    ));
    tokio::spawn(ctl.run_scheduler(Duration::from_millis(100)));
    again.abort();
    let cfg = AgentConfig {
        controller_url: format!("https://{control}"),
        ..cfg
    };
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    register(&mut c, json!({"agent_version": "9.9.9"}))
        .await
        .unwrap();
    start(&cfg, FakeRuntime::default());
    several_passes().await;
    assert!(stored(&e, "n2").await.spec.roles.is_empty());
    e.store.shutdown().await.unwrap();
}

/// #167: a role given by the setup is in the node record's first value. No removal record of
/// `compute` is made at the join, and the leader's removal pass writes nothing for the node,
/// before and after it registers; the node's view lists no removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_given_at_the_join_opens_no_removal() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    set_new_nodes(&api, json!(["compute"])).await;
    let cfg = joined(&e, "n2").await;
    assert_eq!(stored(&e, "n2").await.spec.roles, [Role::Compute].into());
    let removal = torngat_members::removal::removal_key(&n("n2"), Role::Compute).unwrap();
    let nkey = torngat_controller::keys::node(&n("n2")).unwrap();
    let joined_at = e.store.get(&nkey).await.unwrap().unwrap().revision;
    several_passes().await;
    assert!(e.store.get(&removal).await.unwrap().is_none());
    assert_eq!(
        e.store.get(&nkey).await.unwrap().unwrap().revision,
        joined_at,
        "the passes wrote nothing for the node"
    );

    start(&cfg, FakeRuntime::default());
    e.wait_active("n2").await;
    several_passes().await;
    assert!(e.store.get(&removal).await.unwrap().is_none());
    let (s, v) = call(&api, "GET", "/v1/platform/nodes/n2", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["status"]["role_removals"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "{v}"
    );
    e.store.shutdown().await.unwrap();
}

/// Registers `node` in advance through the API (#74, #167) with `roles` and `labels`.
async fn register_in_advance(api: &axum::Router, node: &str, roles: Value, labels: Value) {
    let uri = format!("/v1/platform/nodeRegistrations?node_registration_id={node}");
    let body = json!({"roles": roles, "labels": labels});
    let (s, v) = call(api, "POST", &uri, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Whether `node` has a registration in advance.
async fn is_registered(e: &Env, node: &str) -> bool {
    let key = torngat_controller::keys::node_registration(&n(node)).unwrap();
    e.store.get(&key).await.unwrap().is_some()
}

/// #74, #167 (owner's decision Q250 a): a node registered in advance joins, with a token bound
/// to its name, with the roles and labels of its registration in its record from the join's
/// write, which uses the registration up; the automatic setup does not decide its roles. Once it
/// registers an instance is placed and started there with no other administrator call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_registered_in_advance_joins_with_its_roles_and_labels() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    set_new_nodes(&api, json!(["storage"])).await;
    register_in_advance(&api, "n2", json!(["compute"]), json!({"rack": "r12"})).await;
    let text = e.token(Some("n2"), DAY, None).await;
    let cfg = joined_with(&e, "n2", &text).await.unwrap();
    let node = stored(&e, "n2").await;
    assert_eq!(node.spec.roles, [Role::Compute].into());
    assert_eq!(node.metadata.labels, [("rack".into(), "r12".into())].into());
    assert_eq!(node.status.phase, torngat_api::node::NodePhase::Joining);
    assert!(!is_registered(&e, "n2").await, "used up");
    assert!(!e.token_exists(&text).await);

    let runtime = FakeRuntime::default();
    start(&common::keeping(&e, cfg.clone(), "n2"), runtime.clone());
    e.wait_active("n2").await;
    create_instance(&api, "vm-1").await;
    placed_on(&api, "vm-1", "n2").await;
    runs_one(&runtime).await;
    let node = stored(&e, "n2").await;
    assert_eq!(node.spec.roles, [Role::Compute].into());
    assert_eq!(node.metadata.labels, [("rack".into(), "r12".into())].into());
    e.store.shutdown().await.unwrap();
}

/// #167, case 12 (owner's decision Q253 b): a registered name joins only with a token whose
/// record names it. A token with no name, or one bound to another name, is refused as any token
/// problem ("invalid join token") and is not spent; nothing is enrolled and the registration
/// stays. A token bound to the name joins. A name that is not registered still joins with a
/// token that has no name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registered_name_is_joined_only_with_a_token_bound_to_it() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    register_in_advance(&api, "n2", json!(["compute"]), json!({})).await;
    for bound in [None, Some("n3")] {
        let text = e.token(bound, DAY, None).await;
        let err = joined_with(&e, "n2", &text).await.err().unwrap();
        assert!(
            matches!(&err, torngat_agent::join::JoinError::Refused(m) if m == "invalid join token"),
            "{bound:?}: {err}"
        );
        assert!(e.token_exists(&text).await, "{bound:?}: spent");
        let identity = torngat_controller::keys::node_identity(&n("n2")).unwrap();
        assert!(e.store.get(&identity).await.unwrap().is_none());
        assert!(is_registered(&e, "n2").await);
    }
    let text = e.token(Some("n2"), DAY, None).await;
    joined_with(&e, "n2", &text).await.unwrap();
    assert_eq!(stored(&e, "n2").await.spec.roles, [Role::Compute].into());
    assert!(!is_registered(&e, "n2").await);
    joined(&e, "n4").await;
    assert!(stored(&e, "n4").await.spec.roles.is_empty());
    e.store.shutdown().await.unwrap();
}

/// #167, case 5: a registration is used up by the join of its name; a node of that name removed
/// and joined again inherits nothing of it: the automatic setup decides its roles, it has no
/// label, and a token with no name joins it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_of_a_removed_nodes_name_inherits_no_registration() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    register_in_advance(&api, "n2", json!(["compute"]), json!({"rack": "r12"})).await;
    let text = e.token(Some("n2"), DAY, None).await;
    joined_with(&e, "n2", &text).await.unwrap();
    assert_eq!(stored(&e, "n2").await.spec.roles, [Role::Compute].into());
    let (s, v) = call(&api, "DELETE", "/v1/platform/nodes/n2", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    set_new_nodes(&api, json!(["storage"])).await;
    joined(&e, "n2").await;
    let node = stored(&e, "n2").await;
    assert_eq!(node.spec.roles, [Role::Storage].into());
    assert!(
        node.metadata.labels.is_empty(),
        "{:?}",
        node.metadata.labels
    );
    e.store.shutdown().await.unwrap();
}

/// #167 (owner's decision Q254 b): a node's labels are an administrator's only. What its agent
/// reports at `Register`, labels and metadata included, changes none of them, nor its spec.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_cannot_set_labels() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = join_and_run(&e, "n2", FakeRuntime::default()).await;
    let body = Some(json!({"labels": {"rack": "r1"}}));
    let (s, v) = call(&api, "PATCH", "/v1/platform/nodes/n2", body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let before = stored(&e, "n2").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    for status in [
        json!({"agent_version": "9.9.9", "labels": {"rack": "r9"}}),
        json!({"agent_version": "9.9.9", "metadata": {"labels": {"rack": "r9"}}}),
        json!({"agent_version": "9.9.9"}),
    ] {
        // Accepted or refused, the report changes no label.
        let _ = register(&mut c, status).await;
        let node = stored(&e, "n2").await;
        assert_eq!(node.metadata.labels, before.metadata.labels);
        assert_eq!(node.spec, before.spec);
    }
    several_passes().await;
    assert_eq!(
        stored(&e, "n2").await.metadata.labels,
        [("rack".into(), "r1".into())].into()
    );
    e.store.shutdown().await.unwrap();
}

/// #167 PR 5: a node's placement is an administrator's only. What its agent reports at
/// `Register`, with placement fields at any level, changes neither the node's nor the role's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_report_cannot_change_a_placement() {
    let e = env(Vec::new(), false).await;
    let dir = tempfile::tempdir().unwrap();
    let api = torngat_apiserver::testing::both_sides(state(&e.store, dir.path()));
    let cfg = join_and_run(&e, "n2", FakeRuntime::default()).await;
    let (s, v) = set_roles(&api, "n2", json!(["compute"])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = change_node(&api, "n2", |spec| {
        spec["placement"] = json!("ineligible");
        spec["role_placement"] = json!({"compute": "ineligible"});
    })
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let before = stored(&e, "n2").await;
    assert!(
        !before.spec.configured_to_take_instances(),
        "{:?}",
        before.spec
    );
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    for status in [
        json!({"agent_version": "9.9.9", "placement": "eligible"}),
        json!({"agent_version": "9.9.9", "role_placement": {}}),
        json!({"agent_version": "9.9.9", "spec": {"roles": ["compute"]}}),
        json!({"agent_version": "9.9.9"}),
    ] {
        // Accepted or refused, the report changes no placement.
        let _ = register(&mut c, status.clone()).await;
        assert_eq!(stored(&e, "n2").await.spec, before.spec, "{status}");
    }
    several_passes().await;
    assert_eq!(stored(&e, "n2").await.spec, before.spec);
    e.store.shutdown().await.unwrap();
}

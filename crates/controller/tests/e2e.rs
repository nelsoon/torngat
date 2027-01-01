//! End to end on localhost: API → store → scheduler → controller ↔ agent (mTLS) → runtime.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_apiserver::AppState;
use torngat_apiserver::testing::admin;
use torngat_controller::{Controller, TlsConfig};
use torngat_proto::v1::InstanceReport;
use torngat_proto::v1::control_client::ControlClient;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Store, default_config};
use tower::ServiceExt;

const BASE: &str = "/v1/orgs/acme/projects/web/instances";

/// The cluster CA (as `init` creates it) plus a raw issuer for hand-made test certificates.
struct Pki {
    ca: torngat_pki::Ca,
    raw: rcgen::Issuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let ca = torngat_pki::Ca::generate().unwrap();
        let dir = TempDir::new().unwrap();
        ca.save(dir.path()).unwrap();
        let key = KeyPair::from_pem(&std::fs::read_to_string(dir.path().join("ca.key")).unwrap())
            .unwrap();
        let raw = rcgen::Issuer::from_ca_cert_pem(ca.cert_pem(), key).unwrap();
        Self { ca, raw }
    }
    fn ca_pem(&self) -> Vec<u8> {
        self.ca.cert_pem().as_bytes().to_vec()
    }
    /// Hand-made leaf with the given DNS SANs, not enrolled: (cert, key).
    fn leaf(&self, sans: &[&str]) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let p =
            CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let cert = p.signed_by(&key, &self.raw).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }
}

/// A foreign CA, unrelated to the cluster.
fn foreign_leaf(sans: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let p = CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    let cert = p.signed_by(&key, &ca).unwrap();
    (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
}

struct Env {
    api: axum::Router,
    store: Store,
    url: String,
    pki: Pki,
    _dir: TempDir,
}

async fn env() -> Env {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let store = Store::open(dir.path(), 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();

    let pki = Pki::new();
    let ctl_cert = pki.ca.issue_controller().unwrap();
    let (cert, key) = (
        ctl_cert.chain_pem.into_bytes(),
        ctl_cert.key_pem.unwrap().into_bytes(),
    );
    let ctl = Controller::new(
        store.clone(),
        std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(torngat_controller::serve(
        ctl.clone(),
        listener,
        TlsConfig {
            cert: std::sync::Arc::new(torngat_controller::CertSlot::from_pem(&cert, &key).unwrap()),
            client_ca_pem: pki.ca_pem(),
        },
        torngat_controller::Stop::never(),
    ));
    let (links, on_nodes) = (ctl.links.clone(), ctl.on_nodes.clone());
    tokio::spawn(ctl.run_scheduler(Duration::from_millis(100)));
    torngat_apiserver::testing::write_admin_key(&store).await;
    torngat_apiserver::testing::write_project(&store, "acme", "web").await;
    let api = torngat_apiserver::testing::both_sides(AppState {
        seam: torngat_seam::Seam::serving(store.clone(), None),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new().unwrap(),
        ca_hash: pki.ca.hash(),
        cluster: torngat_store::ClusterUid::from_bytes([7; 16]),
        backup: torngat_apiserver::Backup::new(|| async { Ok(None) }),
        uploads: None,
        consoles: consoles(links),
        leader: torngat_controller::leader::Leader::unnamed(store.clone()),
        current: torngat_controller::leader::Current::new(store.clone()),
        runs: torngat_apiserver::Runs::Services,
        places: torngat_apiserver::places::Places::default(),
        loads: torngat_apiserver::load::Loads::default(),
        formulas: torngat_apiserver::Formulas::default(),
        scheduler: torngat_seam::SchedulerStatusHandle::default(),
        on_nodes,
    });
    Env {
        api,
        store,
        url,
        pki,
        _dir: dir,
    }
}

/// The API's consoles through `links`; every error a failure, but a taken console.
fn consoles(links: torngat_controller::links::Links) -> torngat_apiserver::Consoles {
    use torngat_apiserver::ConsoleError;
    use torngat_controller::links::LinkError;
    let error = |e: LinkError| match e {
        LinkError::Taken => ConsoleError::Taken,
        LinkError::Full => ConsoleError::Full,
        LinkError::NoConsole => ConsoleError::NoConsole,
        e => ConsoleError::Failed(e.to_string()),
    };
    let open_links = links.clone();
    torngat_apiserver::Consoles::new(
        move |node, uid, bytes| {
            let links = links.clone();
            async move {
                links
                    .console_output(node.uid, uid, bytes)
                    .await
                    .map_err(error)
            }
        },
        move |node, uid, write| {
            let links = open_links.clone();
            async move {
                links
                    .open_console(node.uid, uid, write)
                    .await
                    .map_err(error)
            }
        },
    )
}

/// Credentials for `node`, enrolled as its join does (#167): its identity, and its record with no
/// role in phase `joining`, which its first `Register` makes `active`.
async fn agent_cfg(e: &Env, node: &str) -> AgentConfig {
    let name = torngat_api::Name::new(node).unwrap();
    let issued = e.pki.ca.issue_node(&name).unwrap();
    // One id for its identity and its record (#181).
    let uid = uuid::Uuid::now_v7();
    torngat_controller::identity::enroll(
        &e.store,
        &name,
        &issued.identity(torngat_pki::KeyStorage::File, uid).unwrap(),
    )
    .await
    .unwrap();
    let record = json!({
        "metadata": {"name": node, "scope": torngat_api::Scope::Platform,
                     "uid": uid, "generation": 1},
        "spec": {"roles": []}, "status": {"phase": "joining"}});
    e.store
        .put(
            torngat_controller::keys::node(&name).unwrap(),
            serde_json::to_vec(&record).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let cfg = unenrolled_cfg(
        e,
        issued.chain_pem.into_bytes(),
        issued.key_pem.unwrap().into_bytes(),
    );
    // Its agent keeps its roles in a directory of its own, as `torngatd` runs it: it reports its
    // compute side, without which its `compute` takes no instance (#167 PR 6).
    AgentConfig {
        follow: Some(torngat_agent::controllers::Follow {
            node: node.into(),
            dir: tempfile::tempdir_in(e._dir.path()).unwrap().keep(),
            own: None,
            loopback: true,
            member: false,
            speaks: torngat_proto::protocol::Speaks::THIS_RELEASE,
        }),
        ..cfg
    }
}

fn unenrolled_cfg(e: &Env, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> AgentConfig {
    AgentConfig {
        controller_url: e.url.clone(),
        controller_name: "controller.torngat".into(),
        ca_pem: e.pki.ca_pem(),
        cert_pem,
        key: torngat_agent::NodeKey::File(key_pem),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    }
}

async fn control_client(
    cfg: &AgentConfig,
) -> Result<ControlClient<tonic::transport::Channel>, torngat_agent::AgentError> {
    torngat_agent::connect(cfg).await
}

async fn heartbeat_code(cfg: &AgentConfig) -> Option<tonic::Code> {
    match control_client(cfg).await {
        Err(_) => None, // handshake refused
        Ok(mut c) => Some(
            match c
                .heartbeat(torngat_proto::v1::HeartbeatRequest::default())
                .await
            {
                Ok(_) => tonic::Code::Ok,
                Err(s) => s.code(),
            },
        ),
    }
}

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

/// GET `uri`: the status and the body as it is.
async fn get_raw(api: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .uri(uri)
        .extension(admin())
        .body(Body::empty())
        .unwrap();
    let r = api.clone().oneshot(req).await.unwrap();
    let s = r.status();
    (
        s,
        r.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

async fn eventually(
    api: &axum::Router,
    uri: &str,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, v) = call(api, "GET", uri, None).await;
        if s == StatusCode::OK && pred(&v) {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: last {s} {v}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits for `node` to register, then gives it the role `compute` through the API: a node that
/// registers has no role, and nothing is placed on it before.
async fn give_compute(e: &Env, node: &str) {
    let uri = format!("/v1/platform/nodes/{node}");
    // Read again if a registration changed the node in between (409).
    for _ in 0..4 {
        let cur = eventually(&e.api, &uri, node, |v| v["status"]["phase"] == "active").await;
        let mut spec = cur["spec"].clone();
        spec["roles"] = json!(["compute"]);
        let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
        let (s, v) = call(&e.api, "PATCH", &uri, Some(body)).await;
        if s != StatusCode::CONFLICT {
            assert_eq!(s, StatusCode::OK, "{v}");
            return;
        }
    }
    panic!("{node}: the roles were never set: it kept changing");
}

/// The node of the one instance there is, `name`, as the operator reads it.
async fn placed_on(api: &axum::Router, name: &str) -> Value {
    let (s, v) = call(api, "GET", "/v1/platform/placement/instances", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["items"][0]["name"], name, "{v}");
    v["items"][0]["node"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_lifecycle_through_agent() {
    let e = env().await;
    let runtime = FakeRuntime::default();
    let _agent = agent(agent_cfg(&e, "n1").await, &runtime);
    give_compute(&e, "n1").await;

    // Node registers with inventory; identity comes from its certificate.
    let node = eventually(&e.api, "/v1/platform/nodes/n1", "node n1", |v| {
        v["status"]["phase"] == "active"
    })
    .await;
    assert!(
        !node["status"]["inventory"]["numa_nodes"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Create → scheduled on n1 → running; operation completes.
    let (s, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    let vm = eventually(&e.api, &format!("{BASE}/vm-1"), "vm-1 running", |v| {
        v["status"]["phase"] == "running"
    })
    .await;
    assert_eq!(placed_on(&e.api, "vm-1").await, "n1");
    assert_eq!(vm["status"]["observed_generation"], 1);
    let op = eventually(
        &e.api,
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        "op done",
        |v| v["done"] == true,
    )
    .await;
    assert!(op.get("error").is_none());
    // The link is cleared by the controller once the operation is durably done.
    eventually(
        &e.api,
        &format!("{BASE}/vm-1"),
        "pending_operation cleared",
        |v| v["status"].get("pending_operation").is_none(),
    )
    .await;
    assert_eq!(runtime.running().await.len(), 1);

    // Its console output comes from its node, cut to what was asked.
    let uid = vm["metadata"]["uid"].as_str().unwrap();
    let console = format!("{BASE}/vm-1/consoleOutput");
    let (s, out) = get_raw(&e.api, &console).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(out, format!("console of {uid}").as_bytes());
    let (s, out) = get_raw(&e.api, &format!("{console}?bytes=7")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(out, b"console");
    for bad in ["0", "1048577", "x"] {
        let (s, _) = get_raw(&e.api, &format!("{console}?bytes={bad}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "bytes={bad}");
    }
    let (s, _) = get_raw(&e.api, &format!("{BASE}/nope/consoleOutput")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A failing start completes the operation with an error.
    let (_, op2) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=fail-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    eventually(&e.api, &format!("{BASE}/fail-1"), "fail-1 failed", |v| {
        v["status"]["phase"] == "failed"
    })
    .await;
    let op2 = eventually(
        &e.api,
        &format!("/v1/{}", op2["name"].as_str().unwrap()),
        "op2 done",
        |v| v["done"] == true,
    )
    .await;
    assert!(op2.get("error").is_some());

    // Stopped: the node stops it and reports the new generation, which ends the operation.
    let operation = async |method: &str| {
        let uri = format!("{BASE}/vm-1:{method}");
        let (s, op) = call(&e.api, "POST", &uri, None).await;
        assert_eq!((s, &op["verb"]), (StatusCode::OK, &json!(method)), "{op}");
        let at = format!("/v1/{}", op["name"].as_str().unwrap());
        let op = eventually(&e.api, &at, method, |v| v["done"] == true).await;
        assert!(op.get("error").is_none(), "{op}");
        call(&e.api, "GET", &format!("{BASE}/vm-1"), None).await.1
    };
    let vm = operation("stop").await;
    assert_eq!(vm["status"]["phase"], "stopped");
    assert_eq!(vm["status"]["observed_generation"], 2);
    assert!(runtime.running().await.is_empty());
    // Started again, on the platform's grant: its operation is done once the node runs it.
    let vm = operation("start").await;
    assert_eq!(vm["status"]["phase"], "running");
    assert_eq!(vm["spec"]["power_state"], "running");
    assert_eq!(vm["status"]["observed_generation"], 3);
    assert_eq!(runtime.running().await.len(), 1);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_cannot_impersonate_or_touch_others() {
    let e = env().await;
    let _agent = agent(agent_cfg(&e, "n1").await, &FakeRuntime::default());
    give_compute(&e, "n1").await;
    eventually(&e.api, "/v1/platform/nodes/n1", "node n1", |v| {
        v["status"]["phase"] == "active"
    })
    .await;
    let (_, _) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    let vm = eventually(&e.api, &format!("{BASE}/vm-1"), "running", |v| {
        v["status"]["phase"] == "running"
    })
    .await;

    // A different, legitimately enrolled node cannot report on n1's instance.
    let n2 = agent_cfg(&e, "n2").await;
    let mut c = control_client(&n2).await.unwrap();
    let err = c
        .report_instance(InstanceReport {
            org: "acme".into(),
            project: "web".into(),
            name: "vm-1".into(),
            uid: vm["metadata"]["uid"].as_str().unwrap().into(),
            phase: "stopped".into(),
            observed_generation: 1,
            runtime: String::new(),
            message: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    // Authenticated (it gets past identity checks), just not registered yet.
    assert_eq!(
        heartbeat_code(&n2).await,
        Some(tonic::Code::FailedPrecondition)
    );

    // A certificate without a node name is refused.
    let (cert, key) = e.pki.leaf(&["something.torngat"]);
    assert_eq!(
        heartbeat_code(&unenrolled_cfg(&e, cert, key)).await,
        Some(tonic::Code::PermissionDenied)
    );

    // A valid cluster certificate for n1's name but another key is refused: the name alone is
    // not an identity.
    let (cert, key) = e.pki.leaf(&["n1.node.torngat"]);
    assert_eq!(
        heartbeat_code(&unenrolled_cfg(&e, cert, key)).await,
        Some(tonic::Code::PermissionDenied)
    );

    // A certificate for a name that never joined is refused.
    let (cert, key) = e.pki.leaf(&["n9.node.torngat"]);
    assert_eq!(
        heartbeat_code(&unenrolled_cfg(&e, cert, key)).await,
        Some(tonic::Code::PermissionDenied)
    );

    // A certificate from another CA cannot even complete the handshake.
    let (cert, key) = foreign_leaf(&["n1.node.torngat"]);
    // Depending on timing the client sees a failed connect or a transport error on the call;
    // what matters is that the request never reaches the service.
    let code = heartbeat_code(&unenrolled_cfg(&e, cert, key)).await;
    assert!(
        !matches!(
            code,
            Some(tonic::Code::Ok | tonic::Code::PermissionDenied | tonic::Code::FailedPrecondition)
        ),
        "foreign certificate reached the service: {code:?}"
    );

    // Deleting a node's identity record revokes it.
    let n2_name = torngat_api::Name::new("n2").unwrap();
    e.store
        .delete(
            torngat_controller::keys::node_identity(&n2_name).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    assert_eq!(
        heartbeat_code(&n2).await,
        Some(tonic::Code::PermissionDenied)
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operations_complete_without_a_node_or_after_delete() {
    let e = env().await; // no agent: nothing can be scheduled
    // Created stopped: nothing to run, the operation completes anyway.
    let (_, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-off"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256, "power_state": "stopped"}})),
    )
    .await;
    let op = eventually(
        &e.api,
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        "stopped create done",
        |v| v["done"] == true,
    )
    .await;
    assert!(op.get("error").is_none());
    // Deleted while still pending: the operation ends as cancelled.
    let (_, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-pending"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    let (s, _) = call(&e.api, "DELETE", &format!("{BASE}/vm-pending"), None).await;
    assert_eq!(s, StatusCode::OK);
    let op = eventually(
        &e.api,
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        "cancelled",
        |v| v["done"] == true,
    )
    .await;
    assert_eq!(op["error"]["code"], "CANCELLED");
    e.store.shutdown().await.unwrap();
}

/// The operation of a create names its project by the project's uid, and still does once the
/// scheduler has completed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_operation_keeps_its_project_s_uid() {
    let e = env().await; // no agent: created stopped, it completes without one
    let (_, web) = call(&e.api, "GET", "/v1/orgs/acme/projects/web", None).await;
    let uid = &web["metadata"]["uid"];
    let (s, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-off"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256, "power_state": "stopped"}})),
    )
    .await;
    assert_eq!((s, &op["project_uid"]), (StatusCode::OK, uid), "{op}");
    assert!(uid.is_string(), "{web}");
    let uri = format!("/v1/{}", op["name"].as_str().unwrap());
    let op = eventually(&e.api, &uri, "completed", |v| v["done"] == true).await;
    assert_eq!(&op["project_uid"], uid, "{op}");
    e.store.shutdown().await.unwrap();
}

/// An agent for `cfg` on `runtime`, with no storage, started again when the roles it keeps change
/// (`Stopped::Roles`), as `torngatd` does: a node given `compute` takes it up that way. At most
/// [`RESTARTS`] times, so that a test whose agent keeps stopping fails on that and does not spin.
/// Its host root is a directory of its own with an empty `dev/kvm`, so that it finds hardware
/// acceleration whether or not the machine running the test has it (#167 PR 6); `/` for an agent
/// that keeps no roles, which reports no compute side.
fn agent(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    let runtime = runtime.clone();
    // The rule of `common::host_root`, repeated: this file has no `mod common`.
    let root = cfg.follow.as_ref().map_or("/".into(), |f| {
        let root = f.dir.join("host");
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::fs::write(root.join("dev/kvm"), b"").unwrap();
        root
    });
    tokio::spawn(async move {
        for _ in 0..RESTARTS {
            let stopped = torngat_agent::run_kept(
                torngat_agent::Kept::with_host_root(root.clone()),
                cfg.clone(),
                runtime.clone(),
                torngat_agent::storage::NoDriver,
                torngat_agent::storage::FakeCrypt::default(),
                torngat_agent::import::QemuImg::default(),
                torngat_agent::net::Off,
            )
            .await;
            if stopped != torngat_agent::Stopped::Roles {
                return stopped;
            }
        }
        panic!("the agent stopped for new roles {RESTARTS} times");
    })
}

/// How many times [`agent`] starts an agent again for new roles: a test needs one or two.
const RESTARTS: usize = 8;

/// The delete of a running instance through the API and the real agent. While its node does not
/// answer, the instance stays `deleting`, runs on, and its operation waits for its node;
/// another node's `stopped` at the delete's generation is refused and finishes nothing. Once the
/// node is back (its agent restarted), it stops the instance and reports it stopped; the instance
/// is then removed, its operation done, and the node forgets it; it is never started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_instance_goes_once_its_node_stopped_it() {
    let e = env().await;
    let runtime = FakeRuntime::default();
    let cfg = agent_cfg(&e, "n1").await;
    let first = agent(cfg.clone(), &runtime);
    give_compute(&e, "n1").await;
    let (s, _) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let one = format!("{BASE}/vm-1");
    let vm = eventually(&e.api, &one, "running", |v| {
        v["status"]["phase"] == "running"
    })
    .await;
    let uid: uuid::Uuid = vm["metadata"]["uid"].as_str().unwrap().parse().unwrap();

    first.abort();
    let _ = first.await;
    let (s, op) = call(&e.api, "DELETE", &one, None).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    assert_eq!(op["done"], false);
    assert_eq!(op["message"], "waiting for the instance's node to stop it");
    let op_uri = format!("/v1/{}", op["name"].as_str().unwrap());

    let stopped_at = |observed_generation| InstanceReport {
        org: "acme".into(),
        project: "web".into(),
        name: "vm-1".into(),
        uid: uid.to_string(),
        phase: "stopped".into(),
        observed_generation,
        runtime: String::new(),
        message: String::new(),
    };
    // A node that is not the instance's cannot finish it: authenticated, it is refused as not the
    // instance's node (an unenrolled one would be refused before, with another message).
    let n2 = agent_cfg(&e, "n2").await;
    let err = control_client(&n2)
        .await
        .unwrap()
        .report_instance(stopped_at(2))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert_eq!(err.message(), "instance is not assigned to this node");
    // Its own node cannot finish it with a generation the instance never had: capped to the
    // delete's, it would pass for a confirmation.
    let err = control_client(&cfg)
        .await
        .unwrap()
        .report_instance(stopped_at(3))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err:?}");
    // Several passes: nothing moves while the node does not answer.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (s, vm) = call(&e.api, "GET", &one, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(vm["status"]["phase"], "deleting");
    assert_eq!(placed_on(&e.api, "vm-1").await, "n1");
    let (_, still) = call(&e.api, "GET", &op_uri, None).await;
    assert_eq!(still, op);
    assert_eq!(
        runtime.running().await,
        vec![uid],
        "the node did not hear of it"
    );

    // Back: stopped, reported, removed.
    let _second = agent(cfg, &runtime);
    let done = eventually(&e.api, &op_uri, "the delete done", |v| v["done"] == true).await;
    assert!(
        done.get("error").is_none() && done.get("message").is_none(),
        "{done}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while call(&e.api, "GET", &one, None).await.0 != StatusCode::NOT_FOUND {
        assert!(Instant::now() < deadline, "vm-1 never removed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(runtime.running().await.is_empty());
    while runtime.keeps_state(uid) {
        assert!(Instant::now() < deadline, "the node keeps vm-1's state");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(runtime.starts(uid), 1, "never started again");
    e.store.shutdown().await.unwrap();
}

/// A delete whose stop fails on the node: the node reports the instance `failed`, never
/// `stopped`, and the instance stays deleting, its operation waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_that_fails_is_reported_failed_and_finishes_nothing() {
    let e = env().await;
    let runtime = FakeRuntime::default();
    let _agent = agent(agent_cfg(&e, "n1").await, &runtime);
    give_compute(&e, "n1").await;
    let (s, _) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=nostop-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let one = format!("{BASE}/nostop-1");
    let vm = eventually(&e.api, &one, "running", |v| {
        v["status"]["phase"] == "running"
    })
    .await;
    let (s, op) = call(&e.api, "DELETE", &one, None).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    let scope = torngat_api::Scope::Project {
        org: torngat_api::Name::new("acme").unwrap(),
        project: torngat_api::Name::new("web").unwrap(),
    };
    let key =
        torngat_controller::keys::instance(&scope, &torngat_api::Name::new("nostop-1").unwrap())
            .unwrap();
    // As the node reported it (the API shows `deleting`).
    let stored = || async {
        let v = e.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Value>(&v.value).unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let v = stored().await;
        if v["status"]["phase"] == "failed" && v["status"]["observed_generation"] == 2 {
            break;
        }
        assert!(Instant::now() < deadline, "never reported failed: {v}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(stored().await["status"]["phase"], "failed");
    let (_, still) = call(
        &e.api,
        "GET",
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(still["done"], false);
    let uid: uuid::Uuid = vm["metadata"]["uid"].as_str().unwrap().parse().unwrap();
    assert_eq!(runtime.running().await, vec![uid], "it runs on");
    e.store.shutdown().await.unwrap();
}

/// An instance placed on a node and deleted before the node ever got it: the node never starts
/// it, reports it stopped at the delete's generation, and it is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_deleted_before_its_node_got_it_is_never_started() {
    let e = env().await;
    let scope = torngat_api::Scope::Project {
        org: torngat_api::Name::new("acme").unwrap(),
        project: torngat_api::Name::new("web").unwrap(),
    };
    let uid = uuid::Uuid::now_v7();
    let key = torngat_controller::keys::instance(&scope, &torngat_api::Name::new("vm-1").unwrap())
        .unwrap();
    // As the API leaves it: placed on n1, then marked.
    let vm = json!({
        "metadata": {"name": "vm-1", "scope": scope, "uid": uid, "generation": 2,
                     "delete_time": "2026-12-04T00:00:00Z"},
        "spec": {"vcpus": 1, "memory_mib": 256},
        "status": {"phase": "scheduled", "node": "n1"},
    });
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&vm).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let runtime = FakeRuntime::default();
    // Not given `compute`, and its agent run as before #167 PR 6 (keeping no roles): what is
    // checked is the delete, not the placement.
    let cfg = AgentConfig {
        follow: None,
        ..agent_cfg(&e, "n1").await
    };
    let _agent = agent(cfg, &runtime);
    let deadline = Instant::now() + Duration::from_secs(15);
    while e.store.get(&key).await.unwrap().is_some() {
        assert!(Instant::now() < deadline, "never removed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(runtime.starts(uid), 0, "never started");
    e.store.shutdown().await.unwrap();
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a console session on `url`.
async fn console(url: &str) -> Result<Ws, StatusCode> {
    use tokio_tungstenite::tungstenite;
    match tokio_tungstenite::connect_async(url).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => Err(StatusCode::from_u16(r.status().as_u16()).unwrap()),
        Err(e) => panic!("{e}"),
    }
}

/// Reads from `ws` until what came contains `want`.
async fn read_until(ws: &mut Ws, want: &str) {
    use futures::StreamExt;
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&got).contains(want) {
        let m = tokio::time::timeout_at(deadline, ws.next())
            .await
            .unwrap_or_else(|_| panic!("no {want:?} in {:?}", String::from_utf8_lossy(&got)))
            .unwrap()
            .unwrap();
        got.extend_from_slice(&m.into_data());
    }
}

/// Consoles through the real agent: who may open one and type, and how each ends. The end of the
/// guest is the node's own word (1000); one that broke off is to be opened again (1012).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_sessions_through_agent() {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let e = env().await;
    let agent = agent(agent_cfg(&e, "n1").await, &FakeRuntime::default());
    give_compute(&e, "n1").await;
    let (s, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    eventually(&e.api, &format!("{BASE}/vm-1"), "vm-1 running", |v| {
        v["status"]["phase"] == "running"
    })
    .await;
    // Plain HTTP: one listener whose every request is the administrator's (as `serve_tls` marks
    // a connection whose client proved a stored key), one whose requests carry no key.
    let serve = async |api: axum::Router| {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, api).into_future());
        addr
    };
    let addr = serve(e.api.clone().layer(axum::Extension(admin()))).await;
    let anonymous = serve(e.api.clone()).await;
    let url = format!("ws://{addr}{BASE}/vm-1/console");
    let watch = format!("{url}?mode=watch");

    assert_eq!(
        console(&format!("ws://{anonymous}{BASE}/vm-1/console"))
            .await
            .err(),
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        console(&format!("ws://{addr}{BASE}/nope/console"))
            .await
            .err(),
        Some(StatusCode::NOT_FOUND)
    );
    // The guest's output comes, what is typed goes to it.
    let mut a = console(&url).await.unwrap();
    read_until(&mut a, "console of").await;
    a.send(Message::binary(b"hello\r".to_vec())).await.unwrap();
    read_until(&mut a, "hello").await;
    // One session types at a time; others may watch, and see what it types.
    assert_eq!(console(&url).await.err(), Some(StatusCode::CONFLICT));
    let mut w = console(&watch).await.unwrap();
    // What a watcher sends is not typed.
    w.send(Message::binary(b"ignored".to_vec())).await.unwrap();
    a.send(Message::binary(b"again".to_vec())).await.unwrap();
    read_until(&mut w, "again").await;
    // Once the typing session leaves, another may type.
    // The server may close first.
    let _ = a.close(None).await;
    drop(a);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut b = loop {
        match console(&url).await {
            Ok(b) => break b,
            Err(StatusCode::CONFLICT) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(s) => panic!("{s}"),
        }
    };
    b.send(Message::binary(b"third".to_vec())).await.unwrap();
    read_until(&mut b, "third").await;
    read_until(&mut w, "third").await;

    // The guest goes off: the node says that the sessions ended, with what it wrote last.
    b.send(Message::binary(b"poweroff".to_vec())).await.unwrap();
    for ws in [&mut b, &mut w] {
        read_until(ws, "poweroff").await;
        assert_eq!(close_of(ws).await, (1000, "closed by the node".into()));
    }
    // The agent stops, the guest runs on: that is no end of the session.
    let mut c = console(&url).await.unwrap();
    read_until(&mut c, "console of").await;
    agent.abort();
    let cut_off = "the console was cut off: open the session again";
    assert_eq!(close_of(&mut c).await, (1012, cut_off.into()));
    e.store.shutdown().await.unwrap();
}

/// The code and the reason `ws` is closed with next.
async fn close_of(ws: &mut Ws) -> (u16, String) {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let next = tokio::time::timeout(Duration::from_secs(20), ws.next()).await;
    match next {
        Ok(Some(Ok(Message::Close(Some(f))))) => (f.code.into(), f.reason.to_string()),
        other => panic!("no close: {other:?}"),
    }
}

/// #157 (owner's decision Q297 a+): a new instance without disks costs four store writes from
/// its create to its operation done, end to end: the API's create (the instance and its operation
/// together), its placement, its node's `running` report, and the operation done with the
/// instance's link cleared together. Counted as the log entries that change the instance or its
/// operation: each write is one entry, whatever it changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_instance_costs_four_store_writes() {
    let e = env().await;
    let runtime = FakeRuntime::default();
    let _agent = agent(agent_cfg(&e, "n1").await, &runtime);
    give_compute(&e, "n1").await;
    eventually(&e.api, "/v1/platform/nodes/n1", "node n1", |v| {
        v["status"]["phase"] == "active"
    })
    .await;
    let scope = torngat_api::Scope::Project {
        org: torngat_api::Name::new("acme").unwrap(),
        project: torngat_api::Name::new("web").unwrap(),
    };
    let ikey = torngat_controller::keys::instance(&scope, &torngat_api::Name::new("vm-1").unwrap())
        .unwrap();
    let mut watch = e.store.watch_any(vec![
        torngat_store::Prefix::from(&ikey),
        torngat_store::Prefix::new("ops", ["operations"]).unwrap(),
    ]);
    let (s, op) = call(
        &e.api,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": {"vcpus": 1, "memory_mib": 256}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    let id = uuid::Uuid::parse_str(op["id"].as_str().unwrap()).unwrap();
    let okey = torngat_controller::keys::operation(&scope, id).unwrap();
    eventually(
        &e.api,
        &format!("{BASE}/vm-1"),
        "vm-1 running, its link cleared",
        |v| v["status"]["phase"] == "running" && v["status"].get("pending_operation").is_none(),
    )
    .await;
    let op_uri = format!("/v1/{}", op["name"].as_str().unwrap());
    eventually(&e.api, &op_uri, "op done", |v| v["done"] == true).await;
    // Every entry so far, and any that came after (none should).
    let mut entries = std::collections::BTreeSet::new();
    while let Ok(group) = tokio::time::timeout(Duration::from_secs(1), watch.next_group()).await {
        for ev in group.unwrap() {
            if ev.key == ikey || ev.key == okey {
                entries.insert(ev.revision);
            }
        }
    }
    assert_eq!(entries.len(), 4, "the log entries of vm-1: {entries:?}");
    e.store.shutdown().await.unwrap();
}

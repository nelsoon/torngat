//! The control service with its node index: reports that change nothing write nothing,
//! heartbeats read nothing from the store, a stream gets only the changes of its node and ends as
//! soon as its node's identity is revoked or changed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{env_with, n, node_cfg};
use serde_json::json;
use torngat_api::node::NodeStatus;
use torngat_controller::keys;
use torngat_proto::v1::{HeartbeatRequest, InstanceReport, RegisterRequest, ReportResponse};
use torngat_store::Precondition;
use uuid::Uuid;

fn register(status: &NodeStatus) -> RegisterRequest {
    RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: serde_json::to_vec(status).unwrap(),
        ..Default::default()
    }
}

fn scope() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// Puts an instance on `node` (or on none).
async fn instance(e: &common::Env, name: &str, uid: Uuid, node: Option<&str>) {
    let o = json!({
        "metadata": {"name": name, "scope": scope(), "uid": uid, "generation": 2},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node, "node_uid": node.map(common::node_uid), "phase": "scheduled"},
    });
    e.store
        .put(
            keys::instance(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

fn report(name: &str, uid: Uuid, phase: &str, message: &str) -> InstanceReport {
    InstanceReport {
        org: "acme".into(),
        project: "web".into(),
        name: name.into(),
        uid: uid.to_string(),
        phase: phase.into(),
        observed_generation: 2,
        runtime: "qemu".into(),
        message: message.into(),
    }
}

/// What the operators' API, in `state`, answers the administrator to `GET uri`.
async fn read(state: &torngat_apiserver::AppState, uri: &str) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::get(uri).extension(torngat_apiserver::testing::admin());
    let req = req.body(axum::body::Body::empty()).unwrap();
    let app = torngat_apiserver::testing::both_sides(state.clone());
    let answer = app.oneshot(req).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    (status, serde_json::from_slice(&body.unwrap()).unwrap())
}

/// The instances that hold a node whose `compute` is taken away are shown from the node index: a page
/// of nodes, one node and the list of the removals read as much from the store while a removal is open as
/// without one, in the program that keeps the index and in one that asks it over its socket (#571), and
/// answer what a read of every instance answers: by the node's id, an instance with disks told apart, one
/// placed just before among them, and the same refusal while the record of an instance does not decode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_holds_a_removal_is_shown_without_reading_every_instance() {
    const NODES: &str = "/v1/platform/nodes";
    let uris = [
        NODES,
        "/v1/platform/nodes/a",
        "/v1/platform/roleRemovals",
        "/v1/platform/nodes/c",
    ];
    let e = env_with(Vec::new(), false, false).await;
    let dir = tempfile::TempDir::new().unwrap();
    let from_the_store =
        torngat_apiserver::testing::state_that_keeps_the_keys(&e.store, dir.path());
    let state = torngat_apiserver::AppState {
        on_nodes: e.ctl.on_nodes.clone(),
        ..from_the_store.clone()
    };
    // As the operators' program, which has no node index: it asks for the serving program's on their socket.
    use torngat_seam::channel::{CONSOLE_SOCKET, consoles, on_nodes};
    let socket = torngat_seam::testing::ChannelDir::default();
    let (seam, links) = (
        torngat_seam::Seam::serving(e.store.clone(), None),
        &e.ctl.links,
    );
    let side = torngat_controller::local_channel::Side::Operators;
    let served = torngat_controller::local_channel::Consoles::new(side, seam, links.clone());
    let served = consoles::Server::new(served).with_on_nodes(e.ctl.on_nodes.clone());
    let served = served.serve(socket.bind(CONSOLE_SOCKET, None), std::future::pending());
    tokio::spawn(served);
    let asks = consoles::Client::new(&socket.config(CONSOLE_SOCKET));
    let over = torngat_apiserver::AppState {
        on_nodes: on_nodes::Client::beside(&asks).tells(),
        ..from_the_store.clone()
    };
    let put = async |key: torngat_store::Key, value: serde_json::Value| {
        let value = serde_json::to_vec(&value).unwrap();
        e.store.put(key, value, Precondition::None).await.unwrap();
    };
    for name in ["a", "b", "c"] {
        let node = json!({
            "metadata": {"name": name, "scope": {"kind": "platform"},
                "uid": common::node_uid(name)},
            "spec": {"roles": []},
            "status": {"phase": "active"},
        });
        put(keys::node(&n(name)).unwrap(), node).await;
    }
    for (name, node) in [("i1", "a"), ("i2", "a"), ("i3", "b"), ("i4", "c")] {
        instance(&e, name, Uuid::now_v7(), Some(node)).await;
    }
    let of = |name: &str, uid, disks| {
        json!({
            "metadata": {"name": name, "scope": scope(), "uid": Uuid::now_v7(), "generation": 2},
            "spec": {"vcpus": 1, "memory_mib": 64, "disks": disks},
            "status": {"node": "a", "node_uid": uid, "phase": "scheduled"},
        })
    };
    let at = |name| keys::instance(&scope(), &n(name)).unwrap();
    let disks = json!([{"volume": "v"}]);
    put(at("i5"), of("i5", common::node_uid("a"), disks)).await;
    // On an earlier node of the name.
    put(at("i6"), of("i6", Uuid::now_v7(), json!([]))).await;

    // The list of the administrator keys is read by the first request, and kept: a count that began
    // after its second was over had one read more.
    read(&from_the_store, NODES).await;
    let reads = async |state: &torngat_apiserver::AppState, uri| {
        let before = e.store.op_counts().0;
        assert_eq!(read(state, uri).await.0, 200, "{uri}");
        e.store.op_counts().0 - before
    };
    let mut without = Vec::new();
    for uri in uris {
        without.push(reads(&state, uri).await);
    }
    let removal = json!({"version": 2, "number": 1, "requested": "2026-03-01T00:00:00Z"});
    for name in ["a", "b"] {
        let role = torngat_api::node::Role::Compute;
        let key = torngat_members::removal::removal_key(&n(name), role);
        put(key.unwrap(), removal.clone()).await;
    }
    for (uri, without) in uris.into_iter().zip(without) {
        for state in [&state, &over] {
            assert_eq!(reads(state, uri).await, without, "{uri}");
            assert_eq!(read(state, uri).await, read(&from_the_store, uri).await);
        }
    }
    let holders = async || {
        let (_, a) = read(&state, "/v1/platform/nodes/a").await;
        assert_eq!(read(&over, "/v1/platform/nodes/a").await.1, a);
        a["status"]["role_removals"][0]["compute"]["holders"].clone()
    };
    let holder =
        |name: &str, disks| json!({"instance": format!("acme/web/{name}"), "disks": disks});
    let (i1, i2, i5) = (holder("i1", false), holder("i2", false), holder("i5", true));
    assert_eq!(holders().await, json!([i1, i2, i5]));
    instance(&e, "i7", Uuid::now_v7(), Some("a")).await;
    assert_eq!(holders().await, json!([i1, i2, i5, holder("i7", false)]));

    let broken = json!({"spec": "none"});
    put(at("i8"), broken).await;
    for uri in &uris[..3] {
        let (status, said) = read(&state, uri).await;
        assert!(status >= 500, "{uri}: {said}");
        let said = (status, said);
        assert_eq!(said, read(&over, uri).await, "{uri}");
        assert_eq!(said, read(&from_the_store, uri).await, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// The same as `torngatd` runs it, the index in another program than the store: an instance placed by
/// another program just before is among the holders also while the index's watch is behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_holds_a_removal_is_never_behind_the_writes_of_another_program() {
    let e = env_with(Vec::new(), false, false).await;
    let node = json!({
        "metadata": {"name": "a", "scope": {"kind": "platform"}, "uid": common::node_uid("a")},
        "spec": {"roles": []},
        "status": {"phase": "active"},
    });
    let removal = json!({"version": 2, "number": 1, "requested": "2026-03-01T00:00:00Z"});
    let role = torngat_api::node::Role::Compute;
    let removed = torngat_members::removal::removal_key(&n("a"), role).unwrap();
    for (key, value) in [(keys::node(&n("a")).unwrap(), node), (removed, removal)] {
        let put = (e.store).put(key, value.to_string().into_bytes(), Precondition::None);
        put.await.unwrap();
    }
    let over = torngat_seam::testing::over_socket(
        torngat_seam::Seam::serving(e.store.clone(), None),
        std::sync::Arc::new(torngat_seam::testing::LeaderReads(e.store.clone())),
        std::sync::Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    over.hold_groups(true);
    let serving = torngat_controller::Serving::new(over.seam.clone());
    let dir = tempfile::TempDir::new().unwrap();
    let state = torngat_apiserver::AppState {
        on_nodes: serving.on_nodes.clone(),
        ..torngat_apiserver::testing::state(&e.store, dir.path())
    };
    let _service = torngat_controller::ControlService::new(serving);
    let from_the_index = async || state.on_nodes.on(vec![n("a")]).await.is_some();
    assert!(from_the_index().await);
    for i in 1..=5 {
        let name = format!("i{i}");
        instance(&e, &name, Uuid::now_v7(), Some("a")).await;
        for uri in ["/v1/platform/nodes", "/v1/platform/nodes/a"] {
            let (_, said) = read(&state, uri).await;
            let node = said.get("items").map_or(&said, |items| &items[0]);
            let holders = &node["status"]["role_removals"][0]["compute"]["holders"];
            assert_eq!(holders.as_array().unwrap().len(), i, "{uri}: {holders}");
            // The next is placed with nothing asked since.
            if uri == "/v1/platform/nodes" {
                let last = holders.as_array().unwrap().last().unwrap();
                assert_eq!(last["instance"], format!("acme/web/{name}"));
            }
        }
    }
    assert!(from_the_index().await);
    e.store.shutdown().await.unwrap();
}

/// Store writes made by `f`.
async fn writes<F: Future>(e: &common::Env, f: F) -> u64 {
    let (_, before) = e.store.op_counts();
    f.await;
    let (_, after) = e.store.op_counts();
    after - before
}

/// `Register` and `ReportInstance` write only what changed: the same content again writes
/// nothing; other content writes as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchanged_reports_write_nothing() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    let a = NodeStatus {
        agent_version: Some("a".into()),
        ..Default::default()
    };
    let b = NodeStatus {
        agent_version: Some("b".into()),
        ..Default::default()
    };
    let w = writes(&e, async { c.register(register(&a)).await.unwrap() }).await;
    assert_eq!(w, 1, "a new status is written");
    let before = e.store.get(&keys::node(&n("n1")).unwrap()).await.unwrap();
    for _ in 0..3 {
        let w = writes(&e, async { c.register(register(&a)).await.unwrap() }).await;
        assert_eq!(w, 0, "the same status again writes nothing");
    }
    let after = e.store.get(&keys::node(&n("n1")).unwrap()).await.unwrap();
    assert_eq!(before, after, "the record is left as it was");
    let w = writes(&e, async { c.register(register(&b)).await.unwrap() }).await;
    assert_eq!(w, 1, "a changed status is written");
    // Registered and heartbeating as before.
    c.heartbeat(HeartbeatRequest::default()).await.unwrap();

    let uid = Uuid::now_v7();
    instance(&e, "vm-1", uid, Some("n1")).await;
    let send = |r: InstanceReport| {
        let mut c = c.clone();
        async move {
            let _: ReportResponse = c.report_instance(r).await.unwrap().into_inner();
        }
    };
    let w = writes(&e, send(report("vm-1", uid, "running", ""))).await;
    assert_eq!(w, 1, "a new phase is written");
    for _ in 0..3 {
        let w = writes(&e, send(report("vm-1", uid, "running", ""))).await;
        assert_eq!(w, 0, "the same report again writes nothing");
    }
    let w = writes(&e, send(report("vm-1", uid, "running", "busy"))).await;
    assert_eq!(w, 1, "a new message is written");
    let w = writes(&e, send(report("vm-1", uid, "stopped", "busy"))).await;
    assert_eq!(w, 1, "a new phase is written");
    let stored: torngat_api::compute::Instance = serde_json::from_slice(
        &e.store
            .get(&keys::instance(&scope(), &n("vm-1")).unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(stored.status.message.as_deref(), Some("busy"));
    assert_eq!(
        stored.status.phase,
        torngat_api::compute::InstancePhase::Stopped
    );
    // Still only for the node it is assigned to.
    let other = node_cfg(&e, "n2", "active").await;
    let mut o = torngat_agent::connect(&other).await.unwrap();
    let r = o
        .report_instance(report("vm-1", uid, "stopped", "busy"))
        .await;
    assert_eq!(r.unwrap_err().code(), tonic::Code::PermissionDenied);
    e.store.shutdown().await.unwrap();
}

/// A heartbeat reads no key from the store (it shares a leadership confirmation, which reads
/// none); refusals are as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heartbeat_reads_nothing_from_the_store() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    // Once the index is built (until then a heartbeat reads the store).
    c.heartbeat(HeartbeatRequest::default()).await.unwrap();
    let (reads, _) = e.store.op_counts();
    for _ in 0..20 {
        c.heartbeat(HeartbeatRequest::default()).await.unwrap();
    }
    assert_eq!(e.store.op_counts().0, reads, "no store read per heartbeat");
    // Not registered: refused, still without a read.
    e.store
        .delete(keys::node(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    let (reads, _) = e.store.op_counts();
    let r = c.heartbeat(HeartbeatRequest::default()).await;
    assert_eq!(r.unwrap_err().code(), tonic::Code::FailedPrecondition);
    assert_eq!(e.store.op_counts().0, reads);
    e.store.shutdown().await.unwrap();
}

/// An open stream ends as soon as its node's identity is removed (revoked) or changed (another
/// key), well before the five-second re-check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_or_changed_identity_ends_the_stream_at_once() {
    let e = env_with(Vec::new(), false, false).await;
    for change in ["removed", "another key"] {
        let cfg = node_cfg(&e, "n1", "active").await;
        let mut c = torngat_agent::connect(&cfg).await.unwrap();
        let mut s = common::sync(&mut c).await.unwrap();
        s.message().await.unwrap().unwrap();
        let key = keys::node_identity(&n("n1")).unwrap();
        match change {
            "removed" => {
                e.store.delete(key, Precondition::None).await.unwrap();
            }
            _ => {
                let mut ident = e.identity("n1").await;
                ident.spki_sha256 = "00".repeat(32);
                e.store
                    .put(key, serde_json::to_vec(&ident).unwrap(), Precondition::None)
                    .await
                    .unwrap();
            }
        }
        let started = std::time::Instant::now();
        let end = tokio::time::timeout(Duration::from_secs(10), s.message())
            .await
            .expect("the stream ends");
        assert_eq!(
            end.unwrap_err().code(),
            tonic::Code::PermissionDenied,
            "{change}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{change}: ended after {:?}",
            started.elapsed()
        );
        // Enrolled again for the next case.
        e.store
            .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
            .await
            .unwrap();
    }
    e.store.shutdown().await.unwrap();
}

/// A stream is sent a set when a change touches its node, and nothing for a change that touches
/// only other nodes; its first set holds what was written just before it was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_gets_only_the_changes_of_its_node() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    instance(&e, "a", Uuid::now_v7(), Some("n1")).await;
    let mut s = common::sync(&mut c).await.unwrap();
    let first = s.message().await.unwrap().unwrap();
    assert_eq!(first.instances_json.len(), 1, "written just before");
    // Another node's instance, made and moved between other nodes: nothing is sent.
    instance(&e, "b", Uuid::now_v7(), Some("n2")).await;
    instance(&e, "b", Uuid::now_v7(), Some("n3")).await;
    let quiet = tokio::time::timeout(Duration::from_secs(2), s.message()).await;
    assert!(quiet.is_err(), "nothing sent: {quiet:?}");
    // Moved to n1: sent at once.
    instance(&e, "b", Uuid::now_v7(), Some("n1")).await;
    let set = tokio::time::timeout(Duration::from_secs(2), s.message())
        .await
        .expect("sent")
        .unwrap()
        .unwrap();
    assert_eq!(set.instances_json.len(), 2);
    // Moved away again: sent at once, without it.
    instance(&e, "b", Uuid::now_v7(), Some("n2")).await;
    let set = tokio::time::timeout(Duration::from_secs(2), s.message())
        .await
        .expect("sent")
        .unwrap()
        .unwrap();
    assert_eq!(set.instances_json.len(), 1);
    e.store.shutdown().await.unwrap();
}

/// Each stream costs a full comparison: a node that opens them too often is refused with
/// `RESOURCE_EXHAUSTED` and told when to come back; another node is not held back by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_opening_streams_too_often_is_told_when_to_come_back() {
    let e = env_with(Vec::new(), false, false).await;
    let mut c = torngat_agent::connect(&node_cfg(&e, "n1", "active").await)
        .await
        .unwrap();
    let mut open = Vec::new();
    let refused = loop {
        match common::sync(&mut c).await {
            Ok(s) => open.push(s),
            Err(s) => break s,
        }
        assert!(open.len() <= 10, "never refused");
    };
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    let ms: u64 = refused
        .metadata()
        .get("torngat-retry-after-ms")
        .expect("a retry hint")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(ms > 0 && ms <= 60_000, "{ms}");
    let mut other = torngat_agent::connect(&node_cfg(&e, "n2", "active").await)
        .await
        .unwrap();
    let mut s = common::sync(&mut other).await.unwrap();
    s.message().await.unwrap().unwrap();
    e.store.shutdown().await.unwrap();
}

/// A `SyncUp` page over its bound is refused by the transport's codec before it is decoded: a
/// page of nearly 4 MiB of empty entries (two bytes each: about two million of them once
/// decoded) ends the stream with the codec's refusal, not the inventory's page check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_over_its_bound_is_refused_before_it_is_decoded() {
    let e = env_with(Vec::new(), false, false).await;
    let mut c = torngat_agent::connect(&node_cfg(&e, "n1", "active").await)
        .await
        .unwrap();
    let held = vec![torngat_proto::v1::Held::default(); 1_990_000];
    let page = torngat_proto::v1::SyncUp {
        api_version: torngat_proto::API_VERSION.into(),
        held,
        last: true,
        ..Default::default()
    };
    // 1,990,000 entries of two bytes, about 3.98 MB: under the service's 4 MiB limit.
    let r = c.sync(tokio_stream::iter(vec![page])).await;
    let status = match r {
        Err(s) => s,
        Ok(resp) => {
            let mut down = resp.into_inner();
            loop {
                match down.message().await {
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("ended without a status"),
                    Err(s) => break s,
                }
            }
        }
    };
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    assert!(
        status.message().contains("a message of more than"),
        "the codec's refusal: {status:?}"
    );
    e.store.shutdown().await.unwrap();
}

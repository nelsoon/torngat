//! A node's compute report (`status.compute`, #240 RR-5) over `Register`: one that fails its
//! checks is dropped (none stored), not the registration (owner's decision Q262 a); the rest of
//! the status is stored. Also the member fault (`status.member_fault`, #141), a token stored as
//! sent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::AgentConfig;
use torngat_api::node::{ComputeReport, ComputeState, Node};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RegisterRequest;

async fn register(cfg: &AgentConfig, status: Value) -> Result<(), tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .map(|_| ())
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

/// A compute report that fails its checks is dropped, and the registration with it is accepted:
/// the node's other status is stored, and no compute report is (not the one sent, nor one stored
/// before), so a removal is never taken as swept from it. A good one is stored as sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_compute_report_is_dropped_and_the_rest_is_stored() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let good = json!({"state": "off", "instances": 0, "removal": 2, "swept": 2});
    register(&cfg, json!({"agent_version": "2026.1.0", "compute": good}))
        .await
        .unwrap();
    assert_eq!(
        stored(&e, "n1").await.status.compute,
        Some(ComputeReport {
            state: ComputeState::Off,
            instances: Some(0),
            removal: Some(2),
            swept: Some(2),
            unfinished: None,
            error: None,
        })
    );
    for bad in [
        // `off` with instances, and `swept` with it.
        json!({"state": "off", "instances": 3, "removal": 2, "swept": 2}),
        // `swept` not its removal.
        json!({"state": "held", "instances": 0, "removal": 2, "swept": 5}),
        // `active` with a removal.
        json!({"state": "active", "removal": 2}),
    ] {
        register(&cfg, json!({"agent_version": "2026.1.1", "compute": bad}))
            .await
            .unwrap_or_else(|s| panic!("refused: {bad}: {s}"));
        let node = stored(&e, "n1").await;
        assert_eq!(node.status.compute, None, "{bad}");
        assert_eq!(
            node.status.agent_version.as_deref(),
            Some("2026.1.1"),
            "{bad}"
        );
        // The next registration says otherwise for the version, so that each is written.
        register(&cfg, json!({"agent_version": "2026.1.0", "compute": good}))
            .await
            .unwrap();
    }
    e.store.shutdown().await.unwrap();
}

/// A good `swept` stored, then a report dropped (Q262 a: none stored): the leader's compute pass
/// (#240 RR-6) takes the drop as "not swept" and releases no instance once the force has started;
/// the last good `swept` is never carried across the drop. Sent good again, it releases them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_report_releases_no_instance() {
    use torngat_api::node::Role;
    use torngat_members::removal::{self, Removal};
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let mut node: Value =
        serde_json::from_slice(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
    node["spec"]["roles"] = json!([]);
    e.store
        .put(
            key,
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let scope: torngat_api::Scope =
        serde_json::from_value(json!({"kind": "project", "org": "acme", "project": "web"}))
            .unwrap();
    let ikey = torngat_controller::keys::instance(&scope, &n("vm")).unwrap();
    let inst = json!({
        "metadata": {"name": "vm", "scope": scope, "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "running", "observed_generation": 1},
    });
    e.store
        .put(
            ikey.clone(),
            serde_json::to_vec(&inst).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let on_n1 = || async {
        let v = e.store.get(&ikey).await.unwrap().unwrap();
        let i: Value = serde_json::from_slice(&v.value).unwrap();
        i["status"]["node"] == "n1"
    };
    let now = time::OffsetDateTime::now_utc();
    let forced = Removal::open(1, now)
        .with_force(now, None, time::Duration::ZERO)
        .unwrap();
    let started = Removal {
        force_started: Some(now),
        ..forced.clone()
    };
    for r in [Removal::open(1, now), forced, started] {
        removal::change(&e.store, &n("n1"), Role::Compute, |_| Some(r.clone()))
            .await
            .unwrap();
    }
    let good = json!({"state": "held", "instances": 1, "removal": 1, "swept": 1});
    let bad = json!({"state": "held", "instances": 1, "removal": 1, "swept": 5});
    register(&cfg, json!({"agent_version": "2026.1.0", "compute": good}))
        .await
        .unwrap();
    register(&cfg, json!({"agent_version": "2026.1.1", "compute": bad}))
        .await
        .unwrap();
    assert_eq!(stored(&e, "n1").await.status.compute, None);
    let pass = torngat_controller::removals::compute_once(&e.store, now)
        .await
        .unwrap();
    assert!(pass.is_empty(), "{pass:?}");
    assert!(on_n1().await, "not released on a dropped report");
    // The control: the good report again releases it.
    register(&cfg, json!({"agent_version": "2026.1.0", "compute": good}))
        .await
        .unwrap();
    torngat_controller::removals::compute_once(&e.store, now)
        .await
        .unwrap();
    assert!(!on_n1().await, "released on its report");
    e.store.shutdown().await.unwrap();
}

/// Puts a new instance `vm`, pending (on no node).
async fn pending_instance(e: &Env) -> torngat_store::Key {
    let scope: torngat_api::Scope =
        serde_json::from_value(json!({"kind": "project", "org": "acme", "project": "web"}))
            .unwrap();
    let key = torngat_controller::keys::instance(&scope, &n("vm")).unwrap();
    let inst = json!({
        "metadata": {"name": "vm", "scope": scope, "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"phase": "pending"},
    });
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&inst).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    key
}

/// The node instance `key` is on.
async fn placed_on(e: &Env, key: &torngat_store::Key) -> Value {
    let v = e.store.get(key).await.unwrap().unwrap();
    serde_json::from_slice::<Value>(&v.value).unwrap()["status"]["node"].clone()
}

/// #167 PR 6 (case 37, owner's decision Q262 a with the derived placement): a node whose compute
/// report was dropped as invalid gets no new instance until a good one arrives; its `compute` is
/// `starting` meanwhile. The registration itself is accepted, and the node is live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_placed_while_a_compute_report_is_dropped() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    // Room for the instance on the node, as a node reports it.
    let inventory = json!({"arch": "x86_64",
        "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 34}]});
    let bad = json!({"state": "active", "removal": 2});
    let status = |compute: Value| json!({"agent_version": "2026.1.0", "inventory": inventory, "compute": compute});
    register(&cfg, status(bad)).await.unwrap();
    let node = stored(&e, "n1").await;
    assert_eq!(node.status.compute, None);
    let h = node.health_of(torngat_api::node::Role::Compute).unwrap();
    assert_eq!(h.reason.as_deref(), Some("not_reported"));
    let key = pending_instance(&e).await;
    // Several passes of the scheduler (every 100 ms here).
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(placed_on(&e, &key).await, Value::Null);
    // The control: a good report, and the instance is placed.
    let good = json!({"state": "active", "instances": 0});
    register(&cfg, status(good)).await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while placed_on(&e, &key).await == Value::Null {
        assert!(std::time::Instant::now() < deadline, "never placed");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(placed_on(&e, &key).await, json!("n1"));
    e.store.shutdown().await.unwrap();
}

/// #167 PR 6: `status.compute_since` is server-set. `Register` stamps it when the report's state
/// or error changes (its absence included) and carries it over otherwise; a report can carry
/// neither it nor the roles view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_compute_report_s_time_is_stamped_by_the_controller_when_it_changes() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let since = || async { stored(&e, "n1").await.status.compute_since };
    let carried = json!({"compute_since": "2000-01-01T00:00:00Z",
        "roles": [{"role": "compute", "health": {"state": "ready", "message": "ready"}}]});
    let status = |version: &str, compute: Value| {
        let mut s = json!({"agent_version": version, "compute": compute});
        let more = carried.as_object().unwrap().clone();
        s.as_object_mut().unwrap().extend(more);
        s
    };
    let active = json!({"state": "active", "instances": 0});
    register(&cfg, status("2026.1.0", active.clone()))
        .await
        .unwrap();
    let first = since().await;
    assert!(first.is_some_and(|t| t.year() > 2000), "{first:?}");
    assert!(stored(&e, "n1").await.status.roles.is_empty());
    // The same state and error, another version and count: carried over.
    let more = json!({"state": "active", "instances": 3});
    register(&cfg, status("2026.1.1", more)).await.unwrap();
    assert_eq!(since().await, first);
    // An error, then none, then no report: each a change.
    let mut last = first;
    for compute in [
        json!({"state": "active", "instances": 3, "error": "no_acceleration"}),
        active,
        Value::Null,
    ] {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        register(&cfg, status("2026.1.0", compute.clone()))
            .await
            .unwrap();
        let now = since().await;
        assert!(
            now.is_some() && now > last,
            "{compute}: {now:?} after {last:?}"
        );
        last = now;
    }
    e.store.shutdown().await.unwrap();
}

/// #141 PR 2: `status.member_fault` is the node's word, stored as sent once it passes its check
/// (a token that does not refuses the registration, as `controller_refusal` does), and
/// `status.member_fault_since` is server-set: `Register` stamps it when the fault changes (its
/// absence included) and carries it over otherwise; a report cannot carry it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_member_fault_is_stored_and_its_time_stamped_by_the_controller() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let status = || async { stored(&e, "n1").await.status };
    let sent = |version: &str, fault: Option<&str>| {
        json!({"agent_version": version, "member_fault": fault,
               "member_fault_since": "2000-01-01T00:00:00Z"})
    };
    register(&cfg, sent("2026.1.0", None)).await.unwrap();
    assert_eq!(status().await.member_fault_since, None, "never changed");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    register(&cfg, sent("2026.1.0", Some("cannot_catch_up")))
        .await
        .unwrap();
    let s = status().await;
    assert_eq!(s.member_fault.as_deref(), Some("cannot_catch_up"));
    let first = s.member_fault_since;
    assert!(first.is_some_and(|t| t.year() > 2000), "{first:?}");
    // The same fault, another version: carried over.
    register(&cfg, sent("2026.1.1", Some("cannot_catch_up")))
        .await
        .unwrap();
    assert_eq!(status().await.member_fault_since, first);
    // A token that is not one: the registration is refused, nothing changes.
    let refused = register(&cfg, sent("2026.1.0", Some("Not a token"))).await;
    assert_eq!(
        refused.map_err(|s| s.code()),
        Err(tonic::Code::InvalidArgument)
    );
    assert_eq!(status().await.member_fault_since, first);
    // A later release's token, then none: each a change.
    let mut last = first;
    for fault in [Some("a_later_fault"), None] {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        register(&cfg, sent("2026.1.0", fault)).await.unwrap();
        let s = status().await;
        assert_eq!(s.member_fault.as_deref(), fault);
        assert!(
            s.member_fault_since.is_some() && s.member_fault_since > last,
            "{fault:?}: {:?} after {last:?}",
            s.member_fault_since
        );
        last = s.member_fault_since;
    }
    e.store.shutdown().await.unwrap();
}

//! A node's compute report (`status.compute`, #240 RR-5) over `Register`: one that fails its
//! checks is dropped (none stored), not the registration (owner's decision Q262 a); the rest of
//! the status is stored.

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
        "status": {"node": "n1", "phase": "running", "observed_generation": 1},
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

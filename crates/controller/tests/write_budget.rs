//! The write budget of a node, with the control service enforcing it (#158): what the store's
//! write counter sees of a node that changes its reports in a loop, that other nodes are not
//! slowed by it, and that a node's first registration is never refused. (The product only counts;
//! enforcement is switched on here by the test-only `with_enforced_write_budget`.)

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{Env, env_enforcing, n, node_cfg, set_phase};
use serde_json::json;
use tonic::transport::Channel;
use torngat_api::node::NodeStatus;
use torngat_controller::keys;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{InstanceReport, RegisterRequest};
use torngat_store::Precondition;
use uuid::Uuid;

const BURST: u32 = 10;

/// A budget that does not refill in a test.
async fn enforcing() -> Env {
    env_enforcing(BURST, Duration::from_secs(3600)).await
}

fn scope() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

async fn instance(e: &Env, name: &str, node: &str) -> Uuid {
    let uid = Uuid::now_v7();
    let o = json!({
        "metadata": {"name": name, "scope": scope(), "uid": uid, "generation": 2},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node, "node_uid": common::node_uid(node), "phase": "scheduled"},
    });
    e.store
        .put(
            keys::instance(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    uid
}

fn report(name: &str, uid: Uuid, message: &str) -> InstanceReport {
    InstanceReport {
        org: "acme".into(),
        project: "web".into(),
        name: name.into(),
        uid: uid.to_string(),
        phase: "running".into(),
        observed_generation: 2,
        runtime: "qemu".into(),
        message: message.into(),
    }
}

async fn client(e: &Env, node: &str) -> ControlClient<Channel> {
    torngat_agent::connect(&node_cfg(e, node, "active").await)
        .await
        .unwrap()
}

/// Reports `calls` messages alternating between two texts, from `node`'s instance `name`: how
/// many were answered, and how many were refused as `RESOURCE_EXHAUSTED`.
async fn alternate(
    c: &mut ControlClient<Channel>,
    name: &str,
    uid: Uuid,
    calls: usize,
) -> (usize, usize) {
    let (mut ok, mut refused) = (0, 0);
    for i in 0..calls {
        let message = if i % 2 == 0 { "a" } else { "b" };
        match c.report_instance(report(name, uid, message)).await {
            Ok(_) => ok += 1,
            Err(s) if s.code() == tonic::Code::ResourceExhausted => refused += 1,
            Err(s) => panic!("{s:?}"),
        }
    }
    (ok, refused)
}

/// A node that changes an instance's message 1,000 times causes at most its burst of writes; the
/// others are refused, with a time to come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_node_changing_its_reports_is_bounded() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, before) = e.store.op_counts();
    let (ok, refused) = alternate(&mut c, "vm-1", uid, 1000).await;
    let (_, after) = e.store.op_counts();
    // A report that repeats what is stored writes nothing and is answered; the others are
    // refused once the burst is spent.
    assert!(ok >= BURST as usize, "{ok}");
    assert_eq!(ok + refused, 1000);
    assert!(refused >= 400, "{refused}");
    assert_eq!(
        after - before,
        u64::from(BURST),
        "writes: the burst, no more"
    );
    let err = c
        .report_instance(report("vm-1", uid, "c"))
        .await
        .unwrap_err();
    let ms: u64 = err
        .metadata()
        .get(torngat_proto::leader::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(ms >= 1000, "{ms}");
    e.store.shutdown().await.unwrap();
}

/// While one node is over its budget the others report as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_nodes_reports_all_pass_meanwhile() {
    let e = enforcing().await;
    let mut a = client(&e, "n1").await;
    let mut b = client(&e, "n2").await;
    let (ua, ub) = (
        instance(&e, "vm-1", "n1").await,
        instance(&e, "vm-2", "n2").await,
    );
    let (_, refused) = alternate(&mut a, "vm-1", ua, 50).await;
    assert!(refused > 0, "n1 is over its budget");
    let (ok, refused) = alternate(&mut b, "vm-2", ub, BURST as usize).await;
    assert_eq!((ok, refused), (BURST as usize, 0));
    e.store.shutdown().await.unwrap();
}

/// A node whose bucket is empty still makes its first registration: it is what makes it `active`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_registration_is_never_refused() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, refused) = alternate(&mut c, "vm-1", uid, 50).await;
    assert!(refused > 0, "the bucket is empty");
    // The node is made again as a node that has not registered yet.
    set_phase(&e, "n1", "joining").await;
    let status = NodeStatus {
        agent_version: Some("2026.1.0".into()),
        ..Default::default()
    };
    c.register(RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let stored: torngat_api::node::Node = serde_json::from_slice(
        &e.store
            .get(&keys::node(&n("n1")).unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(stored.status.phase, torngat_api::node::NodePhase::Active);
    e.store.shutdown().await.unwrap();
}

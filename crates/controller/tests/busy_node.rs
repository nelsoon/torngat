//! A node busy in a pass still reads its stream (#503): the controller's changes are taken in as
//! they come, so a busy node is not taken for stalled; changes that come during a pass cost one
//! pass, not one each; and a stream the controller ends with "compare again" is opened again and
//! compared at once, in the same session, while the pass in flight goes on. The real agent's
//! session against the real controller, with the fake runtime's stops and starts held.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Env, change_instance, env_with, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_proto::v1::HeartbeatRequest;

/// One session of the node of `cfg`, as the agent runs it, in a task of its own, without storage;
/// what the node's heartbeats say of its stream, read when called.
fn session(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
) -> (
    tokio::task::JoinHandle<torngat_agent::Ended>,
    impl Fn() -> HeartbeatRequest,
) {
    let runtime = runtime.clone();
    let kept = torngat_agent::Kept::default();
    let beat = kept.heartbeats().unwrap();
    let s = tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let mut storage = torngat_agent::Storage::new(
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            torngat_agent::cluster_uid(&cfg.ca_pem).unwrap(),
        );
        let mut importer =
            torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
        torngat_agent::session(
            &connector,
            &cfg,
            &runtime,
            &mut storage,
            &mut importer,
            &mut torngat_agent::net::Off,
            &kept,
        )
        .await
    });
    (s, beat)
}

/// Puts instance `name`, running, on node `n1`; its key and uid.
async fn placed(e: &Env, name: &str) -> (torngat_store::Key, uuid::Uuid) {
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let key = torngat_controller::keys::instance(&scope, &n(name)).unwrap();
    let uid = uuid::Uuid::now_v7();
    let inst = json!({
        "metadata": {"name": name, "scope": scope, "uid": uid, "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "scheduled"},
    });
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&inst).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    (key, uid)
}

/// Sets the stored instance at `key` to `power`, at its next generation.
async fn power(e: &Env, key: &torngat_store::Key, power: &str) {
    change_instance(&e.store, key, |v: &mut Value| {
        v["spec"]["power_state"] = json!(power);
        let g = v["metadata"]["generation"].as_u64().unwrap();
        v["metadata"]["generation"] = json!(g + 1);
    })
    .await;
}

/// Waits until `f` holds, at most `within`.
async fn until<F: Future<Output = bool>>(what: &str, within: Duration, f: impl Fn() -> F) {
    assert!(
        within_time(within, f).await,
        "{what}: not within {within:?}"
    );
}

/// Whether `f` holds within `within`.
async fn within_time<F: Future<Output = bool>>(within: Duration, f: impl Fn() -> F) -> bool {
    let deadline = Instant::now() + within;
    while !f().await {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    true
}

/// Whether the node applied every message the controller sent it on its open stream.
fn caught_up(e: &Env, beat: &impl Fn() -> HeartbeatRequest) -> bool {
    let b = beat();
    e.ctl.sync_stream_of(&n("n1")) == Some(b.stream)
        && e.ctl.sync_quiet_seq_of(&n("n1")) == Some(b.seq)
}

/// A stop held for five heartbeats while the controller sends a change at each: the node takes
/// each in as it comes (its heartbeats carry the controller's `seq`), so the controller never
/// takes it for stalled: no "compare again", the same stream throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_node_is_not_taken_for_stalled() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "vm-0").await;
    let (s, beat) = session(cfg, &runtime);
    until("running", Duration::from_secs(20), || async {
        runtime.starts(uid) == 1
    })
    .await;
    until("caught up", Duration::from_secs(10), || async {
        caught_up(&e, &beat)
    })
    .await;
    let stream = e.ctl.sync_stream_of(&n("n1")).unwrap();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_stops(hold.clone());
    power(&e, &key, "stopped").await;
    until("the stop held", Duration::from_secs(10), || async {
        runtime.holding() == 1
    })
    .await;
    let held = Instant::now();
    let mut more = Vec::new();
    for i in 1..=5 {
        more.push(placed(&e, &format!("vm-{i}")).await.1);
        tokio::time::sleep(torngat_agent::HEARTBEAT_EVERY).await;
    }
    let taken_in = within_time(Duration::from_secs(4), || async { caught_up(&e, &beat) }).await;
    // Five heartbeats and more since the step was held.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(held.elapsed() >= torngat_agent::HEARTBEAT_EVERY * 5);
    assert_eq!(runtime.holding(), 1, "the stop is still held");
    assert_eq!(e.ctl.sync_compares_ordered(), 0, "taken for stalled");
    assert_eq!(e.ctl.sync_stream_of(&n("n1")), Some(stream));
    assert!(
        taken_in,
        "the changes are not taken in while the stop is held"
    );
    hold.add_permits(100);
    until("the others started", Duration::from_secs(20), || async {
        more.iter().all(|u| runtime.starts(*u) == 1)
    })
    .await;
    assert_eq!(e.ctl.sync_compares_ordered(), 0);
    assert_eq!(e.ctl.sync_stream_of(&n("n1")), Some(stream));
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// Twenty instances placed while a stop is held: once it is released, they all start within two
/// passes, not one pass for each message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_that_come_together_cost_one_pass() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "vm-0").await;
    let (s, beat) = session(cfg, &runtime);
    until("running", Duration::from_secs(20), || async {
        runtime.starts(uid) == 1
    })
    .await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_stops(hold.clone());
    power(&e, &key, "stopped").await;
    until("the stop held", Duration::from_secs(10), || async {
        runtime.holding() == 1
    })
    .await;
    let applied = beat().seq;
    let mut more = Vec::new();
    for i in 1..=20 {
        more.push(placed(&e, &format!("vm-{i}")).await.1);
    }
    // All twenty sent (one message each) and taken in; bounded, as a node that does not read
    // its stream while busy never takes them in.
    let taken_in = within_time(Duration::from_secs(3), || async {
        beat().seq >= applied + 20 && caught_up(&e, &beat)
    })
    .await;
    assert!(
        taken_in,
        "the twenty changes not taken in while the stop is held"
    );
    hold.add_permits(100);
    until("all twenty started", Duration::from_secs(60), || async {
        more.iter().all(|u| runtime.starts(*u) == 1)
    })
    .await;
    // The passes that started them (a report's echo from the controller may wake one more, which
    // starts nothing).
    let passes: std::collections::BTreeSet<u64> = more
        .iter()
        .map(|u| runtime.look_of_start(*u).unwrap())
        .collect();
    assert!(
        passes.len() <= 2,
        "{} passes for twenty changes",
        passes.len()
    );
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A stop held, and the controller ends the node's stream with "compare again": the node opens a
/// new stream and compares there at once, in the same session, while the stop is still held. The
/// stop then ends, and an instance still wanted is never stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ended_during_a_pass_is_opened_again_and_compared_while_the_step_runs() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (one_key, one) = placed(&e, "vm-1").await;
    let (two_key, two) = placed(&e, "vm-2").await;
    let (s, beat) = session(cfg, &runtime);
    until("running", Duration::from_secs(20), || async {
        runtime.starts(one) == 1 && runtime.starts(two) == 1
    })
    .await;
    until("caught up", Duration::from_secs(10), || async {
        caught_up(&e, &beat)
    })
    .await;
    let stream = e.ctl.sync_stream_of(&n("n1")).unwrap();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_stops(hold.clone());
    power(&e, &one_key, "stopped").await;
    until("the stop held", Duration::from_secs(10), || async {
        runtime.holding() == 1
    })
    .await;
    assert!(
        e.ctl
            .end_sync_stream_of(&n("n1"), tonic::Status::aborted("compare again"))
    );
    // A second change meanwhile: what the new comparison gives.
    change_instance(&e.store, &two_key, |v: &mut Value| {
        v["metadata"]["labels"] = json!({"k": "v"});
    })
    .await;
    until(
        "a new stream compared while the stop is held",
        Duration::from_secs(5),
        || async {
            e.ctl.sync_stream_of(&n("n1")).is_some_and(|s| s != stream) && caught_up(&e, &beat)
        },
    )
    .await;
    assert_eq!(runtime.holding(), 1, "the stop is still held");
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    hold.add_permits(100);
    until("stopped", Duration::from_secs(10), || async {
        !runtime.running().await.contains(&one)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(runtime.stops(two), 0);
    assert!(runtime.running().await.contains(&two));
    assert_eq!(runtime.starts(two), 1);
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    s.abort();
    e.store.shutdown().await.unwrap();
}

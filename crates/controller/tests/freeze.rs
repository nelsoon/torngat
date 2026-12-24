//! The operator's freeze of an organization or a project, end to end (#552 R3-12): the real
//! agent's session against the real controller, with the fake runtime. A freeze stops what runs, a
//! lift starts it again, and nothing under a freeze starts, whatever comes with it or while a pass
//! is in flight. One that refuses changes alone lets everything run. The freezes are records written by the test: nothing writes one yet.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Env, env_with, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::holds::{FROZEN, NOT_TOLD, Standing};
use torngat_agent::runtime::{INTERFACES_TAKEN, PROCESS_ENDED};
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_api::Scope;
use torngat_store::{Key, Operation, Precondition, Transaction};
use uuid::Uuid;

/// A session of the node of `cfg`, as the agent runs it, without storage.
fn session(cfg: AgentConfig, runtime: &FakeRuntime) -> tokio::task::JoinHandle<()> {
    session_keeping(cfg, runtime, torngat_agent::Kept::default())
}

/// As [`session`], with what the agent keeps given by the test.
fn session_keeping(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
    kept: torngat_agent::Kept,
) -> tokio::task::JoinHandle<()> {
    let runtime = runtime.clone();
    tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let mut storage = torngat_agent::Storage::new(
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            torngat_agent::cluster_uid(&cfg.ca_pem).unwrap(),
        );
        let mut importer =
            torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
        let ended = torngat_agent::session(
            &connector,
            &cfg,
            &runtime,
            &mut storage,
            &mut importer,
            &mut torngat_agent::net::Off,
            &kept,
        )
        .await;
        panic!("the session ended: {ended:?}");
    })
}

fn project(name: &str) -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n(name),
    }
}

/// Instance `name` of `scope`, wanted running, placed on node `n1`: its key, uid and record.
fn placed(scope: &Scope, name: &str) -> (Key, Uuid, Vec<u8>) {
    let uid = Uuid::now_v7();
    let inst = json!({
        "metadata": {"name": name, "scope": scope, "uid": uid, "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "scheduled"},
    });
    let key = torngat_controller::keys::instance(scope, &n(name)).unwrap();
    (key, uid, serde_json::to_vec(&inst).unwrap())
}

async fn put(e: &Env, key: &Key, value: Vec<u8>) {
    let put = e.store.put(key.clone(), value, Precondition::None);
    put.await.unwrap();
}

fn freeze_key(scope: &Scope) -> Key {
    Key::new("holds", scope.segments()).unwrap()
}

async fn until<F: Future<Output = bool>>(what: &str, f: impl Fn() -> F) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f().await {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// What the store holds of the instance at `key`.
async fn stored(e: &Env, key: &Key) -> Value {
    serde_json::from_slice(&e.store.get(key).await.unwrap().unwrap().value).unwrap()
}

/// A freeze of the organization stops its running instance, which its node reports stopped with
/// the fixed message; the record is otherwise as it was: the wish, the generation. The lift
/// starts it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freeze_stops_an_instance_and_its_lift_starts_it_again() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid, value) = placed(&project("web"), "vm");
    put(&e, &key, value).await;
    let s = session(cfg, &runtime);
    until("running", || async {
        stored(&e, &key).await["status"]["phase"] == "running"
    })
    .await;
    let spec = stored(&e, &key).await["spec"].clone();
    let acme = freeze_key(&Scope::Organization { org: n("acme") });
    put(&e, &acme, b"any".to_vec()).await;
    until("reported stopped", || async {
        stored(&e, &key).await["status"]["phase"] == "stopped"
    })
    .await;
    assert!(!runtime.running().await.contains(&uid));
    let frozen = stored(&e, &key).await;
    assert_eq!(frozen["status"]["message"], FROZEN);
    assert_eq!(frozen["status"]["observed_generation"], 1);
    assert_eq!(frozen["metadata"]["generation"], 1);
    assert_eq!(frozen["spec"], spec, "the wish is the customer's");
    e.store.delete(acme, Precondition::None).await.unwrap();
    until("running again", || async {
        stored(&e, &key).await["status"]["phase"] == "running"
    })
    .await;
    assert_eq!(runtime.starts(uid), 2);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// An instance placed as the freeze lands (the scheduler had not seen it) never starts: its node
/// is told of the freeze before the instance. Reported stopped, on the node it was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_placed_as_the_freeze_lands_never_starts() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (other, other_uid, value) = placed(&project("db"), "vm");
    put(&e, &other, value).await;
    let s = session(cfg, &runtime);
    until("the stream compared", || async {
        runtime.starts(other_uid) == 1
    })
    .await;
    let mut keys = Vec::new();
    for i in 0..10 {
        let (key, uid, value) = placed(&project("web"), &format!("vm-{i}"));
        let mut writes = vec![Operation::Put {
            key: key.clone(),
            value,
        }];
        if i == 0 {
            let key = freeze_key(&project("web"));
            let value = b"any".to_vec();
            writes.push(Operation::Put { key, value });
        }
        let both = Transaction::new(vec![], writes);
        e.store.transact(both).await.unwrap();
        keys.push((key, uid));
    }
    for (key, uid) in &keys {
        until("reported stopped", || async {
            stored(&e, key).await["status"]["phase"] == "stopped"
        })
        .await;
        assert_eq!(runtime.starts(*uid), 0);
    }
    assert!(runtime.running().await.contains(&other_uid), "not frozen");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A freeze that comes while a pass is in flight, on a view from before it, holds the starts that
/// pass has still to make: the freezes are asked for at each start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freeze_holds_the_next_start_of_a_pass_in_flight() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    // In the order the pass takes them (by uid, which is by time here).
    let (first_key, first, value) = placed(&project("db"), "first");
    put(&e, &first_key, value).await;
    let (key, uid, value) = placed(&project("web"), "second");
    put(&e, &key, value).await;
    let s = session(cfg, &runtime);
    until("the first start held", || async { runtime.holding() == 1 }).await;
    put(&e, &freeze_key(&project("web")), b"any".to_vec()).await;
    // Time for the node's reader to take it in while the start is held.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(runtime.holding(), 1, "the pass is still in flight");
    hold.add_permits(100);
    until("the second reported stopped", || async {
        stored(&e, &key).await["status"]["phase"] == "stopped"
    })
    .await;
    assert_eq!(runtime.starts(uid), 0, "started by the pass in flight");
    assert_eq!(runtime.starts(first), 1);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// The record of a freeze at `level`, as the API writes it.
fn record(level: &str) -> Vec<u8> {
    let record = json!({
        "v": 1, "uid": Uuid::now_v7(), "node_uid": Uuid::now_v7(), "level": level,
        "deletes": "refused", "reason": "a test", "by": "admin:test",
        "time": "2026-12-22T10:00:00Z", "changes": [],
    });
    serde_json::to_vec(&record).unwrap()
}

/// Under a freeze of changes alone an instance runs on, and a node started again, which has none
/// running and is told nothing of that freeze, starts it. Made to stop, the freeze stops it; made
/// to refuse changes alone again, it starts, as after a lift; damaged, it stops it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freeze_of_changes_lets_an_instance_run() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid, value) = placed(&project("web"), "vm");
    put(&e, &key, value).await;
    let web = freeze_key(&project("web"));
    put(&e, &web, record("changes")).await;
    let phase = async |want: &str| {
        until(want, || async {
            stored(&e, &key).await["status"]["phase"] == want
        })
        .await;
    };
    let s = session(cfg.clone(), &runtime);
    phase("running").await;
    s.abort();

    // The node starts again.
    let runtime = FakeRuntime::default();
    let s = session(cfg, &runtime);
    until("started again", || async { runtime.starts(uid) == 1 }).await;
    phase("running").await;

    for (value, runs) in [
        (record("stopped"), false),
        (record("changes"), true),
        (b"damaged".to_vec(), false),
    ] {
        put(&e, &web, value).await;
        phase(if runs { "running" } else { "stopped" }).await;
        assert_eq!(runtime.running().await.contains(&uid), runs);
        let message = &stored(&e, &key).await["status"]["message"];
        assert_eq!(*message == FROZEN, !runs, "{message}");
    }
    assert_eq!(runtime.starts(uid), 2);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

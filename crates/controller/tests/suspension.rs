//! The operator's suspension of an organization or a project, end to end (#552 R3-12): the real
//! agent's session against the real controller, with the fake runtime. A suspension stops what runs, a
//! resume starts it again, and nothing under a suspension starts, whatever comes with it or while a pass
//! is in flight. One that refuses changes alone lets everything run. The suspensions are records that
//! the test writes itself.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Env, env_with, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::holds::{NOT_TOLD, SUSPENDED, Standing};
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

fn suspension_key(scope: &Scope) -> Key {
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

/// A suspension of the organization stops its running instance, which its node reports stopped with
/// the fixed message; the record is otherwise as it was: the wish, the generation. The resume
/// starts it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspension_stops_an_instance_and_its_resume_starts_it_again() {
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
    let acme = suspension_key(&Scope::Organization { org: n("acme") });
    put(&e, &acme, b"any".to_vec()).await;
    until("reported stopped", || async {
        stored(&e, &key).await["status"]["phase"] == "stopped"
    })
    .await;
    assert!(!runtime.running().await.contains(&uid));
    let suspended = stored(&e, &key).await;
    assert_eq!(suspended["status"]["message"], SUSPENDED);
    assert_eq!(suspended["status"]["observed_generation"], 1);
    assert_eq!(suspended["metadata"]["generation"], 1);
    assert_eq!(suspended["spec"], spec, "the wish is the customer's");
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

/// An instance placed as the suspension lands (the scheduler had not seen it) never starts: its node
/// is told of the suspension before the instance. Reported stopped, on the node it was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_placed_as_the_suspension_lands_never_starts() {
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
            let key = suspension_key(&project("web"));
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
    assert!(
        runtime.running().await.contains(&other_uid),
        "not suspended"
    );
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A suspension that comes while a pass is in flight, on a view from before it, holds the starts that
/// pass has still to make: the suspensions are asked for at each start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspension_holds_the_next_start_of_a_pass_in_flight() {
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
    put(&e, &suspension_key(&project("web")), b"any".to_vec()).await;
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

/// A suspended instance does not keep the names of its interfaces from another whose uid ends alike
/// (#571), though it has run on the node and the other has not. Resumed, it is the one refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspended_instance_does_not_keep_its_interfaces_from_another() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid, value) = placed(&project("web"), "vm");
    put(&e, &key, value).await;
    let s = session(cfg, &runtime);
    until("running", || async { runtime.starts(uid) == 1 }).await;
    let (twin_key, _, value) = placed(&project("db"), "vm");
    let mut twin = *uid.as_bytes();
    twin[0] ^= 1;
    let twin = Uuid::from_bytes(twin);
    let mut value: Value = serde_json::from_slice(&value).unwrap();
    value["metadata"]["uid"] = json!(twin);
    put(&e, &twin_key, serde_json::to_vec(&value).unwrap()).await;
    let shows = async |key: &Key, phase: &str, why: Option<&str>| {
        until(phase, || async {
            let status = stored(&e, key).await["status"].clone();
            status["phase"] == phase && status["message"].as_str() == why
        })
        .await;
    };
    shows(&twin_key, "failed", Some(INTERFACES_TAKEN)).await;

    let web = suspension_key(&project("web"));
    put(&e, &web, b"any".to_vec()).await;
    shows(&key, "stopped", Some(SUSPENDED)).await;
    shows(&twin_key, "running", None).await;
    assert_eq!(runtime.running().await, [twin]);
    e.store.delete(web, Precondition::None).await.unwrap();
    shows(&key, "failed", Some(INTERFACES_TAKEN)).await;
    assert_eq!((runtime.starts(uid), runtime.starts(twin)), (1, 1));
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A suspended instance is not taken for one whose process ended (#701), also when its guest had
/// ended by itself just before the suspension: it stays stopped over the ticks at which the agent looks
/// for those. The resume starts it once, and it says nothing of its process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspended_instance_is_not_started_again() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let vms = [
        placed(&project("web"), "vm"),
        placed(&project("web"), "ended"),
    ];
    for (key, _, value) in &vms {
        put(&e, key, value.clone()).await;
    }
    let kept = torngat_agent::Kept::default();
    let held = kept.held_revisions().unwrap();
    let suspensions = || held(torngat_proto::v1::Kind::Holds, "");
    let s = session_keeping(cfg, &runtime, kept);
    let all = async |phase: &str, why: Option<&str>| {
        for (key, ..) in &vms {
            until(phase, || async {
                let status = stored(&e, key).await["status"].clone();
                assert_ne!(status["message"], PROCESS_ENDED);
                status["phase"] == phase && status["message"].as_str() == why
            })
            .await;
        }
    };
    all("running", None).await;
    let web = suspension_key(&project("web"));
    // The guest ends just before the suspension: no pass of the agent looks between the two, as it would
    // start it again, and say so. The one in flight is past both, at the start of a third.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    let (other, _, value) = placed(&project("db"), "other");
    put(&e, &other, value).await;
    until("a start held", || async { runtime.holding() == 1 }).await;
    let told = suspensions();
    runtime.ends(vms[1].1);
    put(&e, &web, b"any".to_vec()).await;
    until("the node told", || async { suspensions() != told }).await;
    hold.add_permits(100);
    all("stopped", Some(SUSPENDED)).await;
    tokio::time::sleep(2 * torngat_agent::STORAGE_RETRY + Duration::from_secs(1)).await;
    all("stopped", Some(SUSPENDED)).await;
    assert_eq!(
        vms.each_ref().map(|(_, uid, _)| runtime.starts(*uid)),
        [1, 1]
    );

    e.store.delete(web, Precondition::None).await.unwrap();
    all("running", None).await;
    assert_eq!(
        vms.each_ref().map(|(_, uid, _)| runtime.starts(*uid)),
        [2, 2]
    );
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// The agent's passes over one instance, made by the test itself: none starts it.
struct Passes {
    e: Env,
    client: torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
    runtime: FakeRuntime,
    key: Key,
    inst: torngat_api::compute::Instance,
    reported: std::collections::BTreeMap<Uuid, (String, u64, String)>,
    ports: std::sync::Mutex<std::collections::BTreeMap<Uuid, bool>>,
    taken: Option<std::collections::BTreeSet<Uuid>>,
    runs: std::collections::BTreeMap<Uuid, torngat_agent::Run>,
    holdback: torngat_agent::budget::HeldBack,
}

impl Passes {
    /// With the instance running.
    async fn new() -> Self {
        let e = env_with(Vec::new(), false, false).await;
        let cfg = node_cfg(&e, "n1", "active").await;
        let (key, _, value) = placed(&project("web"), "vm");
        put(&e, &key, value.clone()).await;
        let inst = serde_json::from_slice(&value).unwrap();
        let runtime = FakeRuntime::default();
        runtime.start(&inst, &[]).await.unwrap();
        Self {
            client: torngat_agent::connect(&cfg).await.unwrap(),
            e,
            runtime,
            key,
            inst,
            reported: Default::default(),
            ports: Default::default(),
            taken: Some(Default::default()),
            runs: Default::default(),
            holdback: Default::default(),
        }
    }

    /// One pass: the phase and message stored after it.
    async fn pass(&mut self, standing: impl Fn() -> Standing) -> (String, Option<String>) {
        torngat_agent::reconcile(
            &mut self.client,
            &self.runtime,
            std::slice::from_ref(&self.inst),
            |_| torngat_agent::Disks::default(),
            &mut self.reported,
            |_| standing(),
            || false,
            || None,
            &self.ports,
            &mut self.taken,
            &mut self.runs,
            &mut self.holdback,
        )
        .await
        .unwrap();
        let status = stored(&self.e, &self.key).await["status"].clone();
        let text = |v: &Value| v.as_str().map(str::to_owned);
        (text(&status["phase"]).unwrap(), text(&status["message"]))
    }
}

/// A node that does not know the suspensions starts no instance whose process ended (#701): it waits
/// for the controllers, and says so; told them, it says that the process ended. One told more since
/// the instance's view leaves its hold as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_that_ended_waits_for_the_suspensions() {
    let mut p = Passes::new().await;
    // It runs; then its process ended, soon after its start.
    for (standing, phase, why) in [
        (Standing::Free, "running", None),
        (Standing::Superseded, "running", None),
        (Standing::Free, "starting", Some(PROCESS_ENDED)),
        (Standing::Unknown, "starting", Some(NOT_TOLD)),
        (Standing::Unknown, "starting", Some(NOT_TOLD)),
        (Standing::Free, "starting", Some(PROCESS_ENDED)),
    ] {
        let now = p.pass(|| standing).await;
        assert_eq!((now.0.as_str(), now.1.as_deref()), (phase, why));
        p.runtime.ends(p.inst.metadata.uid);
    }
    assert_eq!(p.runtime.starts(p.inst.metadata.uid), 1);
    p.e.store.shutdown().await.unwrap();
}

/// An instance stopped for a suspension that is resumed at that moment is not taken for one whose
/// process ended (#701).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_stopped_as_its_suspension_is_lifted_did_not_end() {
    let mut p = Passes::new().await;
    assert_eq!(p.pass(|| Standing::Free).await.0, "running");
    // Asked at the pass's start, at the instance's turn (suspended), and just before the stop.
    let asked = std::cell::Cell::new(0);
    let resumed = || {
        asked.set(asked.get() + 1);
        match asked.get() {
            2 => Standing::Suspended,
            _ => Standing::Free,
        }
    };
    let now = p.pass(resumed).await;
    assert_eq!(
        (now.0.as_str(), now.1.as_deref()),
        ("stopped", Some(SUSPENDED))
    );
    assert_eq!(asked.get(), 3);
    // To be started, at once: only the test's own refusal of a start holds it.
    let now = p.pass(|| Standing::Free).await;
    let why = torngat_agent::runtime::COMPUTE_BEING_REMOVED;
    assert_eq!((now.0.as_str(), now.1.as_deref()), ("failed", Some(why)));
    p.e.store.shutdown().await.unwrap();
}

/// A start that is asked is the controllers' to grant (#145): a node that is sent it, as with any change
/// of the record, starts nothing before the instance is wanted running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_is_only_asked_starts_nothing_on_the_node() {
    use torngat_api::compute::PowerState;
    let mut p = Passes::new().await;
    p.inst.spec.power_state = PowerState::Stopped;
    p.inst.status.start_asked = true;
    p.inst.status.pending_operation = Some(Uuid::now_v7());
    // The first pass stops it, the second finds it stopped: the one start is that of `Passes`.
    for _ in 0..2 {
        assert_eq!(p.pass(|| Standing::Free).await.0, "stopped");
        assert!(p.runtime.running().await.is_empty());
        assert_eq!(p.runtime.starts(p.inst.metadata.uid), 1);
    }
    p.inst.spec.power_state = PowerState::Running;
    p.inst.status.start_asked = false;
    // Granted, it is to be started: only the test's own refusal of a start holds it.
    let now = p.pass(|| Standing::Free).await;
    let why = torngat_agent::runtime::COMPUTE_BEING_REMOVED;
    assert_eq!((now.0.as_str(), now.1.as_deref()), ("failed", Some(why)));
    p.e.store.shutdown().await.unwrap();
}

/// The record of a suspension at `level`, as the API writes it.
fn record(level: &str) -> Vec<u8> {
    let record = json!({
        "v": 1, "uid": Uuid::now_v7(), "node_uid": Uuid::now_v7(), "level": level,
        "deletes": "refused", "reason": "a test", "by": "admin:test",
        "time": "2026-12-22T10:00:00Z", "changes": [],
    });
    serde_json::to_vec(&record).unwrap()
}

/// Under a suspension of changes alone an instance runs on, and a node started again, which has none
/// running and is told nothing of that suspension, starts it. Made to stop, the suspension stops it; made
/// to refuse changes alone again, it starts, as after a resume; damaged, it stops it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspension_of_changes_lets_an_instance_run() {
    let e = env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let runtime = FakeRuntime::default();
    let (key, uid, value) = placed(&project("web"), "vm");
    put(&e, &key, value).await;
    let web = suspension_key(&project("web"));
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
        assert_eq!(*message == SUSPENDED, !runs, "{message}");
    }
    assert_eq!(runtime.starts(uid), 2);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

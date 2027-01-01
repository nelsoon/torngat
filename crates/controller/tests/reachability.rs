//! A node's reachability (`status.reachability`, #167 PR 7, owner's decision Q267 a): the leader's
//! pass writes it only when it changes, `offline` after 60 s without a heartbeat and only once the
//! leader has led as long, `online` at the next `Register` or the pass after the next heartbeat.
//! No decision reads it. The pass runs on a controlled clock here: no test waits a minute.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{Env, n, node_cfg};
use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_agent::AgentConfig;
use torngat_api::node::{Node, ReachabilityState};
use torngat_controller::reachability::reachability_once;
use torngat_controller::{Controller, REACHABILITY_OFFLINE_AFTER};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RegisterRequest;
use torngat_store::{Precondition, StoreError};

const S: fn(u64) -> Duration = Duration::from_secs;

async fn register(cfg: &AgentConfig, status: Value) {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
}

async fn stored(e: &Env, node: &str) -> (u64, Node) {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    (v.revision, serde_json::from_slice(&v.value).unwrap())
}

async fn state(e: &Env, node: &str) -> Option<ReachabilityState> {
    stored(e, node).await.1.status.reachability.map(|r| r.state)
}

/// One pass of `ctl` as the leader at `at` (and the wall clock `wall`), having led since `led`:
/// how many records it wrote.
async fn pass_of(ctl: &Controller, led: Instant, at: Instant, wall: OffsetDateTime) -> usize {
    reachability_once(ctl.sched(), led, (at, wall))
        .await
        .unwrap()
}

/// [`pass_of`] by the test's controller, at the wall clock's now.
async fn pass(e: &Env, led: Instant, at: Instant) -> usize {
    pass_of(&e.ctl, led, at, OffsetDateTime::now_utc()).await
}

/// Case 42, on a controlled clock: a node the leader has not heard for 60 s is `offline`, with
/// `last_seen` its last heartbeat there; 59 s is not enough. The pass's write moves the record's
/// revision, so a write conditioned on one read before it (an API update with an older etag) is
/// refused. Heard again, the node is `online` at the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_offline_after_sixty_seconds_without_a_heartbeat() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, json!({"agent_version": "2026.1.0"})).await;
    assert_eq!(state(&e, "n1").await, Some(ReachabilityState::Online));
    // Led since `led`; its last heartbeat 100 s later.
    let led = Instant::now();
    e.ctl.live.touch_at(e.uid("n1").await, led + S(100));
    let wall = OffsetDateTime::now_utc();
    assert_eq!(pass_of(&e.ctl, led, led + S(159), wall).await, 0);
    assert_eq!(state(&e, "n1").await, Some(ReachabilityState::Online));
    let (rev, read) = stored(&e, "n1").await;
    assert_eq!(pass_of(&e.ctl, led, led + S(160), wall).await, 1);
    let (after, _) = stored(&e, "n1").await;
    assert!(after > rev, "{after} > {rev}");
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let stale = e
        .store
        .put(
            key,
            serde_json::to_vec(&read).unwrap(),
            Precondition::Revision(rev),
        )
        .await;
    assert!(
        matches!(stale, Err(StoreError::PreconditionFailed { .. })),
        "{stale:?}"
    );
    let r = stored(&e, "n1").await.1.status.reachability.unwrap();
    assert_eq!(r.state, ReachabilityState::Offline);
    assert_eq!(r.since, wall);
    // The wall clock of the write, less the 60 s since the heartbeat.
    assert_eq!(r.last_seen, Some(wall - time::Duration::seconds(60)));
    // Its next heartbeat (the handler counts it so), then the next pass: `online`.
    e.ctl.live.touch(&torngat_controller::identity::Caller {
        name: n("n1"),
        uid: e.uid("n1").await,
    });
    assert_eq!(pass(&e, led, Instant::now()).await, 1);
    let r = stored(&e, "n1").await.1.status.reachability.unwrap();
    assert_eq!((r.state, r.last_seen), (ReachabilityState::Online, None));
    e.store.shutdown().await.unwrap();
}

/// Cases 43, 44: a new leader calls no node offline before it has led 60 s (its table starts
/// empty), a node it never heard is then `offline` with no `last_seen`, and a node recorded
/// `offline` stays so until it is heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_leader_calls_no_node_offline_before_it_led_sixty_seconds() {
    let e = common::env_with(Vec::new(), false, false).await;
    let one = node_cfg(&e, "n1", "active").await;
    let two = node_cfg(&e, "n2", "active").await;
    register(&one, json!({})).await;
    register(&two, json!({})).await;
    // A new leader whose table holds nothing: the nodes registered with another one.
    let new_leader = || {
        Controller::new(
            e.store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        )
    };
    let ctl = new_leader();
    let (led, wall) = (Instant::now(), OffsetDateTime::now_utc());
    assert_eq!(pass_of(&ctl, led, led + S(59), wall).await, 0);
    assert_eq!(state(&e, "n1").await, Some(ReachabilityState::Online));
    assert_eq!(pass_of(&ctl, led, led + S(60), wall).await, 2);
    for node in ["n1", "n2"] {
        let r = stored(&e, node).await.1.status.reachability.unwrap();
        assert_eq!((r.state, r.last_seen), (ReachabilityState::Offline, None));
    }
    // Another new leader: what is `offline` stays so, for its first minute and after, until heard.
    let ctl = new_leader();
    let led = Instant::now();
    for at in [S(1), S(59), S(120)] {
        assert_eq!(pass_of(&ctl, led, led + at, wall).await, 0);
    }
    ctl.live.touch_at(e.uid("n2").await, led + S(130));
    assert_eq!(pass_of(&ctl, led, led + S(131), wall).await, 1);
    assert_eq!(state(&e, "n1").await, Some(ReachabilityState::Offline));
    assert_eq!(state(&e, "n2").await, Some(ReachabilityState::Online));
    e.store.shutdown().await.unwrap();
}

/// Case 45: an offline node that comes back writes `online` with its status in its `Register`'s
/// one write, and a `Register` with nothing new writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_writes_online_with_the_status_in_one_write() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, json!({"agent_version": "2026.1.0"})).await;
    let led = Instant::now();
    assert_eq!(pass(&e, led, led + S(600)).await, 1);
    assert_eq!(state(&e, "n1").await, Some(ReachabilityState::Offline));
    let (rev, _) = stored(&e, "n1").await;
    let (_, writes) = e.store.op_counts();
    register(&cfg, json!({"agent_version": "2026.1.1"})).await;
    assert_eq!(e.store.op_counts().1, writes + 1, "one write");
    let (after, node) = stored(&e, "n1").await;
    assert!(after > rev);
    let r = node.status.reachability.unwrap();
    assert_eq!((r.state, r.last_seen), (ReachabilityState::Online, None));
    assert_eq!(node.status.agent_version.as_deref(), Some("2026.1.1"));
    // The same report again: nothing written, `online` carried over.
    register(&cfg, json!({"agent_version": "2026.1.1"})).await;
    assert_eq!(e.store.op_counts().1, writes + 1, "nothing new");
    assert_eq!(stored(&e, "n1").await.1.status.reachability, Some(r));
    e.store.shutdown().await.unwrap();
}

/// Case 46: the pass writes a node's record only at a change, one write per node, none while
/// nothing changes; a node that has not registered (`joining`) or that is being deleted
/// (`decommissioned`) is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reachability_is_written_only_when_it_changes() {
    let e = common::env_with(Vec::new(), false, false).await;
    for node in ["n1", "n2", "n3"] {
        let cfg = node_cfg(&e, node, "active").await;
        register(&cfg, json!({})).await;
    }
    node_cfg(&e, "j1", "joining").await;
    node_cfg(&e, "d1", "decommissioned").await;
    let led = Instant::now();
    let count = || e.store.op_counts().1;
    let writes = count();
    for at in [S(0), S(10), S(59)] {
        assert_eq!(pass(&e, led, led + at).await, 0);
    }
    assert_eq!(count(), writes, "nothing changes");
    assert_eq!(pass(&e, led, led + S(61)).await, 3);
    assert_eq!(count(), writes + 3, "one write per node");
    for at in [S(62), S(120), S(3600)] {
        assert_eq!(pass(&e, led, led + at).await, 0);
    }
    assert_eq!(count(), writes + 3, "none while they stay away");
    for left in ["j1", "d1"] {
        assert_eq!(stored(&e, left).await.1.status.reachability, None, "{left}");
    }
    e.store.shutdown().await.unwrap();
}

/// What a node reports never sets its reachability: `Register` writes the server's (`online`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_cannot_set_reachability() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let claimed = json!({"state": "offline", "since": "2000-01-01T00:00:00Z",
        "last_seen": "2000-01-01T00:00:00Z"});
    register(&cfg, json!({"reachability": claimed})).await;
    let r = stored(&e, "n1").await.1.status.reachability.unwrap();
    assert_eq!((r.state, r.last_seen), (ReachabilityState::Online, None));
    assert!(r.since.year() > 2000, "{r:?}");
    // Recorded `offline`: a report that says `online` with another time is not what is written.
    let led = Instant::now();
    assert_eq!(pass(&e, led, led + S(600)).await, 1);
    let claimed = json!({"state": "online", "since": "2000-01-01T00:00:00Z"});
    register(&cfg, json!({"reachability": claimed})).await;
    let r = stored(&e, "n1").await.1.status.reachability.unwrap();
    assert!(r.since.year() > 2000, "{r:?}");
    e.store.shutdown().await.unwrap();
}

/// Spec 5.5: 60 s, and at least three times the agent's longest wait before it connects again
/// (and more than that wait with a hinted leader's retries after it), so that a controller restart
/// or a change of leader shows no node offline. The scheduler's own test stays at 10 s.
#[test]
fn the_offline_threshold_is_three_times_the_agents_longest_wait() {
    use torngat_agent::backoff::Policy;
    assert_eq!(REACHABILITY_OFFLINE_AFTER, S(60));
    assert!(REACHABILITY_OFFLINE_AFTER >= 3 * Policy::AGENT.max);
    assert!(
        REACHABILITY_OFFLINE_AFTER
            > Policy::AGENT.max + torngat_agent::controllers::HINTED_RETRY_MAX
    );
    assert_eq!(torngat_controller::LIVENESS_TIMEOUT, S(10));
}

/// Spec 5.5: no decision reads `status.reachability`. Outside comments, only these files name it:
/// its type (`api/src/node.rs`), the view (`api/src/node/health.rs`, in `shown_health` alone), the
/// leader's pass and its wiring (`crates/controller/src/reachability.rs`, `lib.rs`, and since #144
/// S2-4b `sched.rs`, the scheduling round that runs it), `Register`,
/// which writes it (`service.rs`, in `register` alone), the agent's report, which leaves it out
/// (`inventory.rs`), the CLI's column (`output.rs`), and the rule on what the serving program writes of
/// a node (`crates/seam/src/node_record.rs`, #571), which lets it through. Test files are not scanned. A source check:
/// a signal, not a proof.
#[test]
fn reachability_decides_nothing() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let allowed = [
        "api/src/node.rs",
        "api/src/node/health.rs",
        "crates/controller/src/reachability.rs",
        "crates/controller/src/lib.rs",
        "crates/controller/src/sched.rs",
        "crates/controller/src/service.rs",
        "crates/agent/src/inventory.rs",
        "crates/cli/src/output.rs",
        "crates/seam/src/node_record.rs",
    ];
    let mut todo = vec![root.join("api/src"), root.join("crates")];
    let (mut seen, mut naming) = (0, Vec::new());
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                // Sources only: integration tests and build output are not scanned.
                if name != "tests" && name != "target" {
                    todo.push(p);
                }
                continue;
            }
            if p.extension().is_none_or(|x| x != "rs") || name == "tests.rs" {
                continue;
            }
            seen += 1;
            let text = std::fs::read_to_string(&p).unwrap();
            if code(&text).to_lowercase().contains("reachability") {
                naming.push(
                    p.strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    naming.sort();
    let mut want: Vec<String> = allowed.iter().map(|s| (*s).to_owned()).collect();
    want.sort();
    assert_eq!(naming, want);
    assert!(seen > 100, "{seen}");
    // Within the view and `Register`, one function each reads it.
    for (file, function, close) in [
        ("api/src/node/health.rs", "\nfn shown_health(", "\n}\n"),
        (
            "crates/controller/src/service.rs",
            "\n    async fn register(",
            "\n    }\n",
        ),
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let code = code(&text);
        let start = code.find(function).unwrap();
        let end = start + code[start..].find(close).unwrap();
        let inside = code[start..end].matches(".reachability").count();
        let all = code.matches(".reachability").count();
        assert!(inside > 0 && inside == all, "{file}: {inside} of {all}");
    }
    // The scheduler and image imports keep the liveness table.
    for file in ["scheduler.rs", "images.rs"] {
        let text = std::fs::read_to_string(root.join("crates/controller/src").join(file)).unwrap();
        assert!(text.contains("live.is_live("), "{file}");
    }
}

/// `text` without its comment lines.
fn code(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// #157 PR B2: what a node reports never sets `status.scheduler`: a registration that carries it
/// stores none (it is the leader's word, shown by the API only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_cannot_set_the_scheduler_status() {
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let claimed = json!({"state": "paused", "reason": "store_unanswered",
        "since": "2000-01-01T00:00:00Z"});
    register(
        &cfg,
        json!({"agent_version": "2026.1.0", "scheduler": claimed}),
    )
    .await;
    let (_, node) = stored(&e, "n1").await;
    assert_eq!(node.status.agent_version.as_deref(), Some("2026.1.0"));
    assert_eq!(node.status.scheduler, None);
    e.store.shutdown().await.unwrap();
}

/// #157 PR B2: `status.scheduler` is never stored. While the leader's scheduler is paused
/// (waiting for a node it has not heard), a registration and a reachability write each write a
/// node record, and neither record holds it. (The API's update: `crates/apiserver/tests/
/// scheduler_status.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduler_status_is_never_stored() {
    let e = common::env_with(Vec::new(), false, false).await;
    // A node that takes instances, never heard: the hold waits for it for a minute.
    let w1 = json!({
        "metadata": {"name": "w1", "scope": {"kind": "platform"}, "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"roles": ["compute"]},
        "status": {"phase": "active", "compute": {"state": "active"}},
    });
    e.store
        .put(
            torngat_controller::keys::node(&n("w1")).unwrap(),
            serde_json::to_vec(&w1).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let ctl = e.ctl.clone().with_placement_hold(S(60));
    let scheduler = tokio::spawn(ctl.clone().run_scheduler(Duration::from_millis(50)));
    let by = tokio::time::Instant::now() + S(10);
    while ctl
        .scheduler_status()
        .get()
        .and_then(|s| s.reason)
        .as_deref()
        != Some("waiting_for_nodes")
    {
        assert!(tokio::time::Instant::now() < by, "paused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, json!({"agent_version": "2026.1.0"})).await;
    let led = Instant::now();
    assert_eq!(
        pass_of(&ctl, led, led + S(600), OffsetDateTime::now_utc()).await,
        2
    );
    for node in ["n1", "w1"] {
        let v = e
            .store
            .get(&torngat_controller::keys::node(&n(node)).unwrap())
            .await
            .unwrap()
            .unwrap();
        let raw: Value = serde_json::from_slice(&v.value).unwrap();
        assert!(raw["status"].get("scheduler").is_none(), "{node}: {raw}");
        assert!(
            raw["status"].get("reachability").is_some(),
            "{node}: written"
        );
    }
    assert!(ctl.scheduler_status().get().is_some(), "still paused");
    scheduler.abort();
    let _ = scheduler.await;
    e.store.shutdown().await.unwrap();
}

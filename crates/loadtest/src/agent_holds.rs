//! The real agent against this crate's fake controller, for what a real controller never sends
//! (#552 R3-12): suspensions that cannot be read, and none at all.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use torngat_agent::holds::STOPS_AT_ONCE;
use torngat_agent::{FakeRuntime, Runtime};
use torngat_proto::v1::Kind;
use uuid::Uuid;

use crate::fake::{Fake, Pki, instance};

/// A suspension of the project of [`put`]'s instances.
const WEB_SUSPENDED: &[u8] =
    br#"{"v":1,"orgs":[],"projects":[{"org":"acme","project":"web","level":"stopped"}]}"#;

/// A session of node `n1`, as the agent runs it, without storage.
pub(super) fn session(pki: &Pki, a: &Fake, runtime: &FakeRuntime) -> tokio::task::JoinHandle<()> {
    session_of(pki, a, runtime, &torngat_agent::Kept::default())
}

/// As [`session`], one of the sessions that share `kept`.
pub(super) fn session_of(
    pki: &Pki,
    a: &Fake,
    runtime: &FakeRuntime,
    kept: &torngat_agent::Kept,
) -> tokio::task::JoinHandle<()> {
    let (cfg, runtime, kept) = (pki.node("n1", a.addr), runtime.clone(), kept.clone());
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

pub(super) fn put(a: &Fake, name: &str, revision: u64) -> Uuid {
    let uid = Uuid::now_v7();
    let json = instance("n1", name, uid);
    a.put(Kind::Instance, &uid.to_string(), revision, json);
    uid
}

/// Instance `uid` of another project.
fn put_other(a: &Fake, uid: Uuid, revision: u64) {
    let mut json: serde_json::Value =
        serde_json::from_slice(&instance("n1", "other", uid)).unwrap();
    json["metadata"]["scope"]["project"] = "db".into();
    let json = serde_json::to_vec(&json).unwrap();
    a.put(Kind::Instance, &uid.to_string(), revision, json);
}

pub(super) async fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until the node made a pass after now.
async fn passed(a: &Fake, runtime: &FakeRuntime) {
    let looks = runtime.looks();
    until("a pass", || runtime.looks() > looks && a.compared() == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// Freezes the node cannot read start nothing and stop nothing: what runs goes on, what comes
/// waits; the next suspensions it can read decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holds_the_node_cannot_read_starts_nothing_and_stops_nothing() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let one = put(&a, "one", 1);
    let s = session(&pki, &a, &runtime);
    until("the first runs", || runtime.starts(one) == 1).await;
    a.put(Kind::Holds, "", 2, b"{\"v\":1}".to_vec());
    let two = put(&a, "two", 3);
    passed(&a, &runtime).await;
    assert_eq!(runtime.starts(two), 0, "started without a word on it");
    assert_eq!(runtime.stops(one), 0);
    assert!(runtime.running().await.contains(&one), "stopped for it");
    a.put(
        Kind::Holds,
        "",
        4,
        br#"{"v":1,"orgs":[],"projects":[]}"#.to_vec(),
    );
    until("the second runs", || runtime.starts(two) == 1).await;
    assert!(!s.is_finished());
    s.abort();
}

/// A controller that sends no suspensions (one of the release before): the node starts nothing until
/// it is told, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_told_nothing_of_the_suspensions_starts_nothing() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    a.forget(Kind::Holds);
    let runtime = FakeRuntime::default();
    let one = put(&a, "one", 1);
    let s = session(&pki, &a, &runtime);
    until("reported", || a.reports().0 == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(runtime.starts(one), 0);
    let nothing = br#"{"v":1,"orgs":[],"projects":[]}"#.to_vec();
    a.put(Kind::Holds, "", 2, nothing);
    until("it runs", || runtime.starts(one) == 1).await;
    assert!(!s.is_finished());
    s.abort();
}

/// A pass in flight works on a view that still has an instance which left the node meanwhile, and
/// with it the suspension of its project (as a controller tells a node only of what is on it): the
/// newest suspensions no longer name the project, and the instance does not start by them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_removed_during_a_pass_never_starts() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    // In the order the pass takes them (by uid, which is by time here).
    let (one, two) = (put(&a, "one", 1), put(&a, "two", 2));
    let s = session(&pki, &a, &runtime);
    until("the first start held", || runtime.holding() == 1).await;
    a.put(Kind::Holds, "", 3, WEB_SUSPENDED.to_vec());
    a.remove(Kind::Instance, &two.to_string(), 4);
    let nothing = br#"{"v":1,"orgs":[],"projects":[]}"#.to_vec();
    a.put(Kind::Holds, "", 5, nothing);
    // Time for the node's reader to take them in while the start is held.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(runtime.holding(), 1, "the pass is still in flight");
    let looks = runtime.looks();
    hold.add_permits(100);
    until("the next pass", || runtime.looks() > looks).await;
    assert_eq!(runtime.starts(two), 0, "started after it left");
    assert_eq!(runtime.starts(one), 1);
    assert!(!s.is_finished());
    s.abort();
}

/// The instances a suspension stops are stopped together, at most [`STOPS_AT_ONCE`] at a time: a
/// guest that does not shut down does not hold the stops of the others, and another project's
/// instance starts after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suspended_instances_are_stopped_together_within_a_bound() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let count = STOPS_AT_ONCE + 4;
    let suspended: Vec<Uuid> = (0..count)
        .map(|i| put(&a, &format!("i-{i}"), 1 + i as u64))
        .collect();
    let s = session(&pki, &a, &runtime);
    until("all run", || {
        suspended.iter().all(|u| runtime.starts(*u) == 1)
    })
    .await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_stops(hold.clone());
    a.put(Kind::Holds, "", 100, WEB_SUSPENDED.to_vec());
    let other = Uuid::now_v7();
    put_other(&a, other, 101);
    until("stops at once", || runtime.holding() == STOPS_AT_ONCE).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(runtime.holding(), STOPS_AT_ONCE, "the bound");
    // One ends: the next takes its place, whatever the others do.
    hold.add_permits(1);
    let tried = || suspended.iter().filter(|u| runtime.stops(**u) > 0).count();
    until("the next stop", || tried() == STOPS_AT_ONCE + 1).await;
    hold.add_permits(1000);
    until("the other starts", || runtime.starts(other) == 1).await;
    assert_eq!(runtime.running().await, [other]);
    assert!(!s.is_finished());
    s.abort();
}

/// A suspension resumed while the instances it covers are being stopped: each is stopped once, and
/// runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_lifted_while_the_others_stop_runs_again() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let uids = [put(&a, "one", 1), put(&a, "two", 2)];
    let s = session(&pki, &a, &runtime);
    until("both run", || uids.iter().all(|u| runtime.starts(*u) == 1)).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_stops(hold.clone());
    a.put(Kind::Holds, "", 100, WEB_SUSPENDED.to_vec());
    until("both stop", || runtime.holding() == 2).await;
    a.put(
        Kind::Holds,
        "",
        101,
        br#"{"v":1,"orgs":[],"projects":[]}"#.to_vec(),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    hold.add_permits(1000);
    until("both again", || {
        uids.iter().all(|u| runtime.starts(*u) == 2)
    })
    .await;
    assert!(uids.iter().all(|u| runtime.stops(*u) == 1));
    s.abort();
}

/// A suspension told while a pass is at another start, and resumed while that pass stops what it
/// covers: the instances whose stop had not begun are left running, and those stopped are started
/// by the next pass, without a word that they run in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_during_the_stops_leaves_the_rest_running() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    // The pass takes them by uid, which is by time here: this one first.
    let first = Uuid::now_v7();
    let count = STOPS_AT_ONCE + 4;
    let uids: Vec<Uuid> = (0..count)
        .map(|i| put(&a, &format!("i-{i}"), 1 + i as u64))
        .collect();
    let s = session(&pki, &a, &runtime);
    until("all run", || uids.iter().all(|u| runtime.starts(*u) == 1)).await;
    let start = Arc::new(tokio::sync::Semaphore::new(0));
    let stop = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(start.clone());
    runtime.hold_stops(stop.clone());
    put_other(&a, first, 100);
    until("the first start held", || runtime.holding() == 1).await;
    a.put(Kind::Holds, "", 101, WEB_SUSPENDED.to_vec());
    // Time for the node's reader to take it in while the pass is held.
    tokio::time::sleep(Duration::from_secs(1)).await;
    start.add_permits(1);
    until("stops at once", || runtime.holding() == STOPS_AT_ONCE).await;
    let nothing = br#"{"v":1,"orgs":[],"projects":[]}"#.to_vec();
    a.put(Kind::Holds, "", 102, nothing);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let running = |u: &Uuid| a.told(*u).iter().filter(|r| r.phase == "running").count();
    let told = || uids.iter().map(running).sum::<usize>();
    let before = told();
    stop.add_permits(1000);
    until("the next pass", || runtime.holding() == 1).await;
    let left: Vec<_> = uids.iter().filter(|u| runtime.stops(**u) == 0).collect();
    assert_eq!(left.len(), 4, "stopped after the suspension ends");
    assert_eq!(told(), before, "reported running before they run again");
    start.add_permits(1000);
    let again = || uids.iter().filter(|u| runtime.starts(**u) == 2).count();
    until("the stopped run again", || again() == STOPS_AT_ONCE).await;
    assert!(left.iter().all(|u| runtime.starts(**u) == 1));
    assert_eq!(runtime.running().await.len(), count + 1);
    s.abort();
}

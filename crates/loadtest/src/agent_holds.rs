//! The real agent against this crate's fake controller, for what a real controller never sends
//! (#552 R3-12): freezes that cannot be read, and none at all.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use torngat_agent::{FakeRuntime, Runtime};
use torngat_proto::v1::Kind;
use uuid::Uuid;

use crate::fake::{Fake, Pki, instance};

/// A session of node `n1`, as the agent runs it, without storage.
fn session(pki: &Pki, a: &Fake, runtime: &FakeRuntime) -> tokio::task::JoinHandle<()> {
    let (cfg, runtime) = (pki.node("n1", a.addr), runtime.clone());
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
            &torngat_agent::Kept::default(),
        )
        .await;
        panic!("the session ended: {ended:?}");
    })
}

fn put(a: &Fake, name: &str, revision: u64) -> Uuid {
    let uid = Uuid::now_v7();
    let json = instance("n1", name, uid);
    a.put(Kind::Instance, &uid.to_string(), revision, json);
    uid
}

async fn until(what: &str, f: impl Fn() -> bool) {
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
/// waits; the next freezes it can read decide.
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

/// A controller that sends no freezes (one of the release before): the node starts nothing until
/// it is told, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_told_nothing_of_the_freezes_starts_nothing() {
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
/// with it the freeze of its project (as a controller tells a node only of what is on it): the
/// newest freezes no longer name the project, and the instance does not start by them.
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
    let web = br#"{"v":1,"orgs":[],"projects":[{"org":"acme","project":"web","level":"stopped"}]}"#;
    a.put(Kind::Holds, "", 3, web.to_vec());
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

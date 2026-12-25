//! The real agent against this crate's fake controller, while its runtime cannot list what runs
//! (systemd does not answer): that says nothing of any instance (#139).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use torngat_agent::runtime::{PROCESS_ENDED, UNLISTED};
use torngat_agent::{FakeRuntime, STORAGE_RETRY};
use torngat_proto::v1::Kind;
use uuid::Uuid;

use crate::agent_holds::{put, session, until};
use crate::fake::{Fake, Pki, instance};

/// Puts instance `uid` again, with `change` made to it.
pub(super) fn change(a: &Fake, uid: Uuid, revision: u64, change: impl FnOnce(&mut Value)) {
    let name = format!("i-{uid}");
    let mut json: Value = serde_json::from_slice(&instance("n1", &name, uid)).unwrap();
    change(&mut json);
    let json = serde_json::to_vec(&json).unwrap();
    a.put(Kind::Instance, &uid.to_string(), revision, json);
}

/// What the node said of `uid`: each phase, generation and message.
pub(super) fn told(a: &Fake, uid: Uuid) -> Vec<(String, u64, String)> {
    let told = a.told(uid).into_iter();
    told.map(|r| (r.phase, r.observed_generation, r.message))
        .collect()
}

pub(super) fn says(phase: &str, generation: u64, message: &str) -> (String, u64, String) {
    (phase.into(), generation, message.into())
}

/// Waits until `f`, for which the node may need some passes that nothing but time brings.
pub(super) async fn in_time(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15) + 3 * STORAGE_RETRY;
    while !f() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until a pass begun after now ended: its look, one more before it when no change brought it,
/// and the next pass's. Or until a start is held ([`FakeRuntime::hold_starts`]), which holds the
/// pass.
async fn a_whole_pass(runtime: &FakeRuntime) {
    let looks = runtime.looks();
    let ended = || runtime.looks() >= looks + 3 || runtime.holding() > 0;
    in_time("a whole pass", ended).await;
}

/// A pass made while what runs cannot be listed says nothing of an instance that is to run: neither
/// of one that runs nor of one to start. The passes go on, and the first that can list does what is
/// to be done, also for one whose process ended meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_fails_says_nothing_of_an_instance_to_run() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let (runs, ends) = (put(&a, "one", 1), put(&a, "two", 2));
    let s = session(&pki, &a, &runtime);
    until("both run", || {
        [runs, ends].iter().all(|u| told(&a, *u).len() == 1)
    })
    .await;

    runtime.unlisted(true);
    runtime.ends(ends);
    let new = put(&a, "three", 3);
    a_whole_pass(&runtime).await;
    for uid in [runs, ends] {
        assert_eq!(told(&a, uid), [says("running", 1, "")]);
    }
    assert_eq!(told(&a, new), []);

    runtime.unlisted(false);
    in_time("the new one runs", || {
        told(&a, new) == [says("running", 1, "")]
    })
    .await;
    in_time("the ended one is started again", || {
        told(&a, ends)[1..] == [says("starting", 1, PROCESS_ENDED)] && runtime.starts(ends) == 2
    })
    .await;
    assert_eq!(told(&a, runs), [says("running", 1, "")]);
    assert_eq!(runtime.starts(runs), 1);
    assert!(!s.is_finished());
    s.abort();
}

/// The stop of a delete that fails, because what runs cannot be asked, is said as any stop that
/// fails, however long that lasts: `failed`, never `stopped`, so the delete is not confirmed. It
/// goes on once it can be asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_s_stop_that_fails_without_a_list_is_failed_never_stopped() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let deleted = put(&a, "one", 1);
    let s = session(&pki, &a, &runtime);
    until("it runs", || told(&a, deleted).len() == 1).await;

    runtime.unlisted_for_long();
    change(&a, deleted, 2, |i| {
        i["metadata"]["generation"] = 2.into();
        i["metadata"]["delete_time"] = "2026-12-24T00:00:00Z".into();
    });
    in_time("the stop failed", || told(&a, deleted).len() == 2).await;
    a_whole_pass(&runtime).await;
    assert_eq!(
        told(&a, deleted)[1..],
        [says("failed", 2, "simulated list failure")]
    );

    runtime.unlisted(false);
    in_time("the delete is confirmed", || {
        told(&a, deleted)[2..] == [says("stopped", 2, "")]
    })
    .await;
    assert!(!s.is_finished());
    s.abort();
}

/// No start is even tried while what runs cannot be listed, by an agent that ran before or one
/// just started, which knows nothing of what runs: whether an instance runs already is not known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_started_while_what_runs_cannot_be_listed() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let one = put(&a, "one", 1);
    let s = session(&pki, &a, &runtime);
    until("it runs", || told(&a, one).len() == 1).await;

    // A start that is tried waits here, and is seen.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    runtime.unlisted(true);
    let two = put(&a, "two", 2);
    a_whole_pass(&runtime).await;
    assert_eq!(runtime.holding(), 0, "a start was tried");

    s.abort();
    let _ = s.await;
    let s = session(&pki, &a, &runtime);
    a_whole_pass(&runtime).await;
    assert_eq!(runtime.holding(), 0, "a start was tried after a restart");
    assert_eq!(told(&a, one), [says("running", 1, "")]);

    runtime.unlisted(false);
    hold.add_permits(100);
    in_time("the second runs", || {
        told(&a, two) == [says("running", 1, "")]
    })
    .await;
    assert_eq!((runtime.starts(one), runtime.starts(two)), (1, 1));
    assert!(!s.is_finished());
    s.abort();
}

/// Once what runs could not be listed for long, each instance that is to run says so, once, with the
/// phase and the generation last known: what the node said last, else what its record holds. One
/// never reported is `starting`. Of one last known `stopped`, turned on since, nothing is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_fails_for_long_shows_in_the_messages_only() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let runs = put(&a, "one", 1);
    let s = session(&pki, &a, &runtime);
    until("it runs", || told(&a, runs).len() == 1).await;

    runtime.unlisted_for_long();
    let new = put(&a, "two", 2);
    let recorded = |phase: &str, revision| {
        let uid = Uuid::now_v7();
        change(&a, uid, revision, |i| {
            i["metadata"]["generation"] = 5.into();
            i["status"] = json!({"node": "n1", "phase": phase, "observed_generation": 3});
        });
        uid
    };
    let (off, known) = (recorded("stopped", 3), recorded("failed", 4));
    in_time("the record's", || {
        told(&a, known) == [says("failed", 3, UNLISTED)]
    })
    .await;
    a_whole_pass(&runtime).await;
    let both = [says("running", 1, ""), says("running", 1, UNLISTED)];
    assert_eq!(told(&a, runs), both);
    assert_eq!(told(&a, new), [says("starting", 0, UNLISTED)]);
    assert_eq!(told(&a, known), [says("failed", 3, UNLISTED)]);
    assert_eq!(told(&a, off), []);

    runtime.unlisted(false);
    in_time("it says so no more", || {
        told(&a, runs)[2..] == [says("running", 1, "")]
    })
    .await;
    in_time("the other starts", || {
        told(&a, off) == [says("running", 5, "")]
    })
    .await;
    assert_eq!(runtime.starts(runs), 1);
    assert!(!s.is_finished());
    s.abort();
}

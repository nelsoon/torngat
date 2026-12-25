//! The real agent against this crate's fake controller: an instance whose process ended (#701),
//! across the agent's sessions (#139).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use torngat_agent::backoff::FAILED_FIRST;
use torngat_agent::runtime::PROCESS_ENDED;
use torngat_agent::{FakeRuntime, Kept};
use torngat_proto::v1::Kind;

use crate::agent_holds::{put, session_of, until};
use crate::agent_unlisted::{change, in_time, says, told};
use crate::fake::{Fake, Pki};

/// An instance whose process and session end together is not taken by the next session for one
/// started for the first time: it is said to have ended, waits as long as it would have, and is
/// then started again, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_that_ended_with_its_session_says_so_in_the_next() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let (runtime, kept) = (FakeRuntime::default(), Kept::default());
    let uid = put(&a, "one", 1);
    let begun = Instant::now();
    let s = session_of(&pki, &a, &runtime, &kept);
    until("it runs", || told(&a, uid).len() == 1).await;
    s.abort();
    let _ = s.await;
    runtime.ends(uid);

    let s = session_of(&pki, &a, &runtime, &kept);
    until("the next session tells of it", || told(&a, uid).len() == 2).await;
    let both = [says("running", 1, ""), says("starting", 1, PROCESS_ENDED)];
    assert_eq!(told(&a, uid), both);
    // On a slow machine the wait, from the first start, may be over by now.
    let waits = runtime.starts(uid) == 1 || begun.elapsed() >= FAILED_FIRST;
    assert!(waits, "started before its wait was over");
    in_time("it is started again", || runtime.starts(uid) == 2).await;
    assert!(!s.is_finished());
    s.abort();
}

/// What is kept of an instance goes once it is not to run on the node: stopped, moved away, or
/// deleted and made again under its name. A later start is a first one: it does not wait, nor speak
/// of an end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_not_to_run_here_leaves_nothing_for_a_later_start() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let (runtime, kept) = (FakeRuntime::default(), Kept::default());
    let (stopped, moved, deleted) = (put(&a, "one", 1), put(&a, "two", 2), put(&a, "three", 3));
    let all = [stopped, moved, deleted];
    let s = session_of(&pki, &a, &runtime, &kept);
    until("all run", || all.iter().all(|u| told(&a, *u).len() == 1)).await;
    s.abort();
    let _ = s.await;
    for uid in all {
        runtime.ends(uid);
    }

    let s = session_of(&pki, &a, &runtime, &kept);
    let ended = says("starting", 1, PROCESS_ENDED);
    until("all ended", || {
        all.iter().all(|u| told(&a, *u)[1..] == [ended.clone()])
    })
    .await;
    let power = |state: &'static str, generation: u64| {
        move |i: &mut serde_json::Value| {
            i["spec"]["power_state"] = state.into();
            i["metadata"]["generation"] = generation.into();
        }
    };
    change(&a, stopped, 4, power("stopped", 2));
    a.remove(Kind::Instance, &moved.to_string(), 5);
    a.remove(Kind::Instance, &deleted.to_string(), 6);
    // The pass that starts it knows of all that.
    let again = put(&a, "three", 7);
    until("the new one runs", || {
        told(&a, again) == [says("running", 1, "")]
    })
    .await;
    until("the stop is told", || {
        told(&a, stopped)[2..] == [says("stopped", 2, "")]
    })
    .await;
    // They may have been started again before those changes came, not since.
    let before = all.map(|u| runtime.starts(u));
    change(&a, stopped, 8, power("running", 3));
    change(&a, moved, 9, power("running", 2));
    until("turned on again", || {
        told(&a, stopped)[3..] == [says("running", 3, "")]
    })
    .await;
    until("moved back", || {
        told(&a, moved)[2..] == [says("running", 2, "")]
    })
    .await;
    let since = [before[0] + 1, before[1] + 1, before[2]];
    assert_eq!(all.map(|u| runtime.starts(u)), since);
    assert!(!s.is_finished());
    s.abort();
}

/// A start that fails after the process ended does not make the next one a first start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_fails_does_not_hide_that_the_process_ended() {
    let pki = Pki::new();
    let a = Fake::start(&pki).await;
    let runtime = FakeRuntime::default();
    let uid = put(&a, "one", 1);
    let s = session_of(&pki, &a, &runtime, &Kept::default());
    until("it runs", || told(&a, uid).len() == 1).await;
    runtime.ends(uid);
    // The fake runtime fails to start one of this name.
    change(&a, uid, 2, |i| i["metadata"]["name"] = "fail-one".into());
    let failed = says("failed", 1, "simulated start failure");
    in_time("its start fails", || told(&a, uid).last() == Some(&failed)).await;
    change(&a, uid, 3, |i| i["metadata"]["name"] = "one".into());
    until("it is started again", || runtime.starts(uid) == 2).await;
    until("told", || told(&a, uid).last() != Some(&failed)).await;
    let ended = says("starting", 1, PROCESS_ENDED);
    assert_eq!(
        told(&a, uid),
        [says("running", 1, ""), ended.clone(), failed, ended]
    );
    s.abort();
}

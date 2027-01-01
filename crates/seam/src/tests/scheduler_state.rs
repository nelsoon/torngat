//! The scheduler's state through the controller program (#571 AS-3, protocol 16), over real sockets:
//! the scheduling program says it, a side of the API asks for it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_store::Store;

use super::*;
use crate::client::Ended;
use crate::testing::{LeaderReads, OverSocket, over_socket};
use crate::{Caller, OpError, SchedulerSays, SchedulerStatusHandle, Seam};

async fn over(store: &Store, here: Seam) -> OverSocket {
    over_socket(
        here,
        Arc::new(LeaderReads(store.clone())),
        Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await
}

fn placing() -> Option<SchedulerStatus> {
    Some(SchedulerStatus {
        state: SchedulerRunState::Placing,
        reason: None,
        since: None,
    })
}

fn paused(reason: &str) -> Option<SchedulerStatus> {
    Some(SchedulerStatus {
        state: SchedulerRunState::Paused,
        reason: Some(reason.into()),
        since: Some(time::OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
    })
}

async fn shows(seam: &Seam, want: &Option<SchedulerStatus>) {
    until(seam, |s| s == want).await;
}

async fn until(seam: &Seam, right: impl Fn(&Option<SchedulerStatus>) -> bool) {
    let mut last = None;
    let shown = async {
        loop {
            last = seam.scheduler_state().await.unwrap();
            if right(&last) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let within = tokio::time::timeout(Duration::from_secs(20), shown).await;
    assert!(within.is_ok(), "never shown; the last: {last:?}");
}

/// What the scheduling program says on its socket is what the operators' API is answered on its own,
/// and a handle in the same process; the serving program (#571), the customers' API and the
/// scheduling program may not ask. A newer call replaces the older, whose word then counts for
/// nothing, and nothing said is left once the last call ended. A state this version does not know
/// is not sent, and the call goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduler_s_state_goes_through_the_controller_program() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let says = SchedulerSays::default();
    let handle = |caller| {
        Seam::serving(store.clone(), None)
            .of_caller(caller)
            .with_scheduler_says(says.clone())
    };
    let scheduling = Seam::scheduling(store.clone()).with_scheduler_says(says.clone());
    let scheduling = over(&store, scheduling).await;
    let operators = over(&store, handle(Caller::Platform)).await;
    let serving = over(&store, handle(Caller::Serving)).await;
    let here = handle(Caller::Platform);

    let first = SchedulerStatusHandle::default();
    first.set(placing());
    let call = tokio::spawn({
        let (client, state) = (scheduling.seam.client().unwrap().clone(), first.clone());
        async move { client.report_scheduler(state).await }
    });
    for seam in [&operators.seam, &here] {
        shows(seam, &placing()).await;
    }
    first.set(paused("waiting_for_nodes"));
    shows(&operators.seam, &paused("waiting_for_nodes")).await;
    first.set(None);
    shows(&operators.seam, &None).await;
    // Not sent; the change after it is.
    first.set(Some(SchedulerStatus {
        state: SchedulerRunState::Unknown,
        reason: None,
        since: None,
    }));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!call.is_finished());
    first.set(paused("store_unanswered"));
    shows(&operators.seam, &paused("store_unanswered")).await;

    // Another scheduling program, on a connection of its own.
    let second = SchedulerStatusHandle::default();
    second.set(placing());
    let other = scheduling.client().await;
    let other = tokio::spawn(async move { other.report_scheduler(second).await });
    let ended = tokio::time::timeout(Duration::from_secs(10), call).await;
    assert_eq!(ended.unwrap().unwrap().ok(), Some(Ended::Replaced));
    shows(&operators.seam, &placing()).await;
    // Its task ends, and its client with it: nothing said is left (after 5 s, that none runs).
    other.abort();
    until(&operators.seam, |s| *s != placing()).await;

    let customers = over(&store, handle(Caller::Tenant)).await;
    let (customers_here, serving_here) = (handle(Caller::Tenant), handle(Caller::Serving));
    for seam in [
        &customers.seam,
        &customers_here,
        &serving.seam,
        &serving_here,
        &scheduling.seam,
    ] {
        let refused = seam.scheduler_state().await;
        assert!(
            matches!(
                &refused,
                Err(OpError::Store(torngat_store::StoreError::Refused(_)))
            ),
            "{refused:?}"
        );
    }
    // A handle not given what the scheduler says answers so, not that none runs.
    let ungiven = Seam::serving(store.clone(), None).for_operators();
    let ungiven = ungiven.scheduler_state().await;
    assert!(matches!(ungiven, Err(OpError::Unimplemented(_))));
    drop((scheduling, operators, serving, customers));
    store.shutdown().await.unwrap();
}

/// A call replaced says nothing any more, and its end is not the newer's.
#[test]
fn a_replaced_call_counts_for_nothing() {
    let says = SchedulerSays::default();
    let state = |s| crate::wire::Wire::to_wire(s);
    let old = says.came();
    old.said(state(placing()));
    let new = says.came();
    assert_eq!(says.shown(), None);
    old.said(state(placing()));
    assert_eq!(says.shown(), None);
    new.said(state(paused("store_unanswered")));
    drop(old);
    assert_eq!(says.shown(), paused("store_unanswered"));
    // One that fails its checks is dropped: what was said stays.
    new.said(state(paused("Not a token")));
    assert_eq!(says.shown(), paused("store_unanswered"));
    drop(new);
    assert_ne!(says.shown(), paused("store_unanswered"));
}

/// A pause whose time is ahead of the controller program's clock by more than it takes is dropped;
/// said again without a change, it is shown once its time may be, and never as one to come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_is_said_again_until_it_is_taken() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let says = SchedulerSays::default();
    let scheduling = Seam::scheduling(store.clone()).with_scheduler_says(says.clone());
    let scheduling = over(&store, scheduling).await;
    let operators = super::operators(&store, None).with_scheduler_says(says);
    let operators = over(&store, operators).await;
    let state = SchedulerStatusHandle::default();
    let ahead = time::OffsetDateTime::now_utc() + Duration::from_secs(7);
    state.set(paused("store_unanswered").map(|s| SchedulerStatus {
        since: Some(ahead),
        ..s
    }));
    let client = scheduling.seam.client().unwrap().clone();
    let call = tokio::spawn(async move { client.report_scheduler(state).await });
    until(&operators.seam, |s| {
        let taken = s
            .as_ref()
            .is_some_and(|s| s.reason.as_deref() == Some("store_unanswered"));
        let to_come = s.as_ref().and_then(|s| s.since);
        assert!(to_come.is_none_or(|t| t <= time::OffsetDateTime::now_utc()));
        taken
    })
    .await;
    assert!(!call.is_finished());
    call.abort();
    drop((scheduling, operators));
    store.shutdown().await.unwrap();
}

/// A controller that does not lead answers that, whatever its scheduling program said.
#[tokio::test]
async fn a_controller_that_does_not_lead_shows_no_scheduler() {
    let dir = TempDir::new().unwrap();
    // Never initialized: it knows no leader.
    let net = torngat_store::testnet::TestNet::default();
    let config = torngat_store::default_config();
    let store = Store::open(dir.path(), 1, config, net.factory(1))
        .await
        .unwrap();
    let says = SchedulerSays::default();
    let call = says.came();
    call.said(crate::wire::Wire::to_wire(placing()));
    assert_eq!(says.shown(), placing());
    let seam = super::operators(&store, None).with_scheduler_says(says.clone());
    assert_eq!(seam.scheduler_state().await.unwrap(), None);
    store.shutdown().await.unwrap();
}

/// How long a scheduling program is away before it is said not to run.
const AWAY: Duration = Duration::from_secs(5);

fn away(s: &Option<SchedulerStatus>) -> bool {
    s.as_ref()
        .is_some_and(|s| s.reason.as_deref() == Some("scheduler_not_running"))
}

/// #571 AS-3 (fails first while the lead was not counted: said at once, since before the lead): a
/// controller that takes the lead without a scheduling program does not say that none runs before
/// 5 s of its lead, however long none was there before it; then it does, since no earlier than the
/// lead. Over the sockets: the scheduling one's server follows the lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_leader_says_no_scheduler_runs_only_after_five_seconds_of_lead() {
    let dir = TempDir::new().unwrap();
    let net = torngat_store::testnet::TestNet::default();
    let config = torngat_store::default_config();
    let store = Store::open(dir.path(), 1, config, net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    let says = SchedulerSays::default();
    let scheduling = Seam::scheduling(store.clone()).with_scheduler_says(says.clone());
    let scheduling = over(&store, scheduling).await;
    let operators = Seam::serving(store.clone(), None)
        .of_caller(Caller::Platform)
        .with_scheduler_says(says);
    let operators = over(&store, operators).await;
    tokio::time::sleep(AWAY + Duration::from_secs(1)).await;
    assert_eq!(operators.seam.scheduler_state().await.unwrap(), None);

    let (led, led_at) = (Instant::now(), time::OffsetDateTime::now_utc());
    let voters = std::collections::BTreeMap::from([(1, torngat_store::Node::default())]);
    store.initialize(voters).await.unwrap();
    until(&operators.seam, |s| {
        assert!(s.is_none() || led.elapsed() >= AWAY, "{s:?}");
        away(s)
    })
    .await;
    let shown = operators.seam.scheduler_state().await.unwrap().unwrap();
    assert!(
        shown.since.unwrap() >= led_at - Duration::from_millis(1),
        "{shown:?}"
    );
    drop((scheduling, operators));
    store.shutdown().await.unwrap();
}

/// S8 (#144 S2-8c, Q525 a), here since #571 AS-3: what is shown is the scheduling program's word
/// while its call lives, nothing just after, and `scheduler_not_running` once it was away for 5 s,
/// with one beginning, also between the calls of a program that ends again and again; it is its word
/// again once it is back; and on a controller that does not lead, nothing, until 5 s of a new lead.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_is_shown_only_while_its_stream_lives() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    async fn until(what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let says = SchedulerSays::default();
    let leads = Arc::new(AtomicBool::new(true));
    let (follows, of) = (says.clone(), leads.clone());
    let follows = tokio::spawn(async move { follows.follow(|| of.load(SeqCst)).await });
    let call = || {
        let call = says.came();
        call.said(crate::wire::Wire::to_wire(placing()));
        call
    };

    let c = call();
    let end = Instant::now() + AWAY + Duration::from_millis(500);
    while Instant::now() < end {
        assert_eq!(says.shown(), placing(), "its call lives");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let end = Instant::now();
    drop(c);
    assert_eq!(says.shown(), None);
    until("away", || away(&says.shown())).await;
    assert!(end.elapsed() >= AWAY, "{:?}", end.elapsed());
    let first = says.shown();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(says.shown(), first, "one pause, one beginning");
    // It ends again and again, soon after it called: still away between its calls.
    for _ in 0..5 {
        let c = call();
        assert_eq!(says.shown(), placing());
        drop(c);
        assert_eq!(says.shown(), first, "away between its calls");
    }

    leads.store(false, SeqCst);
    until("it does not lead", || says.shown().is_none()).await;
    tokio::time::sleep(AWAY).await;
    assert_eq!(says.shown(), None);
    // A new lead: the time is counted from it.
    let led = Instant::now();
    leads.store(true, SeqCst);
    until("away under the new lead", || away(&says.shown())).await;
    assert!(led.elapsed() >= AWAY, "{:?}", led.elapsed());
    follows.abort();
}

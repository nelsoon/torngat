//! The scheduler's state through the controller program (#571 AS-3, protocol 11), over real sockets:
//! the scheduling program says it, a side of the API asks for it.

use std::sync::Arc;
use std::time::Duration;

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
    let shown = async {
        while seam.scheduler_state().await.unwrap() != *want {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let within = tokio::time::timeout(Duration::from_secs(10), shown).await;
    assert!(within.is_ok(), "never shown: {want:?}");
}

/// What the scheduling program says on its socket is what the operators' API and the serving
/// program are answered on theirs, and a handle in the same process; the customers' API and the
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
    for seam in [&operators.seam, &serving.seam, &here] {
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
    // Its task ends, and its client with it: nothing said is left.
    other.abort();
    shows(&operators.seam, &None).await;

    let customers = over(&store, handle(Caller::Tenant)).await;
    let customers_here = handle(Caller::Tenant);
    for seam in [&customers.seam, &customers_here, &scheduling.seam] {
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
    let ungiven = Seam::serving(store.clone(), None).scheduler_state().await;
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
    assert_eq!(says.shown(), None);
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
    let seam = Seam::serving(store.clone(), None).with_scheduler_says(says.clone());
    assert_eq!(seam.scheduler_state().await.unwrap(), None);
    store.shutdown().await.unwrap();
}

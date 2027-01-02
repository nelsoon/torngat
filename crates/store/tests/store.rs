//! Integration tests: single node, restart, three-node membership growth and leader failover.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
mod common;

use common::{current_leader, members, open, open_unregistered, wait_leader};
use torngat_store::{
    Key, Node, NodeId, Operation, Precondition, Prefix, Store, StoreError, Transaction,
    default_config,
};

fn key(name: &str) -> Key {
    Key::new("compute", ["orgs", "acme", "instances", name]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_node_crud_cas_list_watch() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;

    let mut watch = s.watch(Prefix::new("compute", ["orgs", "acme"]).unwrap());

    // Create, and create again must fail.
    let r1 = s
        .put(key("a"), b"v1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    let err = s
        .put(key("a"), b"x".to_vec(), Precondition::Absent)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::PreconditionFailed { current: Some(r) } if r == r1));

    // Compare-and-swap: stale revision fails, current succeeds.
    let r2 = s
        .put(key("a"), b"v2".to_vec(), Precondition::Revision(r1))
        .await
        .unwrap();
    assert!(r2 > r1);
    assert!(matches!(
        s.put(key("a"), b"v3".to_vec(), Precondition::Revision(r1)).await,
        Err(StoreError::PreconditionFailed { current: Some(r) }) if r == r2
    ));
    let got = s.get(&key("a")).await.unwrap().unwrap();
    assert_eq!((got.revision, got.value.as_slice()), (r2, &b"v2"[..]));

    // Watch saw both writes, in order.
    let e1 = watch.next().await.unwrap();
    let e2 = watch.next().await.unwrap();
    assert_eq!((e1.revision, e2.revision), (r1, r2));

    // List respects whole-segment prefixes and pagination.
    s.put(key("b"), vec![], Precondition::None).await.unwrap();
    s.put(
        Key::new("compute", ["orgs", "acmex", "instances", "c"]).unwrap(),
        vec![],
        Precondition::None,
    )
    .await
    .unwrap();
    let p = Prefix::new("compute", ["orgs", "acme"]).unwrap();
    let all = s.list(&p, None, 100).await.unwrap();
    assert_eq!(
        all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        vec![key("a"), key("b")]
    );
    let page2 = s.list(&p, Some(&key("a")), 100).await.unwrap();
    assert_eq!(page2.len(), 1);
    assert!(s.list(&p, None, 0).await.unwrap().is_empty());
    // A sibling whose name extends the prefix with '-' sorts inside the scan range; it must not leak.
    s.put(
        Key::new("compute", ["orgs", "acme-x", "instances", "z"]).unwrap(),
        vec![],
        Precondition::None,
    )
    .await
    .unwrap();
    assert_eq!(s.list(&p, None, 100).await.unwrap().len(), 2);

    // Delete with a stale revision fails; with the current one succeeds; missing key is a no-op.
    assert!(
        s.delete(key("a"), Precondition::Revision(r1))
            .await
            .is_err()
    );
    s.delete(key("a"), Precondition::Revision(r2))
        .await
        .unwrap();
    assert!(s.get(&key("a")).await.unwrap().is_none());
    s.delete(key("a"), Precondition::None).await.unwrap();
    assert!(matches!(
        s.delete(key("a"), Precondition::Revision(r2)).await,
        Err(StoreError::PreconditionFailed { current: None })
    ));

    // Oversized values are refused before reaching Raft.
    assert!(matches!(
        s.put(
            key("big"),
            vec![0; torngat_store::MAX_VALUE_LEN + 1],
            Precondition::None
        )
        .await,
        Err(StoreError::ValueTooLarge)
    ));

    // Shutdown wakes watchers instead of leaving them blocked.
    let mut w = s.watch(Prefix::new("compute", []).unwrap());
    s.shutdown().await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(5), w.next()).await;
    assert!(matches!(r, Ok(Err(StoreError::Closed))), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_survives_restart() {
    let dir = TempDir::new().unwrap();
    let rev = {
        let net = TestNet::default();
        let s = open(&net, dir.path(), 1).await;
        s.initialize(members(&[1])).await.unwrap();
        wait_leader(&[&s], None).await;
        let r = s
            .put(key("persist"), b"yes".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        r
    };
    // `shutdown` returns once the directory can be reopened, as a restarted process would.
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    wait_leader(&[&s], None).await;
    let v = s.get(&key("persist")).await.unwrap().unwrap();
    assert_eq!((v.revision, v.value.as_slice()), (rev, &b"yes"[..]));
    s.shutdown().await.unwrap();
}

/// `shutdown` releases the log and the database even while the caller still holds the `Store`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_releases_directory() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let mut finished = Vec::new(); // shut-down handles stay alive
    for round in 0..5 {
        let s = open(&net, dir.path(), 1).await;
        if round == 0 {
            s.initialize(members(&[1])).await.unwrap();
            // Opening twice is refused while the first replica runs.
            assert!(
                Store::open(dir.path(), 1, default_config(), net.factory(1))
                    .await
                    .is_err()
            );
        }
        wait_leader(&[&s], None).await;
        s.put(key("r"), vec![round], Precondition::None)
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        assert!(matches!(
            s.get(&key("r")).await,
            Err(StoreError::Closed | StoreError::Raft(_))
        ));
        net.unregister(1);
        finished.push(s);
    }
}

/// Hands `held` (a handle on the database) to a thread of its own that drops it once `s` has let
/// go of its own handle, as a read in flight ending during the stop would: the close then runs on
/// that thread, while `shutdown` waits.
fn drop_once_shut(s: &Store, held: impl Send + 'static) -> std::thread::JoinHandle<()> {
    let s = s.clone();
    std::thread::spawn(move || {
        while s.local_dump().is_ok() {
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(held);
    })
}

/// A close that takes longer than the wait for the files' holders (the syncs of a slow disk,
/// issue 397) is not reported as a file still in use: `shutdown` waits for the close and the
/// directory opens again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_close_is_not_taken_for_a_file_still_in_use() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1)
        .await
        .with_release_timeout(Duration::from_secs(5));
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let close = Duration::from_secs(8);
    s.stall_close(close).unwrap();
    let holder = drop_once_shut(&s, s.hold_database().unwrap());
    let started = Instant::now();
    s.shutdown().await.unwrap();
    assert!(started.elapsed() >= close, "{:?}", started.elapsed());
    holder.join().unwrap();
    net.unregister(1);
    let s = open(&net, dir.path(), 1).await;
    s.shutdown().await.unwrap();
}

/// A close longer than its own limit is reported as a close that did not finish (a slow disk),
/// not as a file still in use; once the close has ended, a second `shutdown` finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_past_its_limit_says_the_close_did_not_finish() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1)
        .await
        .with_release_timeout(Duration::from_secs(5))
        .with_close_timeout(Duration::from_secs(1));
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.stall_close(Duration::from_secs(8)).unwrap();
    let holder = drop_once_shut(&s, s.hold_database().unwrap());
    let e = s.shutdown().await.unwrap_err();
    assert!(e.to_string().contains("did not finish closing"), "{e}");
    holder.join().unwrap();
    // The close may run on another thread than the holder's (the last handle may be Raft's), so
    // the second call is given room to wait for it; it shares the first one's signals.
    s.clone()
        .with_close_timeout(Duration::from_secs(30))
        .shutdown()
        .await
        .unwrap();
    net.unregister(1);
    let s = open(&net, dir.path(), 1).await;
    s.shutdown().await.unwrap();
}

/// The close is timed also when the store's own handle is the last one, so that it runs at
/// `shutdown`'s own drop of it: a close past its limit is reported, not waited out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_at_the_stores_own_last_handle_is_timed_too() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1)
        .await
        .with_release_timeout(Duration::from_secs(5))
        .with_close_timeout(Duration::from_secs(1));
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let stall = Duration::from_secs(8);
    s.stall_close(stall).unwrap();
    // Raft stopped first, until its tasks have let go of the database: the store's own handle is
    // then the last one.
    s.stop_raft_as_shutdown_does().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while s.database_handles().unwrap() > 1 {
        assert!(Instant::now() < deadline, "Raft still holds the database");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let started = Instant::now();
    let e = s.shutdown().await.unwrap_err();
    assert!(e.to_string().contains("did not finish closing"), "{e}");
    assert!(started.elapsed() < stall, "{:?}", started.elapsed());
    s.clone()
        .with_close_timeout(Duration::from_secs(30))
        .shutdown()
        .await
        .unwrap();
    net.unregister(1);
    let s = open(&net, dir.path(), 1).await;
    s.shutdown().await.unwrap();
}

/// A handle still held past the wait (a real leak) is reported as such; once it is dropped, a
/// second `shutdown` finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_still_in_use_is_reported_and_a_second_shutdown_finishes() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1)
        .await
        .with_release_timeout(Duration::from_secs(1));
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let held = s.hold_database().unwrap();
    let e = s.shutdown().await.unwrap_err();
    assert!(e.to_string().contains("still in use"), "{e}");
    drop(held);
    s.shutdown().await.unwrap();
}

/// The store's directory lock (`torngat_store::lock`) is refused while a store holds the directory
/// open, and taken before it was ever opened and once it has shut down; while held, the store does
/// not open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_directory_lock_is_refused_while_the_store_is_open() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    drop(torngat_store::lock(dir.path()).unwrap());
    let s = open(&net, dir.path(), 1).await;
    let e = torngat_store::lock(dir.path()).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{e}");
    s.shutdown().await.unwrap();
    net.unregister(1);
    let held = torngat_store::lock(dir.path()).unwrap();
    assert!(
        Store::open(dir.path(), 1, default_config(), net.factory(1))
            .await
            .is_err(),
        "a held directory does not open"
    );
    drop(held);
    let s = open(&net, dir.path(), 1).await;
    s.shutdown().await.unwrap();
}

/// The group as the leader sees it: voters, learners, its last log, and each learner's matched
/// index and time since its last acknowledgement; a replica that does not lead shows no
/// followers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_group_view_shows_each_member_as_the_leader_sees_it() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..2).map(|_| TempDir::new().unwrap()).collect();
    let s1 = open(&net, dirs[0].path(), 1).await;
    let s2 = open(&net, dirs[1].path(), 2).await;
    s1.initialize(members(&[1])).await.unwrap();
    settle(std::slice::from_ref(&s1)).await;
    s1.raft()
        .add_learner(2, Node::default(), true)
        .await
        .unwrap();
    let r = s1
        .put(key("g"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    s2.raft()
        .wait(Some(Duration::from_secs(15)))
        .applied_index_at_least(Some(r), "learner")
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let g = loop {
        let g = s1.group();
        if g.followers.get(&2).is_some_and(|(m, _)| *m >= Some(r)) {
            break g;
        }
        assert!(Instant::now() < deadline, "{g:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(g.leader, Some(1));
    assert_eq!(
        (g.voters.clone(), g.learners.clone()),
        ([1].into_iter().collect(), [2].into_iter().collect())
    );
    assert!(g.last_log >= r);
    let (_, contact) = g.followers[&2];
    assert!(
        contact.is_some_and(|c| c < Duration::from_secs(10)),
        "{g:?}"
    );
    assert!(!g.followers.contains_key(&1), "not itself");
    let follower = s2.group();
    assert_eq!(follower.leader, Some(1));
    assert!(follower.followers.is_empty());
    s2.shutdown().await.unwrap();
    s1.shutdown().await.unwrap();
}

/// Writes while the store stops (Raft stopped by `shutdown`, the store not released yet) and
/// after it has shut down answer `Closed` (what callers treat as "try again"), not a Raft error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_to_a_stopping_or_stopped_store_answer_closed() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.stop_raft_as_shutdown_does().await.unwrap();
    let r = s.put(key("w"), vec![1], Precondition::None).await;
    assert!(matches!(r, Err(StoreError::Closed)), "{r:?}");
    s.shutdown().await.unwrap();
    let r = s.put(key("w"), vec![2], Precondition::None).await;
    assert!(matches!(r, Err(StoreError::Closed)), "{r:?}");
}

/// After `shutdown`, every entry into Raft answers `Closed` without calling it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_call_after_shutdown_answers_closed() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.shutdown().await.unwrap();
    let prefix = Prefix::new("compute", []).unwrap();
    assert!(matches!(
        s.put(key("w"), vec![1], Precondition::None).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(
        s.delete(key("w"), Precondition::None).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(s.get(&key("w")).await, Err(StoreError::Closed)));
    assert!(matches!(
        s.list(&prefix, None, 10).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(s.export().await, Err(StoreError::Closed)));
    assert!(matches!(
        s.initialize(members(&[1])).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(
        s.read_prefixes(std::slice::from_ref(&prefix)).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(s.confirm_leader().await, Err(StoreError::Closed)));
    let within = s
        .confirm_leader_within(Duration::from_secs(1), Duration::from_secs(1))
        .await;
    assert_eq!(within, Err(torngat_store::Unconfirmed::Closed));
    assert!(within.unwrap_err().is_definite());
}

/// Raft stopped without `Store::shutdown` (as after a panic or a storage error): a fault, so
/// writes answer a Raft error, not `Closed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_raft_stop_the_store_did_not_ask_for_stays_a_raft_error() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.raft().shutdown().await.unwrap();
    let r = s.put(key("w"), vec![1], Precondition::None).await;
    assert!(matches!(r, Err(StoreError::Raft(_))), "{r:?}");
    s.shutdown().await.unwrap();
}

/// Concurrent and repeated shutdowns all wait for the release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_shutdowns_all_wait() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let (a, b) = tokio::join!(s.shutdown(), s.shutdown());
    a.unwrap();
    b.unwrap();
    // Either caller's return means the directory is free.
    net.unregister(1);
    let again = open(&net, dir.path(), 1).await;
    again.shutdown().await.unwrap();
    s.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grow_to_three_and_fail_over() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let s1 = open(&net, dirs[0].path(), 1).await;
    let s2 = open(&net, dirs[1].path(), 2).await;
    let s3 = open(&net, dirs[2].path(), 3).await;
    let all = [&s1, &s2, &s3];

    // Start as a single node, as `init` will.
    s1.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s1], None).await;
    let r = s1
        .put(key("before-growth"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();

    // Grow 1 → 3 voters.
    for id in [2, 3] {
        s1.raft()
            .add_learner(id, Node::default(), true)
            .await
            .unwrap();
    }
    s1.raft()
        .change_membership([1u64, 2, 3], false)
        .await
        .unwrap();
    assert_eq!(s1.raft().voter_ids().count(), 3);

    // Kill (isolate) the leader; the other two elect a new one and keep accepting writes.
    let old = wait_leader(&all, None).await;
    net.isolate(old);
    let new = wait_leader(&all, Some(old)).await;
    assert_ne!(new, old);
    // Right after an election a node may still step down or hand over; retry like a client.
    let deadline = Instant::now() + Duration::from_secs(15);
    let (leader, r2) = loop {
        let id = wait_leader(&all, Some(old)).await;
        let l = all.iter().find(|s| s.id() == id).unwrap();
        match l
            .put(key("after-failover"), b"2".to_vec(), Precondition::None)
            .await
        {
            Ok(r) => break (l, r),
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("write after failover failed: {e}"),
        }
    };
    let _ = new;
    assert!(r2 > r);
    // Data written before the failover is still there.
    assert!(leader.get(&key("before-growth")).await.unwrap().is_some());

    // The isolated old leader cannot serve linearizable reads.
    let isolated = all.iter().find(|s| s.id() == old).unwrap();
    let stale =
        tokio::time::timeout(Duration::from_secs(3), isolated.get(&key("after-failover"))).await;
    assert!(
        !matches!(stale, Ok(Ok(Some(_)))),
        "isolated node served a read it cannot know"
    );

    // Heal: the old leader catches up and follows.
    net.heal();
    isolated
        .raft()
        .wait(Some(Duration::from_secs(15)))
        .applied_index_at_least(Some(r2), "old leader catches up")
        .await
        .unwrap();
    for s in all {
        s.shutdown().await.unwrap();
    }
}

/// A follower that catches up through a snapshot must tell its watchers to re-list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_install_resets_watchers() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let cfg = torngat_store::default_config();
        let cfg = openraft::Config {
            max_in_snapshot_log_to_keep: 0,
            ..cfg
        };
        let s = Store::open(d.path(), id, cfg, net.factory(id))
            .await
            .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    settle(&stores).await;
    let leader_id = wait_leader(&stores.iter().collect::<Vec<_>>(), None).await;
    let leader = stores.iter().find(|s| s.id() == leader_id).unwrap();
    let follower = stores.iter().find(|s| s.id() != leader_id).unwrap();

    let mut w = follower.watch(Prefix::new("compute", []).unwrap());
    net.isolate(follower.id());
    let mut last = 0;
    for i in 0..50 {
        last = leader
            .put(
                Key::new("compute", ["snap", &format!("k{i}")]).unwrap(),
                vec![1],
                Precondition::None,
            )
            .await
            .unwrap();
    }
    // Compact the log past what the isolated follower has, on both others: the isolated one may call an
    // election when it is back, and either of them can then become the leader.
    for s in stores.iter().filter(|s| s.id() != follower.id()) {
        let raft = s.raft();
        let wait = || raft.wait(Some(Duration::from_secs(10)));
        wait()
            .metrics(
                |m| m.last_applied.map(|l| l.index) >= Some(last),
                "writes applied",
            )
            .await
            .unwrap();
        raft.trigger().snapshot().await.unwrap();
        wait()
            .metrics(
                |m| m.snapshot.map(|l| l.index) >= Some(last),
                "snapshot built",
            )
            .await
            .unwrap();
        raft.trigger().purge_log(last).await.unwrap();
        wait()
            .metrics(|m| m.purged.map(|l| l.index) >= Some(last), "log purged")
            .await
            .unwrap();
    }
    net.heal();

    let r = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match w.next().await {
                Ok(_) => continue,
                Err(e) => return e,
            }
        }
    })
    .await;
    assert!(matches!(r, Ok(StoreError::WatchLagged)), "{r:?}");
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}
/// `local_get` answers from this replica's applied state, also on a follower and while cut off:
/// behind the cluster by what it has not applied, never ahead, and up to date again once it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_get_may_be_behind_and_says_how_far() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1).await);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    settle(&stores).await;
    let all: Vec<&Store> = stores.iter().collect();
    let leader_id = wait_leader(&all, None).await;
    let leader = *all.iter().find(|s| s.id() == leader_id).unwrap();
    let follower = *all.iter().find(|s| s.id() != leader_id).unwrap();

    let r1 = leader
        .put(key("peer"), b"v1".to_vec(), Precondition::None)
        .await
        .unwrap();
    applied(follower, r1).await;
    // A follower cannot read linearizably; it can read locally.
    assert!(matches!(
        follower.get(&key("peer")).await,
        Err(StoreError::NotLeader { .. })
    ));
    let local = follower.local_get(&key("peer")).unwrap();
    assert!(local.applied_index() >= Some(r1));
    assert_eq!(local.into_stale_value().unwrap().value, b"v1");

    // Cut off, it misses a later write: its read is behind, and its applied index says so.
    net.isolate(follower.id());
    let r2 = leader
        .put(key("peer"), b"v2".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(
        leader.get(&key("peer")).await.unwrap().unwrap().value,
        b"v2"
    );
    let stale = follower.local_get(&key("peer")).unwrap();
    assert!(stale.applied_index() < Some(r2), "{stale:?}");
    let v = stale.clone().into_stale_value().unwrap();
    assert_eq!((v.revision, v.value.as_slice()), (r1, &b"v1"[..]));
    // Never a value from after its applied index.
    assert!(Some(v.revision) <= stale.applied_index());
    assert!(
        follower
            .local_get(&key("missing"))
            .unwrap()
            .into_stale_value()
            .is_none()
    );

    // Back in, it catches up, and so does what it reads.
    net.heal();
    applied(follower, r2).await;
    let fresh = follower.local_get(&key("peer")).unwrap();
    assert!(fresh.applied_index() >= Some(r2));
    assert_eq!(fresh.into_stale_value().unwrap().revision, r2);

    for s in &stores {
        s.shutdown().await.unwrap();
    }
    assert!(matches!(
        stores[0].local_get(&key("peer")),
        Err(StoreError::Closed)
    ));
}

async fn applied(s: &Store, r: u64) {
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .applied_index_at_least(Some(r), "applied")
        .await
        .unwrap();
}

/// A read index of the leader `s` past `revision`, once an entry after it is committed: also one
/// that is not applied, or whose write already answered `Unavailable` (on a loaded disk it may give
/// up before it is committed, and a read made then is right to answer the old value, #139). `s` has
/// the store's bounds.
async fn committed_past(s: &Store, revision: u64) -> torngat_store::ReadIndex {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let index = s.read_index().await.unwrap();
        if index.index() > revision {
            return index;
        }
        assert!(Instant::now() < deadline, "the write was never committed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Whether `text` uses the identifier `ident` as a whole word: not as part of a longer one such
/// as `my_local_get` or `local_get_all`.
fn uses(text: &str, ident: &str) -> bool {
    text.match_indices(ident).any(|(i, m)| {
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        !word(text[..i].chars().next_back()) && !word(text[i + m.len()..].chars().next())
    })
}

/// Whether `text` calls or defines a function named `ident`: the whole word, then `(` after any
/// white space (a line break included), outside a line comment (`//`, doc comments included). A
/// word common in prose (`barrier`) is found this way where [`uses`] would find every comment.
/// It misses a call on a line after a `//` inside a string literal and a function used as a value
/// (`map(Store::barrier)`), and reads a block comment (`/* */`) and a string literal as code.
fn calls(text: &str, ident: &str) -> bool {
    let code: String = text
        .lines()
        .flat_map(|line| [line.split("//").next().unwrap_or_default(), "\n"])
        .collect();
    code.match_indices(ident).any(|(i, m)| {
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        !word(code[..i].chars().next_back()) && code[i + m.len()..].trim_start().starts_with('(')
    })
}

/// The workspace's `.rs` files (under `crates` and `api`) that use `ident` (a call, a path, a
/// method reference, a comment), relative to the workspace, sorted.
fn files_using(ident: &str) -> Vec<String> {
    files_where(|text| uses(text, ident))
}

/// The workspace's `.rs` files (under `crates` and `api`) whose text `found_in` holds, relative to
/// the workspace, sorted.
fn files_where(found_in: impl Fn(&str) -> bool) -> Vec<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    let mut dirs = vec![root.join("crates"), root.join("api")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            // `file_type` does not follow symlinks: a linked directory or file is not scanned.
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                if entry.file_name() != "target" {
                    dirs.push(path);
                }
            } else if kind.is_file()
                && path.extension().is_some_and(|e| e == "rs")
                && found_in(&std::fs::read_to_string(&path).unwrap())
            {
                let rel = path.strip_prefix(&root).unwrap();
                found.push(rel.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    found
}

/// `local_get` is not linearizable: it may only serve the peer transport's authorization and the
/// stored level (`torngat_peer::stored_level`), which is read for the peer protocol number and for
/// the standby's start-up check of its own numbers against it, and the API's check of the
/// administrator's key on a controller that does not lead, which only sends the administrator to
/// the leader or answers its version (`admin_keys::held_here`). Each side of the API reaches it through
/// its program's handle (`crates/seam/src/lib.rs`, #144 S2-2), which allows that key alone,
/// and the handle's tests check so. Scans the workspace's crates for any other file that uses the
/// identifier (a call, a path, a method reference, a comment).
#[test]
fn local_get_is_called_only_where_allowed() {
    // The definition, this test file (which tests it), the peer transport's file that reads the
    // stored level, the API's administrator keys, the programs' handle the API calls
    // it through, with its tests, and the seam's server and client (#144 S2-5b: the handle's
    // `local_get` spoken over the seam's socket), with the server's tests, and the scheduling
    // caller's tests (#144 S2-4a: it has no local get) and those of the callers that the API's split
    // made (#571: the serving one has none any more). A caller is added here by name in the
    // change that adds it, and nothing else.
    const ALLOWED: [&str; 11] = [
        "crates/store/src/lib.rs",
        "crates/store/tests/store.rs",
        "crates/peer/src/stored.rs",
        "crates/apiserver/src/admin_keys.rs",
        "crates/seam/src/lib.rs",
        "crates/seam/src/tests.rs",
        "crates/seam/src/server/mod.rs",
        "crates/seam/src/server/tests.rs",
        "crates/seam/src/client/mod.rs",
        "crates/seam/src/tests/scheduling.rs",
        "crates/seam/src/tests/api_callers.rs",
    ];
    let found = files_using("local_get");
    assert!(
        found.iter().all(|f| ALLOWED.contains(&f.as_str())),
        "Store::local_get used outside the peer transport: {found:?}"
    );
    // The scan itself works: it finds the definition.
    assert!(found.iter().any(|f| f == ALLOWED[0]), "{found:?}");
    // And the matcher is a word match.
    let uses = |text| uses(text, "local_get");
    assert!(uses("s.local_get(&k)") && uses("[`Store::local_get`]") && uses("local_get"));
    assert!(!uses("my_local_get(") && !uses("local_get_all()") && !uses("local_getx"));
}

/// The allowance for `crates/apiserver/src/admin_keys.rs` is for one function only: its code
/// (comments and its test module left out) calls `local_get` in `local_keys` alone, and calls
/// `local_keys` from `KeyCache::held_here` alone.
#[test]
fn local_get_in_admin_keys_is_called_only_by_held_here() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let full = std::fs::read_to_string(root.join("crates/apiserver/src/admin_keys.rs")).unwrap();
    let tests = full.find("#[cfg(test)]").unwrap();
    // The test module is the last item of the file: nothing but it follows `#[cfg(test)]`.
    assert!(
        full[tests..]
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with([' ', '}']))
            .all(|l| l == "#[cfg(test)]" || l == "mod tests {"),
        "an item follows the test module of admin_keys.rs"
    );
    let text = &full[..tests];
    let code = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(str::to_owned)
            .collect()
    };
    // The body of the function `name`: from its signature to the closing brace at its indent.
    let body = |name: &str, indent: &str| -> String {
        let start = text
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let end = text[start..]
            .find(&format!("\n{indent}}}\n"))
            .unwrap_or_else(|| panic!("no end of fn {name}"));
        text[start..start + end].to_owned()
    };
    // Whole-word occurrences, not lines: two on one line count twice.
    let calls = |lines: &[String], ident: &str| {
        lines
            .iter()
            .flat_map(|l| l.match_indices(ident).map(move |(i, m)| (l, i, m.len())))
            .filter(|&(l, i, n)| {
                let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                !word(l[..i].chars().next_back()) && !word(l[i + n..].chars().next())
            })
            .count()
    };

    let local_keys = code(&body("local_keys", ""));
    assert_eq!(calls(&local_keys, "local_get"), 1, "{local_keys:?}");
    assert_eq!(
        calls(&code(text), "local_get"),
        1,
        "`local_get` is used outside `local_keys` in admin_keys.rs"
    );
    // `local_keys` is named by its definition, and by `held_here`, which calls it twice.
    let held_here = code(&body("held_here", "    "));
    assert_eq!(calls(&held_here, "local_keys"), 2, "{held_here:?}");
    assert_eq!(
        calls(&code(text), "local_keys"),
        1 + 2,
        "`local_keys` is called outside `held_here` in admin_keys.rs"
    );
}

/// Where the block whose opening brace is just before `body` closes (the index of its `}`).
/// Copied from `crates/controller/tests/host_status.rs` (not shared across crates). Braces in
/// strings and comments count too.
fn closing_brace(body: &str) -> Option<usize> {
    let mut depth = 1usize;
    body.char_indices().find_map(|(j, c)| {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(j)
    })
}

/// `text` without its `#[cfg(test)] mod <name> { … }` blocks (the attribute at the start of a
/// line, whitespace only before it; other attributes may stand between the two), found by
/// matching braces; the rest is kept, other `#[cfg(test)]` items and an unbalanced module
/// included (judged as code). Comments and strings are not parsed: a block comment whose line
/// starts with the attribute and a module would be taken out too.
fn without_test_modules(text: &str) -> String {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(ATTR) {
        let after = &rest[i + ATTR.len()..];
        let line_start = rest[..i]
            .rsplit('\n')
            .next()
            .is_some_and(|before| before.trim().is_empty());
        if !line_start {
            out.push_str(&rest[..i + ATTR.len()]);
            rest = after;
            continue;
        }
        let mut head = after.trim_start();
        while let Some(attr) = head.strip_prefix("#[") {
            head = attr
                .split_once(']')
                .map_or("", |(_, rest)| rest)
                .trim_start();
        }
        let module = head
            .strip_prefix("mod ")
            .and_then(|m| {
                let open = m.find('{')?;
                let name = m[..open].trim();
                (!name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
                    .then_some(&m[open + 1..])
            })
            .and_then(|body| Some(&body[closing_brace(body)? + 1..]));
        match module {
            Some(next) => {
                out.push_str(&rest[..i]);
                rest = next;
            }
            None => {
                out.push_str(&rest[..i + ATTR.len()]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The scan of [`refuse_confirmations_is_called_only_in_tests`]: a name inside a test module is
/// not seen (also with another attribute before `mod`), one in code after a closed test module
/// is, and so is one after a `#[cfg(test)]` that is not a module.
#[test]
fn the_hook_scan_sees_code_after_a_test_module() {
    let hook = "refuse_confirmations";
    let inside =
        "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() { s.refuse_confirmations(true); }\n}\n";
    assert!(!uses(&without_test_modules(inside), hook));
    let after = format!("{inside}fn b() {{ s.refuse_confirmations(true); }}\n");
    assert!(uses(&without_test_modules(&after), hook));
    let two = format!(
        "{inside}#[cfg(test)]\nmod more {{ fn u() {{ {{ s.refuse_confirmations(true); }} }} }}\n"
    );
    assert!(!uses(&without_test_modules(&two), hook));
    let item = "#[cfg(test)]\nfn c() { s.refuse_confirmations(true); }\n";
    assert!(uses(&without_test_modules(item), hook));
    let declared = "#[cfg(test)]\nmod tests;\nfn d() { s.refuse_confirmations(true); }\n";
    assert!(uses(&without_test_modules(declared), hook));
    let allowed = "#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod t { fn e() { s.refuse_confirmations(true); } }\nfn f() {}\n";
    assert!(!uses(&without_test_modules(allowed), hook));
    // Not at a line's start (after code, or in a line comment): not a test module.
    let mid = "fn g() {} #[cfg(test)] mod m { fn h() { s.refuse_confirmations(true); } }\n";
    assert!(uses(&without_test_modules(mid), hook));
    let commented = "// #[cfg(test)] mod m { fn h() { s.refuse_confirmations(true); } }\n";
    assert!(uses(&without_test_modules(commented), hook));
    let indented = "  #[cfg(test)]\n  mod m { fn h() { s.refuse_confirmations(true); } }\n";
    assert!(!uses(&without_test_modules(indented), hook));
}

/// `Store::refuse_confirmations` (test-util) makes a leader refuse its confirmations: only tests
/// may call it. Every file that names it is its definition, a test file (under a `tests`
/// directory), or a source file that names it only inside its `#[cfg(test)] mod .. { }` blocks
/// (found by matching braces: code after a test module is checked too).
#[test]
fn refuse_confirmations_is_called_only_in_tests() {
    const IDENT: &str = "refuse_confirmations";
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = files_using(IDENT);
    assert!(
        found.iter().any(|f| f == "crates/store/src/lib.rs"),
        "the scan finds the definition: {found:?}"
    );
    for f in &found {
        if f == "crates/store/src/lib.rs" || f.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        assert!(
            !uses(&without_test_modules(&text), IDENT),
            "{f} names {IDENT} outside its test modules"
        );
    }
}

/// `local_view` is not linearizable: it may only serve the per-node index on a member, API reads
/// a client asked to be local (the design's list), and the peer transport's member list (its
/// authorization, as `local_get`). The change that adds a caller adds its file here by name. The
/// simulation checks what it returns.
/// #141: the peer transport's judgement of an agreed leader on this replica's records
/// (`Wired::take_agreed`, and its tests).
#[test]
fn local_view_is_called_only_where_allowed() {
    const ALLOWED: [&str; 6] = [
        "crates/store/src/lib.rs",
        "crates/store/tests/sim.rs",
        "crates/store/tests/store.rs",
        "crates/peer/src/stored.rs",
        "crates/peer/src/wired.rs",
        "crates/peer/src/tests/leader.rs",
    ];
    let found = files_using("local_view");
    assert!(
        found.iter().all(|f| ALLOWED.contains(&f.as_str())),
        "Store::local_view used where the design does not allow it: {found:?}"
    );
    assert!(found.iter().any(|f| f == ALLOWED[0]), "{found:?}");
    assert!(uses("s.local_view(&p)", "local_view"));
    assert!(!uses("a_local_view_never", "local_view") && !uses("LocalView", "local_view"));
}

/// With pre-vote, a node cut off from the others cannot raise its term (it would not win), so it
/// does not unseat the leader when it comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_node_does_not_raise_its_term() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1).await);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    settle(&stores).await;
    let all: Vec<&Store> = stores.iter().collect();
    let leader_id = wait_leader(&all, None).await;
    let leader = *all.iter().find(|s| s.id() == leader_id).unwrap();
    let follower = *all.iter().find(|s| s.id() != leader_id).unwrap();
    let term = |s: &Store| {
        use openraft::async_runtime::WatchReceiver;
        s.raft().metrics().borrow_watched().current_term
    };
    let r = leader
        .put(key("t"), vec![], Precondition::None)
        .await
        .unwrap();
    applied(follower, r).await;
    let before = term(leader);
    assert_eq!(term(follower), before);

    net.isolate(follower.id());
    // Several election timeouts (at most 1.2 s each: without pre-vote, one election each). That
    // nothing happens can only be shown over a window; the term is checked throughout it.
    let window = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < window {
        assert_eq!(term(follower), before, "the cut-off node raised its term");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    net.heal();
    // The leader still leads: a write after the heal is accepted and reaches the follower (which
    // proves that it hears the leader again, unlike a wait of fixed length), and no term moved.
    let r = leader
        .put(key("t"), vec![1], Precondition::None)
        .await
        .unwrap();
    applied(follower, r).await;
    assert_eq!(wait_leader(&all, None).await, leader_id);
    assert_eq!((term(leader), term(follower)), (before, before));

    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A replica whose stored snapshot predates snapshot format versions does not start: the error
/// names the format, nothing is rebuilt or rewritten, and the data stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unversioned_stored_snapshot_stops_the_start() {
    use fjall::{Database, KeyspaceCreateOptions, PersistMode, Readable};
    use torngat_store::snapshot::MAGIC;
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let cfg = || openraft::Config {
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(10),
        max_in_snapshot_log_to_keep: 0,
        ..default_config()
    };
    // Reads the stored snapshot data of the stopped replica, after writing `write` if given.
    let snapshot_data = |write: Option<Vec<u8>>| {
        let db = Database::builder(dir.path().join("sm")).open().unwrap();
        let ks = db
            .keyspace("sm_snapshot", KeyspaceCreateOptions::default)
            .unwrap();
        if let Some(data) = write {
            let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
            batch.insert(&ks, "data", data);
            batch.commit().unwrap();
        }
        db.snapshot().get(&ks, "data").unwrap().unwrap().to_vec()
    };

    let s = Store::open(dir.path(), 1, cfg(), net.factory(1))
        .await
        .unwrap();
    net.register(1, s.raft().clone());
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    for i in 0..30 {
        s.put(key(&format!("k{i}")), vec![1], Precondition::None)
            .await
            .unwrap();
    }
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .metrics(
            |m| m.purged.is_some() && m.snapshot.is_some(),
            "snapshot built and log purged",
        )
        .await
        .unwrap();
    s.shutdown().await.unwrap();
    net.unregister(1);

    // What a release before format versions stored: the map alone.
    let current = snapshot_data(None);
    assert!(current.starts_with(MAGIC));
    let old = current[MAGIC.len() + 1..].to_vec();
    assert_eq!(snapshot_data(Some(old.clone())), old);

    let e = Store::open(dir.path(), 1, cfg(), net.factory(1))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("stored snapshot") && e.contains("no format version"),
        "{e}"
    );
    // Nothing was rebuilt or rewritten, and the database is free again.
    assert_eq!(snapshot_data(None), old);
}

/// A watch of several prefixes gets the changes under any of them, in the order applied, and
/// `try_next` takes what is queued without waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_of_several_prefixes() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let mut w = s.watch_any(vec![
        Prefix::new("compute", ["orgs"]).unwrap(),
        Prefix::new("platform", ["nodes"]).unwrap(),
    ]);
    assert!(w.try_next().is_none(), "nothing queued yet");
    let a = s.put(key("a"), vec![1], Precondition::None).await.unwrap();
    s.put(
        Key::new("platform", ["other", "x"]).unwrap(),
        vec![2],
        Precondition::None,
    )
    .await
    .unwrap();
    let n = s
        .put(
            Key::new("platform", ["nodes", "n1"]).unwrap(),
            vec![3],
            Precondition::None,
        )
        .await
        .unwrap();
    let d = s.delete(key("a"), Precondition::None).await.unwrap();
    let got: Vec<_> = std::iter::from_fn(|| w.try_next())
        .map(|e| {
            let e = e.unwrap();
            (e.key.to_string(), e.revision, e.value.is_some())
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (key("a").to_string(), a, true),
            ("platform/nodes/n1".to_owned(), n, true),
            (key("a").to_string(), d, false),
        ]
    );
    s.shutdown().await.unwrap();
    assert!(matches!(w.try_next(), Some(Err(StoreError::Closed))));
}

/// A write is in a watch's queue by the time its writer is answered: what a watcher takes after
/// that, without waiting, includes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_is_queued_before_its_write_returns() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let mut w = s.watch(Prefix::new("compute", []).unwrap());
    for i in 0..200 {
        let r = s
            .put(key(&format!("k{i}")), vec![1], Precondition::None)
            .await
            .unwrap();
        let e = w.try_next().expect("queued before put returned").unwrap();
        assert_eq!(e.revision, r);
        let r = s
            .delete(key(&format!("k{i}")), Precondition::None)
            .await
            .unwrap();
        let e = w
            .try_next()
            .expect("queued before delete returned")
            .unwrap();
        assert_eq!((e.revision, e.value), (r, None));
    }
    s.shutdown().await.unwrap();
}

/// `read_prefixes` reads several prefixes from one view, with the index applied in it: the
/// changes made after it have revisions above that index, those before it at or below.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_prefixes_is_one_view_with_its_applied_index() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let node = |n: &str| Key::new("platform", ["nodes", n]).unwrap();
    s.put(node("n2"), vec![2], Precondition::None)
        .await
        .unwrap();
    let b = s.put(key("b"), vec![1], Precondition::None).await.unwrap();
    s.put(node("n1"), vec![1], Precondition::None)
        .await
        .unwrap();
    s.put(
        Key::new("platform", ["other", "x"]).unwrap(),
        vec![9],
        Precondition::None,
    )
    .await
    .unwrap();
    // A delete is the last entry: the index covers it although no key carries its revision.
    s.put(key("gone"), vec![1], Precondition::None)
        .await
        .unwrap();
    let last = s.delete(key("gone"), Precondition::None).await.unwrap();
    let mut w = s.watch(Prefix::new("compute", []).unwrap());
    let (rows, applied) = s
        .read_prefixes(&[
            Prefix::new("compute", []).unwrap(),
            Prefix::new("platform", ["nodes"]).unwrap(),
        ])
        .await
        .unwrap();
    let keys: Vec<_> = rows
        .iter()
        .map(|(k, v)| (k.to_string(), v.revision))
        .collect();
    let n1 = rows[1].1.revision;
    let n2 = rows[2].1.revision;
    assert_eq!(
        keys,
        vec![
            (key("b").to_string(), b),
            ("platform/nodes/n1".to_owned(), n1),
            ("platform/nodes/n2".to_owned(), n2),
        ]
    );
    assert!(applied >= Some(last), "{applied:?} {last}");
    let after = s.put(key("c"), vec![1], Precondition::None).await.unwrap();
    assert!(Some(after) > applied);
    assert_eq!(w.next().await.unwrap().revision, after);
    s.shutdown().await.unwrap();
}
/// `confirm_leader` succeeds on the leader only, reads nothing, and leaves the leader's applied
/// state at least at what was committed; `believes_leader` agrees on each replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirm_leader_only_on_the_leader() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1).await);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    settle(&stores).await;
    let leader_id = wait_leader(&stores.iter().collect::<Vec<_>>(), None).await;
    let leader = stores.iter().find(|s| s.id() == leader_id).unwrap();
    leader
        .put(key("x"), vec![1], Precondition::None)
        .await
        .unwrap();
    let (reads, _) = leader.op_counts();
    leader.confirm_leader().await.unwrap();
    assert_eq!(leader.op_counts().0, reads, "not a read");
    assert!(leader.believes_leader());
    for s in stores.iter().filter(|s| s.id() != leader_id) {
        assert!(!s.believes_leader());
        assert!(
            matches!(s.confirm_leader().await, Err(StoreError::NotLeader { .. })),
            "replica {}",
            s.id()
        );
    }
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}
/// `confirm_leader_within` confirms a leader that a quorum acknowledges, refuses a follower
/// definitely, and does not confirm a leader cut off from its quorum (a real partition): it
/// answers late, or not the leader, within its bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_is_not_confirmed() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1).await);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    // The confirmation waits for the leader's apply of its own term's first entry: just elected on
    // a loaded disk, that took over the second given here, and the healthy leader was late (#139).
    settle(&stores).await;
    let leader_id = wait_leader(&stores.iter().collect::<Vec<_>>(), None).await;
    let leader = stores.iter().find(|s| s.id() == leader_id).unwrap();
    let second = Duration::from_secs(1);
    assert_eq!(leader.confirm_leader_within(second, second).await, Ok(()));
    for s in stores.iter().filter(|s| s.id() != leader_id) {
        let r = s.confirm_leader_within(second, second).await;
        assert!(
            matches!(&r, Err(e) if e.is_definite()),
            "follower {}: {r:?}",
            s.id()
        );
    }
    net.isolate(leader_id);
    let started = Instant::now();
    let r = leader.confirm_leader_within(second, second).await;
    eprintln!("cut-off leader: {r:?} after {:?}", started.elapsed());
    assert!(r.is_err(), "a cut-off leader is not confirmed");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "within its bounds"
    );
    net.heal();
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}
/// Three replicas, the cluster formed and a leader known; `timeouts` shortens the store's bounds
/// (read, write) so that the tests do not wait the production ones.
async fn three(net: &TestNet, dirs: &[TempDir], timeouts: Duration) -> Vec<Store> {
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(
            open(net, d.path(), i as NodeId + 1)
                .await
                .with_timeouts(timeouts, timeouts),
        );
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    wait_leader(&stores.iter().collect::<Vec<_>>(), None).await;
    stores
}

/// The leader among `stores` (other than `exclude`), and the others.
async fn leader_and_others(stores: &[Store], exclude: Option<NodeId>) -> (&Store, Vec<&Store>) {
    let all: Vec<&Store> = stores.iter().collect();
    let id = wait_leader(&all, exclude).await;
    let leader = *all.iter().find(|s| s.id() == id).unwrap();
    (leader, all.into_iter().filter(|s| s.id() != id).collect())
}

/// Writes through whichever replica leads (other than `exclude`), retrying for up to 15 s as a
/// client would after an election.
async fn put_on_leader(stores: &[Store], exclude: Option<NodeId>, k: Key, v: &[u8]) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (leader, _) = leader_and_others(stores, exclude).await;
        match leader.put(k.clone(), v.to_vec(), Precondition::None).await {
            Ok(r) => return r,
            Err(e) => assert!(Instant::now() < deadline, "write never accepted: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Returns once the leader of `stores` has committed an entry of its own term. A leader just
/// elected takes no membership change before then (`UncommittedLeaderLog`), and under load it
/// may lose the election's aftermath to another one and answer `NotLeader { leader: None }`
/// to its first write: `wait_leader` alone is not "ready to be acted on".
async fn settle(stores: &[Store]) {
    put_on_leader(stores, None, key("settled"), b"1").await;
}

/// A read through a read index, on any replica, sees every write acknowledged before it began:
/// on a follower that has the write, on one that lags (it waits for it, and answers
/// `Unavailable` at its deadline while it cannot get it), and right after a leader change, with
/// the new leader's index, on the followers and on the deposed leader once it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_through_a_read_index_sees_every_write_acknowledged_before_it() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, Duration::from_secs(5)).await;
    let (leader, others) = leader_and_others(&stores, None).await;
    let lagging = others[0];
    let soon = || tokio::time::Instant::now() + Duration::from_secs(5);

    let r1 = put_on_leader(&stores, None, key("ri"), b"v1").await;
    for s in &stores {
        // One index per read.
        let index = leader.read_index().await.unwrap();
        assert!(index.index() >= r1);
        let v = s.linearized(index, soon()).await.unwrap().get(&key("ri"));
        assert_eq!(v.unwrap().unwrap().revision, r1, "replica {}", s.id());
    }

    // A follower cut off from the leader misses the next write: its read waits for it, and ends
    // at its deadline with `Unavailable`, not with what it has.
    net.isolate(lagging.id());
    let r2 = put_on_leader(&stores, Some(lagging.id()), key("ri"), b"v2").await;
    let (leader, _) = leader_and_others(&stores, Some(lagging.id())).await;
    let index = leader.read_index().await.unwrap();
    assert!(index.index() >= r2);
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    let r = lagging.linearized(index, deadline).await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(290) && took < Duration::from_secs(2),
        "{took:?}"
    );
    // Back in, with a new index, it waits for the write and then reads it.
    net.heal();
    let index = leader.read_index().await.unwrap();
    assert!(index.index() >= r2);
    let v = lagging
        .linearized(index, soon())
        .await
        .unwrap()
        .get(&key("ri"));
    assert_eq!(v.unwrap().unwrap().value, b"v2");

    // A leader change: the old leader is cut off, the others elect a new one, which acknowledges
    // a write. Its read index, at once, gives that write on every replica, the old leader
    // included once it hears the new one.
    let old_id = leader.id();
    net.isolate(old_id);
    let r3 = put_on_leader(&stores, Some(old_id), key("ri"), b"v3").await;
    assert!(r3 > r2);
    let (new, others) = leader_and_others(&stores, Some(old_id)).await;
    assert_ne!(new.id(), old_id);
    let index = new.read_index().await.unwrap();
    assert!(index.index() >= r3);
    let old = *others.iter().find(|s| s.id() == old_id).unwrap();
    // The deposed leader can give no read index of its own, and cannot reach the new one's.
    assert!(old.read_index().await.is_err());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    assert!(matches!(
        old.linearized(index, deadline).await,
        Err(StoreError::Unavailable)
    ));
    net.heal();
    for s in &stores {
        let index = new.read_index().await.unwrap();
        let v = s.linearized(index, soon()).await.unwrap().get(&key("ri"));
        let v = v.unwrap().unwrap();
        assert_eq!((v.revision, v.value.as_slice()), (r3, &b"v3"[..]));
    }
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A leader cut off from its quorum answers its reads and writes `Unavailable` within the store's
/// bound, instead of waiting: no read index without a quorum's acknowledgement, no commit without
/// a quorum. A follower refuses a read index at once (it does not lead).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_answers_unavailable_within_the_bound() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    // Shorter than the leader lease (1.2 s), so that the write is accepted and waits.
    let bound = Duration::from_millis(400);
    let stores = three(&net, &dirs, bound).await;
    put_on_leader(&stores, None, key("q"), b"0").await;
    let (leader, others) = leader_and_others(&stores, None).await;
    for s in &others {
        assert!(matches!(
            s.read_index().await,
            Err(StoreError::NotLeader { .. })
        ));
    }

    net.isolate(leader.id());
    let within = |started: Instant| {
        let took = started.elapsed();
        assert!(took < bound + Duration::from_secs(1), "{took:?}");
    };
    let started = Instant::now();
    let r = leader.get(&key("q")).await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    within(started);
    let started = Instant::now();
    let r = leader.read_index().await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    within(started);
    let started = Instant::now();
    let r = leader
        .put(key("q"), b"1".to_vec(), Precondition::None)
        .await;
    // Accepted within the lease and not committed in time (or, past the lease, refused).
    assert!(
        matches!(
            r,
            Err(StoreError::Unavailable | StoreError::NotLeader { leader: None })
        ),
        "{r:?}"
    );
    within(started);

    net.heal();
    // Whether that write was committed is unknown; reads work again either way.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (l, _) = leader_and_others(&stores, None).await;
        if l.get(&key("q")).await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "reads never came back");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A leader cut off from its quorum learns it from openraft within its lease
/// (`election_timeout_max`, 1.2 s: `QuorumNotEnough`), and the store answers that `Unavailable`
/// at once, well before its own read bound (here 3 s): the mapping, not the deadline, answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_without_a_quorum_is_unavailable_before_the_read_bound() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let bound = Duration::from_secs(3);
    let stores = three(&net, &dirs, bound).await;
    put_on_leader(&stores, None, key("nq"), b"0").await;
    let (leader, _) = leader_and_others(&stores, None).await;
    net.isolate(leader.id());
    let started = Instant::now();
    let r = leader.get(&key("nq")).await;
    let took = started.elapsed();
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
    let started = Instant::now();
    let r = leader.read_index().await;
    let took = started.elapsed();
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
    net.heal();
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}
/// With its state machine stalled (as a suspended disk would), a write is committed but not
/// applied: it answers `Unavailable` at its bound and not before, a read cannot wait for it
/// either, and once the disk is back the write is there: `Unavailable` was not a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_on_a_stalled_disk_is_unavailable_in_time_and_commits_later() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    // The 400 ms bound is only for the write and the read the stall holds: the setup and the
    // read after the stall go through the store's bounds (#139: on a loaded disk the setup write
    // took more than 400 ms and answered `Unavailable`).
    let base = open(&net, dir.path(), 1).await;
    let bound = Duration::from_millis(400);
    let s = base.clone().with_timeouts(bound, bound);
    base.initialize(members(&[1])).await.unwrap();
    settle(std::slice::from_ref(&base)).await;
    let before = base
        .put(key("d"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();

    // Long enough that the read after the write is committed still meets the stall under load.
    s.stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(8))
        .unwrap();
    let started = Instant::now();
    let r = s.put(key("d"), b"2".to_vec(), Precondition::None).await;
    let took = started.elapsed();
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    assert!(
        took >= bound && took < bound + Duration::from_secs(1),
        "{took:?}"
    );
    let written = committed_past(&base, before).await.index();
    let r = s.get(&key("d")).await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");

    // The disk comes back: the write that answered `Unavailable` was committed after all.
    applied(&base, written).await;
    let v = base.get(&key("d")).await.unwrap().unwrap();
    assert_eq!(v.value, b"2");
    assert!(v.revision > before);
    base.shutdown().await.unwrap();
}

/// A read index is ready on a replica that has applied exactly its index (n), at once even with
/// a deadline already reached; one entry short (n + 1) it waits, and answers `Unavailable` at
/// its deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_index_is_ready_at_its_index_and_not_one_before() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.put(key("n"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let index = s.read_index().await.unwrap();
    // Raft's metrics, which a read index waits on, follow the write's answer by a moment.
    applied(&s, index.index()).await;
    let (_, applied, _) = s.progress();
    assert_eq!(index.index(), applied);
    let now = tokio::time::Instant::now();
    let v = s.linearized(index, now).await.unwrap().get(&key("n"));
    assert_eq!(v.unwrap().unwrap().value, b"1");

    // One entry committed and not applied: the index is one past what this replica applied.
    s.stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1500))
        .unwrap();
    let writer = {
        let s = s.clone();
        tokio::spawn(async move { s.put(key("n"), b"2".to_vec(), Precondition::None).await })
    };
    let index = committed_past(&s, applied).await;
    assert_eq!(index.index(), applied + 1);
    assert_eq!(s.progress().1, applied);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    assert!(matches!(
        s.linearized(index, deadline).await,
        Err(StoreError::Unavailable)
    ));
    // Once the entry is applied, a new index at the same position is ready.
    writer.await.unwrap().unwrap();
    let index = s.read_index().await.unwrap();
    assert_eq!(index.index(), applied + 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let v = s.linearized(index, deadline).await;
    assert_eq!(v.unwrap().get(&key("n")).unwrap().unwrap().value, b"2");
    s.shutdown().await.unwrap();
}

/// `local_view` reads this replica's applied state, on a follower and while cut off, without the
/// leader: behind the cluster by what it has not applied, never a revision above the applied
/// index it gives, and up to date again once it has caught up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_view_never_claims_a_revision_it_has_not_applied() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, Duration::from_secs(5)).await;
    let prefixes = [
        Prefix::new("compute", []).unwrap(),
        Prefix::new("platform", ["nodes"]).unwrap(),
    ];
    let node = Key::new("platform", ["nodes", "n1"]).unwrap();
    let check = |view: &torngat_store::LocalView| {
        let applied = view.applied_index().unwrap();
        for (_, v) in view.clone().into_stale_rows() {
            assert!(v.revision <= applied, "{} above {applied}", v.revision);
        }
    };

    let r1 = put_on_leader(&stores, None, key("lv"), b"v1").await;
    let (leader, others) = leader_and_others(&stores, None).await;
    let follower = others[0];
    leader
        .put(node.clone(), b"n".to_vec(), Precondition::None)
        .await
        .unwrap();
    let r2 = leader
        .put(key("lv"), b"v2".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert!(r2 > r1);
    applied(follower, r2).await;
    net.isolate(follower.id());
    let r3 = leader
        .put(key("lv"), b"v3".to_vec(), Precondition::None)
        .await
        .unwrap();

    let view = follower.local_view(&prefixes).unwrap();
    check(&view);
    let applied_index = view.applied_index().unwrap();
    assert!(applied_index >= r2 && applied_index < r3, "{view:?}");
    let rows = view.into_stale_rows();
    assert_eq!(rows.len(), 2);
    let lv = rows.iter().find(|(k, _)| *k == key("lv")).unwrap();
    assert_eq!((lv.1.revision, lv.1.value.as_slice()), (r2, &b"v2"[..]));
    assert!(rows.iter().any(|(k, _)| *k == node));

    net.heal();
    applied(follower, r3).await;
    let view = follower.local_view(&prefixes).unwrap();
    check(&view);
    assert!(view.applied_index() >= Some(r3));
    let rows = view.into_stale_rows();
    let lv = rows.iter().find(|(k, _)| *k == key("lv")).unwrap();
    assert_eq!(lv.1.revision, r3);
    check(&leader.local_view(&prefixes).unwrap());

    for s in &stores {
        s.shutdown().await.unwrap();
    }
    assert!(matches!(
        stores[0].local_view(&prefixes),
        Err(StoreError::Closed)
    ));
}

/// Raft stopping by itself is reported by `fatal`, and the replica stops answering from its
/// state machine; `Store::shutdown` (our own stop) is not a fault and never ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fatal_reports_a_raft_stop_by_a_fault_and_not_our_own() {
    let net = TestNet::default();
    let prefixes = [Prefix::new("compute", []).unwrap()];

    // Our own stop.
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let fatal = tokio::spawn({
        let s = s.clone();
        async move { s.fatal().await }
    });
    s.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!fatal.is_finished(), "our own stop is not a fault");
    fatal.abort();
    net.unregister(1);

    // A stop nobody asked the store for (as after a panic or a storage error).
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.put(key("f"), vec![1], Precondition::None).await.unwrap();
    s.local_view(&prefixes).unwrap();
    let fatal = tokio::spawn({
        let s = s.clone();
        async move { s.fatal().await }
    });
    s.raft().shutdown().await.unwrap();
    let e = tokio::time::timeout(Duration::from_secs(5), fatal)
        .await
        .expect("fatal ends")
        .unwrap();
    assert!(matches!(e, StoreError::Raft(_)), "{e:?}");
    assert!(matches!(s.local_view(&prefixes), Err(StoreError::Raft(_))));
    assert!(matches!(s.local_get(&key("f")), Err(StoreError::Raft(_))));
    s.shutdown().await.unwrap();
    net.unregister(1);
}

/// A real storage fault: a snapshot this replica refuses (its data is no snapshot of any
/// format) stops its Raft core, and `fatal` says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_snapshot_is_fatal() {
    use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
    use torngat_store::TypeConfig;
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 2).await;
    let fatal = tokio::spawn({
        let s = s.clone();
        async move { s.fatal().await }
    });
    let leader = openraft::impls::leader_id_adv::LeaderId {
        term: 1,
        node_id: 1,
    };
    let snapshot = SnapshotOf::<TypeConfig, torngat_store::types::SnapshotData> {
        meta: SnapshotMetaOf::<TypeConfig> {
            last_log_id: Some(LogIdOf::<TypeConfig>::new(leader, 10)),
            ..Default::default()
        },
        snapshot: std::io::Cursor::new(b"not a snapshot".to_vec()),
    };
    let _ = s
        .raft()
        .install_full_snapshot(VoteOf::<TypeConfig>::new_committed(1, 1), snapshot)
        .await;
    let e = tokio::time::timeout(Duration::from_secs(10), fatal)
        .await
        .expect("fatal ends")
        .unwrap();
    assert!(
        matches!(&e, StoreError::Raft(m) if m.contains("snapshot")),
        "{e:?}"
    );
    s.shutdown().await.unwrap();
}

/// The current term of `s`, from its metrics.
fn term_of(s: &Store) -> u64 {
    use openraft::async_runtime::WatchReceiver;
    s.raft().metrics().borrow_watched().current_term
}

/// A leader hands leadership to the node it names: the test network carries the transfer to its
/// target, which campaigns at once and wins the next term. (openraft's default network refuses
/// it; the old leader then waits an election timeout, steps down, campaigns itself and wins that
/// term in its turn, since its election starts first.) Asserted on who leads the next term, not
/// on timing. The election timeouts are long (3-6 s), so that the old leader's own fallback, an
/// election timeout after the transfer, cannot overtake a transfer slowed by a loaded machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_moves_to_the_node_it_is_transferred_to() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let config = openraft::Config {
        heartbeat_interval: 300,
        election_timeout_min: 3000,
        election_timeout_max: 6000,
        ..default_config()
    };
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let s = open_unregistered(&net, d.path(), id, config.clone()).await;
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    // Every node in turn, twice: each transfer starts from the leader the previous one made.
    for target in [1, 2, 3, 1, 2, 3] {
        let (leader, _) = leader_and_others(&stores, None).await;
        if leader.id() == target {
            continue;
        }
        let before = term_of(leader);
        leader
            .raft()
            .trigger()
            .transfer_leader(target)
            .await
            .unwrap();
        // The first node that leads a later term, by its own metrics (one consistent reading:
        // another node's view of who leads can lag behind the terms).
        let deadline = Instant::now() + Duration::from_secs(15);
        let (next, term) = loop {
            let leading = stores.iter().find_map(|s| {
                use openraft::async_runtime::WatchReceiver;
                let m = s.raft().metrics().borrow_watched().clone();
                (m.state == openraft::ServerState::Leader && m.current_term > before)
                    .then_some((s.id(), m.current_term))
            });
            if let Some(found) = leading {
                break found;
            }
            assert!(Instant::now() < deadline, "no leader of a later term");
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(next, target, "the next term's leader is not the target");
        assert_eq!(term, before + 1);
        // The new leader takes writes.
        put_on_leader(&stores, None, key("transfer"), &[target as u8]).await;
    }
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A member removed from the cluster is refused by the others, as the peer service refuses a
/// member whose record is `removed` (`TestNet::remove`): a node cut off while it was removed,
/// which still counts itself a voter, keeps campaigning once the cut heals, but none of its
/// vote requests reaches anyone; it gets no read index and learns nothing more. The leader and
/// the term move only if a member campaigned (which a slow machine can cause), never because of
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_is_refused_and_does_not_disturb_the_others() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, Duration::from_secs(2)).await;
    let (leader, others) = leader_and_others(&stores, None).await;
    let (gone, stay) = (others[0], others[1]);
    let r = put_on_leader(&stores, None, key("removed"), b"1").await;
    applied(gone, r).await;

    // Removed while it cannot hear of it.
    net.isolate(gone.id());
    leader
        .raft()
        .change_membership(
            openraft::ChangeMembers::RemoveVoters([gone.id()].into()),
            false,
        )
        .await
        .unwrap();
    net.remove(gone.id());
    net.heal();
    let gone_applied = gone.progress().1;
    let term = term_of(leader);
    let gone_votes = net.votes_delivered(gone.id());
    // What it sent: refused, or (if the refusal failed) delivered.
    let sent = || net.refused_from(gone.id()) + net.votes_delivered(gone.id());
    let sent_before = sent();
    let member_votes = || net.votes_delivered(leader.id()) + net.votes_delivered(stay.id());
    let members_before = member_votes();

    // It campaigns (each campaign asks both others): wait for several refused campaigns, however
    // long the machine takes, and watch the members meanwhile.
    let deadline = Instant::now() + Duration::from_secs(30);
    while sent() < sent_before + 6 {
        assert!(
            Instant::now() < deadline,
            "the removed node never campaigned"
        );
        assert_ne!(
            current_leader(&[leader, stay], None).await,
            Some(gone.id()),
            "the members follow the removed node"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        net.votes_delivered(gone.id()),
        gone_votes,
        "a vote request of the removed node was delivered"
    );
    assert!(
        net.call(gone.id(), leader.id(), leader.read_index())
            .await
            .is_err(),
        "a removed node got a read index"
    );
    // Writes go on among the members (through whichever leads) and do not reach it.
    let r = put_on_leader(&stores, Some(gone.id()), key("removed"), b"2").await;
    applied(stay, r).await;
    applied(leader, r).await;
    assert_eq!(
        gone.progress().1,
        gone_applied,
        "a removed node learned more"
    );
    let unchanged = term_of(leader) == term
        && term_of(stay) == term
        && wait_leader(&[leader, stay], None).await == leader.id();
    assert!(
        unchanged || member_votes() > members_before,
        "the leader or the term moved, and no member campaigned"
    );

    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// Opens `n` replicas on `net`, with `config`, each registered.
async fn replicas(net: &TestNet, dirs: &[TempDir], config: &openraft::Config) -> Vec<Store> {
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let s = open_unregistered(net, d.path(), id, config.clone()).await;
        net.register(id, s.raft().clone());
        stores.extend([s]);
    }
    stores
}

/// One voter, then two learners: `change_voters_if` makes the three voters only from the
/// membership it was read from, refuses on a learner, and refuses again once the membership has
/// moved on; a voter taken out stays a learner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voters_change_only_from_the_membership_read() {
    use std::collections::BTreeSet;
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = replicas(&net, &dirs, &default_config()).await;
    let s1 = &stores[0];
    s1.initialize(members(&[1])).await.unwrap();
    settle(&stores[..1]).await;
    for id in [2, 3] {
        s1.raft()
            .add_learner(id, Node::default(), true)
            .await
            .unwrap();
    }
    let before = s1.membership();
    assert_eq!(
        (before.voters.clone(), before.learners.clone()),
        (BTreeSet::from([1]), BTreeSet::from([2, 3]))
    );
    let e = stores[1]
        .change_voters_if(BTreeSet::from([1, 2, 3]), stores[1].membership().id)
        .await;
    assert!(matches!(e, Err(StoreError::NotLeader { .. })), "{e:?}");
    s1.change_voters_if(BTreeSet::from([1, 2, 3]), before.id)
        .await
        .unwrap();
    let three = s1.membership();
    assert_eq!(
        (three.voters.clone(), three.learners.clone()),
        (BTreeSet::from([1, 2, 3]), BTreeSet::new())
    );
    // From the membership before: refused, nothing changes.
    let e = s1.change_voters_if(BTreeSet::from([1, 2]), before.id).await;
    assert!(
        matches!(e, Err(StoreError::PreconditionFailed { .. })),
        "{e:?}"
    );
    assert_eq!(s1.membership(), three);
    // A follower taken out of the voters stays a learner.
    let (leader, others) = leader_and_others(&stores, None).await;
    let out = others[0].id();
    let keep: BTreeSet<NodeId> = (1..=3).filter(|i| *i != out).collect();
    leader
        .change_voters_if(keep.clone(), leader.membership().id)
        .await
        .unwrap();
    let after = leader.membership();
    assert_eq!(
        (after.voters, after.learners),
        (keep, BTreeSet::from([out]))
    );
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// `transfer_leader` hands leadership to the voter named and returns once the old leader knows it
/// (each voter in turn, twice); it refuses a learner and a replica that does not lead, and
/// changes nothing when the leader names itself. The new leader takes writes. The election
/// timeouts are long, as in `leadership_moves_to_the_node_it_is_transferred_to`, so that the old
/// leader's own fallback cannot overtake a transfer slowed by a loaded machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_is_handed_to_the_voter_named() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..4).map(|_| TempDir::new().unwrap()).collect();
    let config = openraft::Config {
        heartbeat_interval: 300,
        election_timeout_min: 3000,
        election_timeout_max: 6000,
        ..default_config()
    };
    let stores = replicas(&net, &dirs, &config).await;
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    let voters = &stores[..3];
    // A leader just elected refuses a membership change until its first entry is committed
    // (`UncommittedLeaderLog`) and while no quorum has answered it yet (`LeaseExpired`); a
    // committed write is both.
    put_on_leader(voters, None, key("elected"), b"1").await;
    let (leader, _) = leader_and_others(voters, None).await;
    leader
        .raft()
        .add_learner(4, Node::default(), true)
        .await
        .unwrap();
    for target in [1, 2, 3, 1, 2, 3] {
        let (leader, others) = leader_and_others(voters, None).await;
        let e = others[0]
            .transfer_leader(target, Duration::from_secs(10))
            .await;
        assert!(matches!(e, Err(StoreError::NotLeader { .. })), "{e:?}");
        let e = leader.transfer_leader(4, Duration::from_secs(10)).await;
        assert!(matches!(e, Err(StoreError::Raft(_))), "{e:?}");
        assert!(
            leader.believes_leader(),
            "a refused transfer changes nothing"
        );
        leader
            .transfer_leader(target, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(leader.believes_leader(), target == leader.id());
        put_on_leader(voters, None, key("handed"), &[target as u8]).await;
        let (now, _) = leader_and_others(voters, None).await;
        assert_eq!(now.id(), target);
    }
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A cached value is read once and served until its maximum age, then read again (a change is
/// seen then, a missing key too); concurrent callers share one read; a read that fails is an
/// error and keeps nothing, and the next call reads again; a value forgotten is read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cached_value_is_read_again_after_its_age_and_never_kept_on_failure() {
    use std::sync::Arc;
    use torngat_store::Cached;
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    assert_eq!(torngat_store::cached::MAX_AGE, Duration::from_secs(5));
    s.put(key("setting"), b"one".to_vec(), Precondition::None)
        .await
        .unwrap();
    let age = Duration::from_millis(300);
    let cached = Arc::new(Cached::with_max_age(key("setting"), age));
    let decode = |v: Option<&[u8]>| v.map(<[u8]>::to_vec);
    let reads = || s.op_counts().0;
    let before = reads();
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let (c, s) = (cached.clone(), s.clone());
            tokio::spawn(async move { c.get(&s, decode).await.unwrap() })
        })
        .collect();
    for c in calls {
        assert_eq!(*c.await.unwrap(), Some(b"one".to_vec()));
    }
    assert_eq!(reads() - before, 1, "one read for callers at once");
    s.put(key("setting"), b"two".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(
        *cached.get(&s, decode).await.unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(reads() - before, 1, "served within its age");
    tokio::time::sleep(age).await;
    assert_eq!(
        *cached.get(&s, decode).await.unwrap(),
        Some(b"two".to_vec())
    );
    assert_eq!(reads() - before, 2);
    // A writer forgets the value once its write committed: read again within the age.
    s.put(key("setting"), b"three".to_vec(), Precondition::None)
        .await
        .unwrap();
    cached.forget().await;
    assert_eq!(
        *cached.get(&s, decode).await.unwrap(),
        Some(b"three".to_vec())
    );
    assert_eq!(reads() - before, 3);
    s.delete(key("setting"), Precondition::None).await.unwrap();
    tokio::time::sleep(age).await;
    assert_eq!(*cached.get(&s, decode).await.unwrap(), None);
    // Past its age on a store that no longer answers: an error, nothing older.
    tokio::time::sleep(age).await;
    s.shutdown().await.unwrap();
    assert!(matches!(
        cached.get(&s, decode).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(
        cached.get(&s, decode).await,
        Err(StoreError::Closed)
    ));
    assert!(!format!("{cached:?}").contains("two"));
}

/// While the store does not answer, callers of a cached value do not queue one failing read
/// after another: those waiting when a read fails get its error, and 50 callers at once end
/// within about one read's bound, not 50 of them. No older value is served meanwhile; once the
/// store answers again, the value is read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn callers_of_a_cached_value_share_a_failed_read() {
    use std::sync::Arc;
    use torngat_store::Cached;
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    // The 500 ms bound is only for the calls the stall holds: the setup and the read after the
    // stall go through the store's bounds (#139: on a loaded disk the setup write took more than
    // 500 ms and answered `Unavailable`).
    let base = open(&net, dir.path(), 1).await;
    let bound = Duration::from_millis(500);
    let s = base.clone().with_timeouts(bound, bound);
    base.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&base], None).await;
    let one = base
        .put(key("setting"), b"one".to_vec(), Precondition::None)
        .await
        .unwrap();
    let cached = Arc::new(Cached::with_max_age(key("setting"), Duration::ZERO));
    let decode = |v: Option<&[u8]>| v.map(<[u8]>::to_vec);
    assert_eq!(
        *cached.get(&base, decode).await.unwrap(),
        Some(b"one".to_vec())
    );
    // A write committed but not applied: every read waits for it, up to its bound.
    s.stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(8))
        .unwrap();
    let r = s
        .put(key("setting"), b"two".to_vec(), Precondition::None)
        .await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    let two = committed_past(&base, one).await.index();
    let started = Instant::now();
    let calls: Vec<_> = (0..50)
        .map(|_| {
            let (c, s) = (cached.clone(), s.clone());
            tokio::spawn(async move { c.get(&s, decode).await })
        })
        .collect();
    for c in calls {
        let r = c.await.unwrap();
        assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    }
    let took = started.elapsed();
    assert!(took < 3 * bound + Duration::from_millis(500), "{took:?}");
    applied(&base, two).await;
    assert_eq!(
        *cached.get(&base, decode).await.unwrap(),
        Some(b"two".to_vec())
    );
    base.shutdown().await.unwrap();
}

/// #144 8d: `local_list` is one page of the local view: in key order after `start_after`, at most
/// `limit` rows, with the applied index of its view, which no row's revision is above. On a
/// follower cut off from the leader it is behind (it does not show a write made since) and says
/// how far; once it has applied the write, it shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_list_is_one_page_of_this_replicas_copy() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, Duration::from_secs(5)).await;
    let prefix = Prefix::new("compute", ["orgs", "acme", "instances"]).unwrap();
    let mut last = 0;
    for n in ["a1", "a2", "a3", "a4", "a5"] {
        last = put_on_leader(&stores, None, key(n), n.as_bytes()).await;
    }
    let (leader, others) = leader_and_others(&stores, None).await;
    let follower = others[0];
    applied(follower, last).await;
    let names = |view: torngat_store::LocalView| {
        let applied = view.applied_index().unwrap();
        view.into_stale_rows()
            .into_iter()
            .map(|(_, v)| {
                assert!(v.revision <= applied, "{} above {applied}", v.revision);
                String::from_utf8(v.value).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let page = follower.local_list(&prefix, None, 2).unwrap();
    assert!(page.applied_index() >= Some(last));
    assert_eq!(names(page), ["a1", "a2"]);
    let page = follower.local_list(&prefix, Some(&key("a2")), 2).unwrap();
    assert_eq!(names(page), ["a3", "a4"]);
    let page = follower.local_list(&prefix, Some(&key("a4")), 10).unwrap();
    assert_eq!(names(page), ["a5"]);
    assert!(
        follower
            .local_list(&prefix, None, 0)
            .unwrap()
            .into_stale_rows()
            .is_empty()
    );

    net.isolate(follower.id());
    let r = leader
        .put(key("a0"), b"a0".to_vec(), Precondition::None)
        .await
        .unwrap();
    let page = follower.local_list(&prefix, None, 10).unwrap();
    assert!(page.applied_index() < Some(r), "{page:?}");
    assert_eq!(names(page), ["a1", "a2", "a3", "a4", "a5"]);
    net.heal();
    applied(follower, r).await;
    let page = follower.local_list(&prefix, None, 1).unwrap();
    assert_eq!(names(page), ["a0"]);

    for s in &stores {
        s.shutdown().await.unwrap();
    }
    assert!(matches!(
        stores[0].local_list(&prefix, None, 1),
        Err(StoreError::Closed)
    ));
}

/// #144 8d: `wait_applied` returns once this replica has applied the position, and at its
/// deadline at the latest: a follower cut off from the leader answers `Unavailable` then, not
/// before; healed, it returns once it has applied the write; a position already applied returns at
/// once; a stopped store answers `Closed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_applied_waits_for_the_position_until_its_deadline() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, Duration::from_secs(5)).await;
    let r1 = put_on_leader(&stores, None, key("w"), b"1").await;
    let (leader, others) = leader_and_others(&stores, None).await;
    let follower = others[0];
    let soon = || tokio::time::Instant::now() + Duration::from_secs(5);
    follower.wait_applied(r1, soon()).await.unwrap();
    assert!(
        follower.local_get(&key("w")).unwrap().applied_index() >= Some(r1),
        "applied once it returns"
    );

    net.isolate(follower.id());
    let r2 = leader
        .put(key("w"), b"2".to_vec(), Precondition::None)
        .await
        .unwrap();
    let bound = Duration::from_millis(400);
    let started = tokio::time::Instant::now();
    let r = follower.wait_applied(r2, started + bound).await;
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    assert!(started.elapsed() >= bound, "not before its deadline");
    assert!(started.elapsed() < bound * 5, "{:?}", started.elapsed());
    // An earlier position is there already.
    follower.wait_applied(r1, started).await.unwrap();

    net.heal();
    follower.wait_applied(r2, soon()).await.unwrap();
    let got = follower
        .local_get(&key("w"))
        .unwrap()
        .into_stale_value()
        .unwrap();
    assert_eq!(got.revision, r2);

    for s in &stores {
        s.shutdown().await.unwrap();
    }
    assert!(matches!(
        stores[0].wait_applied(r1, soon()).await,
        Err(StoreError::Closed)
    ));
}

/// `local_list` is not linearizable: as `local_view`, only the callers the design allows, by
/// file: API reads served from a member's copy add their file here by name in the change that wires
/// them (R3). The ledger of the quotas (#145) reads an organization's records there: after a
/// confirmation of the lead, whose index its copy must have applied, and with a watch begun before.
#[test]
fn local_list_is_called_only_where_allowed() {
    const ALLOWED: [&str; 3] = [
        "crates/store/src/lib.rs",
        "crates/store/tests/store.rs",
        "crates/seam/src/ledger.rs",
    ];
    let found = files_using("local_list");
    assert!(
        found.iter().all(|f| ALLOWED.contains(&f.as_str())),
        "Store::local_list used where the design does not allow it: {found:?}"
    );
    assert!(found.iter().any(|f| f == ALLOWED[0]), "{found:?}");
    assert!(uses("s.local_list(&p, None, 1)", "local_list"));
    assert!(!uses("a_local_list_is", "local_list") && !uses("local_lister", "local_list"));
}

/// `wait_applied` makes a member's copy at least as new as a position a client names, after
/// which only a local read follows: only the callers the design allows, by file, as `local_list`.
/// The seam's server and client (#144 S2-5b) name its call `WaitApplied`, which the server
/// answers from the store's view of what is applied (`applied_up_to`), not through this method.
#[test]
fn wait_applied_is_called_only_where_allowed() {
    const ALLOWED: [&str; 4] = [
        "crates/store/src/lib.rs",
        "crates/store/tests/store.rs",
        "crates/seam/src/server/mod.rs",
        "crates/seam/src/client/mod.rs",
    ];
    let found = files_using("wait_applied");
    assert!(
        found.iter().all(|f| ALLOWED.contains(&f.as_str())),
        "Store::wait_applied used where the design does not allow it: {found:?}"
    );
    assert!(found.iter().any(|f| f == ALLOWED[0]), "{found:?}");
    assert!(uses("s.wait_applied(r, d)", "wait_applied"));
    assert!(!uses("wait_applied_waits", "wait_applied"));
}

/// `transact` has no gate of its own, and its callers use it with none: a release before it cannot
/// read its entry, so every member runs a release that reads it (alpha: all are updated together).
/// Its callers are pinned by file: its definition (`crates/store/src/lib.rs`), the store's tests,
/// the join (`crates/controller/src/join.rs`, #258: a token spent and a node enrolled in one
/// write), the API's node handlers (`crates/apiserver/src/platform/nodes.rs`, #240 RR-6: a change
/// of `compute` with its removal record, and a node's deletion, in one write each) and its delete
/// of an instance (`crates/apiserver/src/handlers.rs`), the leader's
/// removal pass (`crates/controller/src/removals.rs`, #240 RR-6: a removal of `compute` opened
/// on the condition that its node record is as read), the API's node registrations
/// (`crates/apiserver/src/platform/registrations.rs`, #167: a registration made on the condition
/// that the name has no identity, no node record and no registration), the controller's placements
/// on a node (`crates/controller/src/node_refs.rs`, #181: an instance or an import placed on the
/// condition that its node record is as read), the API's objects made on a node
/// (`crates/apiserver/src/crud.rs`, #181: a pool or a host network made on the condition that
/// its node record is as read), the API's join tokens
/// (`crates/apiserver/src/platform/join_tokens.rs`, #181: a token bound to a name made on the
/// condition that the name has no node record and no identity), the node index's tests
/// (`crates/controller/src/node_index/tests.rs`: a transaction's changes reach a node whole), the
/// leader's operation pass (`crates/controller/src/ops.rs`, #157: an operation done and its
/// instance's link cleared in one write, on the condition that the instance is as read), the
/// serving program's handle (`crates/seam/src/lib.rs`, #144 S2-2: it passes a transaction on once
/// its conditions are on its read list and its operations on its write list) with its tests
/// (`crates/seam/src/tests.rs`), `Node.Remove` (`crates/seam/src/operations/remove.rs`, the API's
/// node deletion of #240 RR-6 moved to the controller program's side) and the scheduler view's
/// tests (`crates/controller/src/scheduler/view/tests/mod.rs`, #157 PR B1: a change of two keys in
/// one entry reaches the view whole), and the seam's server and client
/// (`crates/seam/src/server/mod.rs`, `crates/seam/src/client/mod.rs`, #144 S2-5b: the handle's
/// `transact` spoken over the seam's socket) with the server's tests
/// (`crates/seam/src/server/tests.rs`), the scheduling caller's tests
/// (`crates/seam/src/tests/scheduling.rs`, #144 S2-4a: its lists hold for a transaction too), those
/// of the two callers for the API (`crates/seam/src/tests/api_callers.rs`, #571, likewise), those of
/// the rule on an organization's state key (`crates/seam/src/tests/organization_state.rs`, #571: the
/// customers' caller puts it again in a transaction, as it is, and in no other way), those of the
/// rule on what that caller writes of customers' resources
/// (`crates/seam/src/tests/customers_write.rs`, #571: it holds for a transaction too), those of the
/// rule on what the serving program writes of a node (`crates/seam/src/tests/node_record.rs`, #571,
/// likewise), and the provider networks' address allocations (#144 S2-4n): the interface pass
/// (`crates/controller/src/interfaces.rs`, an address given on the condition that the provider
/// network and its record are as read) and the API's provider networks
/// (`crates/apiserver/src/platform/provider_networks.rs`, a provider network deleted with its
/// record, on the condition that both are as read), the removal of an instance's record
/// (`crates/seam/src/remove_instance.rs`, #602: with what becomes of its boot volume, on the
/// condition that both are as read), the volumes the scheduling passes make
/// (`crates/controller/src/disks.rs`, #145: an instance's boot volume and, by its `create_volume`
/// called from `crates/controller/src/images.rs`, an image's volumes, each made on the condition
/// that its owner's record is as read), and the API's organizations and projects
/// (`crates/apiserver/src/tenancy.rs` and `crates/apiserver/src/platform/organizations.rs`, #555: a
/// record made with its state key, on the condition that neither is there, and a write in one on
/// the condition that its state key is as read), the platform's own
/// (`crates/apiserver/src/tenancy/platform.rs`, #553, made in the same way), the platform's state key
/// (`crates/apiserver/src/platform/state.rs`, #557: a write of what decides who may do what on the
/// platform, with that key put again on the condition that it is as read), `Volume.Key`
/// (`crates/controller/src/volume_keys.rs`, #555: a project's key record and a volume's, on the
/// condition that the project's state key is as read), and `Project.End`
/// (`crates/seam/src/operations/project.rs`, #555: a project's record and state key deleted and its
/// key's tombstone put, on the condition that the state key and the key record are as read and that
/// no suspension is on it), and the writes of the API's requests
/// (`crates/apiserver/src/auth/proof.rs`, #556: each on what its request was decided from), and the
/// sessions of people who sign in (`crates/apiserver/src/auth/exchange.rs`, #558: with the count of
/// their organization, on the condition that it is as read; `crates/apiserver/src/auth/passkey.rs`,
/// #557: a super admin's, on its records as read), with the tests of these, the suspension's
/// tests (`crates/controller/tests/suspension.rs`, #552: an instance placed in the change that suspends
/// it), and the writes of the controller program's operations that rest on a request's decision
/// (`crates/members/src/proved.rs`, #556: one key, as read, and what the request was decided from).
/// A change that adds a caller adds its file here by name.
#[test]
fn transact_is_called_only_where_allowed() {
    const ALLOWED: [&str; 55] = [
        "crates/store/src/lib.rs",
        // A customer's transaction that another controller passed on, made on the customers' handle
        // (#571), and its tests.
        "crates/seam/src/passed_on.rs",
        "crates/seam/src/tests/passed_on.rs",
        // What the serving program writes of a node (#571).
        "crates/seam/src/tests/node_record.rs",
        // A session that its browser binds to a key (#558), on the condition that it is as read.
        "crates/apiserver/src/auth/browser.rs",
        // The limits of a quota (#145), on the condition that they, and the organization, are as read.
        "crates/apiserver/src/platform/quotas.rs",
        // Which writes are checked against a quota (#145).
        "crates/seam/src/tests/quotas.rs",
        // An instance that ends as its boot disk is left, in one change as the controller makes it (#145).
        "crates/seam/src/ledger/tests/limits.rs",
        // A start or a stop with its operation (#145), on the condition that the instance is as read.
        "crates/apiserver/src/power.rs",
        // The removal of a deleted image, with the operation of its delete done (#555).
        "crates/controller/src/images.rs",
        // The removal of a deleted volume, with the operation of its delete done (#555).
        "crates/controller/src/storage.rs",
        // A store for the controller's tests, which hands each call on; it was in `interfaces.rs`.
        "crates/controller/src/lose_answer.rs",
        "crates/members/src/proved.rs",
        // It names the function of `auth/proof.rs`, as a string, and calls nothing.
        "crates/torngatd/tests/store_sides.rs",
        "crates/apiserver/src/auth/proof.rs",
        "crates/apiserver/src/auth/proof/tests.rs",
        "crates/apiserver/src/load/tests/proof.rs",
        // It writes folders by hand, as no route makes one yet (#559).
        "crates/apiserver/src/load/tests/folders.rs",
        "crates/apiserver/src/auth/exchange.rs",
        "crates/apiserver/src/load/tests/tokens/exchange.rs",
        "crates/apiserver/src/auth/passkey.rs",
        "crates/apiserver/src/load/tests/tokens/passkey.rs",
        "crates/controller/src/join.rs",
        "crates/apiserver/src/handlers.rs",
        "crates/apiserver/src/platform/nodes.rs",
        "crates/controller/src/removals.rs",
        "crates/apiserver/src/platform/registrations.rs",
        "crates/controller/src/node_refs.rs",
        "crates/apiserver/src/crud.rs",
        "crates/apiserver/src/platform/join_tokens.rs",
        "crates/controller/src/node_index/tests.rs",
        "crates/controller/src/ops.rs",
        "crates/seam/src/lib.rs",
        "crates/seam/src/operations/project.rs",
        "crates/seam/src/operations/remove.rs",
        "crates/seam/src/tests.rs",
        "crates/seam/src/tests/project_end.rs",
        "crates/controller/src/scheduler/view/tests/mod.rs",
        "crates/seam/src/server/mod.rs",
        "crates/seam/src/client/mod.rs",
        "crates/seam/src/server/tests.rs",
        "crates/seam/src/tests/scheduling.rs",
        "crates/seam/src/tests/api_callers.rs",
        "crates/seam/src/tests/organization_state.rs",
        "crates/seam/src/tests/customers_write.rs",
        "crates/controller/src/interfaces.rs",
        "crates/apiserver/src/platform/provider_networks.rs",
        "crates/seam/src/remove_instance.rs",
        "crates/controller/src/disks.rs",
        "crates/apiserver/src/tenancy.rs",
        "crates/apiserver/src/tenancy/platform.rs",
        "crates/apiserver/src/platform/organizations.rs",
        "crates/apiserver/src/platform/state.rs",
        "crates/controller/src/volume_keys.rs",
        "crates/controller/tests/suspension.rs",
    ];
    let found = files_using("transact");
    assert!(
        found
            .iter()
            .all(|f| f.starts_with("crates/store/tests/") || ALLOWED.contains(&f.as_str())),
        "Store::transact used where the design does not allow it: {found:?}"
    );
    // The scan finds the definition and its tests.
    assert!(
        found.iter().any(|f| f == "crates/store/src/lib.rs"),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f == "crates/store/tests/transactions.rs"),
        "{found:?}"
    );
    assert!(uses("s.transact(t)", "transact") && uses("[`Store::transact`]", "transact"));
    assert!(!uses("transaction", "transact") && !uses("transact_on_leader", "transact"));
}

/// The pin above holds only if a transaction entry is made nowhere else: one written straight
/// into the log (`raft().client_write(Command::Transaction(t))`) would pass neither it nor
/// `Transaction::check`. So the files that name the entry's variant or make a transaction are
/// pinned too: the store, its tests, the peer transport's append check and its tests, the join
/// (`crates/controller/src/join.rs`, which makes the one it sends to `transact`), the API's
/// node handlers (`crates/apiserver/src/platform/nodes.rs`, #240 RR-6, likewise) and its delete of
/// an instance (`crates/apiserver/src/handlers.rs`, likewise), the leader's removal
/// pass (`crates/controller/src/removals.rs`, likewise), the API's node registrations
/// (`crates/apiserver/src/platform/registrations.rs`, #167, likewise), the controller's placements
/// on a node (`crates/controller/src/node_refs.rs`, #181, likewise), the API's objects made on a
/// node (`crates/apiserver/src/crud.rs`, #181, likewise), the API's join tokens
/// (`crates/apiserver/src/platform/join_tokens.rs`, #181, likewise), the node index's tests
/// (`crates/controller/src/node_index/tests.rs`), the leader's operation pass
/// (`crates/controller/src/ops.rs`, #157, likewise), `Node.Remove`
/// (`crates/seam/src/operations/remove.rs`, #144 S2-2, likewise), the serving program's
/// handle's tests (`crates/seam/src/tests.rs`) and the scheduling caller's
/// (`crates/seam/src/tests/scheduling.rs`, #144 S2-4a), those of the two callers for the API
/// (`crates/seam/src/tests/api_callers.rs`, #571), those of the rule on an organization's state key
/// (`crates/seam/src/tests/organization_state.rs`, #571, likewise), those of the rule on what the
/// customers' API writes (`crates/seam/src/tests/customers_write.rs`, #571), the seam's server's tests
/// (`crates/seam/src/server/tests.rs`, #144 S2-5b: transactions sent over the socket to the
/// handle) and the scheduler view's tests
/// (`crates/controller/src/scheduler/view/tests/mod.rs`, #157 PR B1), the interface pass
/// (`crates/controller/src/interfaces.rs`, #144 S2-4n, likewise), the API's provider networks
/// (`crates/apiserver/src/platform/provider_networks.rs`, #144 S2-4n, likewise), the removal of an
/// instance's record (`crates/seam/src/remove_instance.rs`, #602, likewise), the volumes of
/// instances and images (`crates/controller/src/disks.rs`, #145, likewise, for
/// `crates/controller/src/images.rs` too), the API's organizations and projects
/// (`crates/apiserver/src/tenancy.rs` and
/// `crates/apiserver/src/platform/organizations.rs`, #555, likewise), the platform's own
/// (`crates/apiserver/src/tenancy/platform.rs`, #553, likewise), the platform's state key
/// (`crates/apiserver/src/platform/state.rs`, #557, likewise), `Volume.Key`
/// (`crates/controller/src/volume_keys.rs`, #555, likewise), `Project.End`
/// (`crates/seam/src/operations/project.rs`, #555, likewise), the API's plain writes made on the
/// proof of their request (`crates/apiserver/src/auth/proof.rs`, #556, likewise), the sessions of
/// people who sign in (`crates/apiserver/src/auth/exchange.rs`, #558, likewise) and that of a super
/// admin (`crates/apiserver/src/auth/passkey.rs`, #557, likewise), with their tests,
/// the suspension's tests (`crates/controller/tests/suspension.rs`, #552) and the operations' writes on a
/// request's decision (`crates/members/src/proved.rs`, #556, likewise), and the removals of a deleted
/// volume (`crates/controller/src/storage.rs`, #555, likewise) and of a deleted image
/// (`crates/controller/src/images.rs`, #555, likewise). (A struct literal or a decoded
/// entry is not caught by a name: those are for tests and the decoders.)
#[test]
fn a_transaction_entry_is_made_only_where_allowed() {
    let allowed = |f: &str| {
        f.starts_with("crates/store/src/")
            || f.starts_with("crates/store/tests/")
            || f == "crates/peer/src/append.rs"
            || f.starts_with("crates/peer/src/tests/")
            || f == "crates/controller/src/join.rs"
            || f == "crates/apiserver/src/handlers.rs"
            || f == "crates/apiserver/src/platform/nodes.rs"
            || f == "crates/controller/src/removals.rs"
            || f == "crates/apiserver/src/platform/registrations.rs"
            || f == "crates/controller/src/node_refs.rs"
            || f == "crates/apiserver/src/crud.rs"
            || f == "crates/apiserver/src/platform/join_tokens.rs"
            || f == "crates/controller/src/node_index/tests.rs"
            || f == "crates/controller/src/ops.rs"
            || f == "crates/seam/src/operations/project.rs"
            || f == "crates/seam/src/operations/remove.rs"
            || f == "crates/seam/src/tests.rs"
            || f == "crates/seam/src/tests/project_end.rs"
            || f == "crates/seam/src/tests/scheduling.rs"
            || f == "crates/seam/src/tests/api_callers.rs"
            || f == "crates/seam/src/tests/organization_state.rs"
            || f == "crates/seam/src/tests/customers_write.rs"
            // A customer's transaction that another controller passed on (#571): the tests alone make one.
            || f == "crates/seam/src/tests/passed_on.rs"
            // What the serving program writes of a node (#571).
            || f == "crates/seam/src/tests/node_record.rs"
            // A put that a quota lets in, on the condition that it had (#145).
            || f == "crates/seam/src/lib.rs"
            || f == "crates/seam/src/tests/quotas.rs"
            || f == "crates/seam/src/ledger/tests/limits.rs"
            // The limits of a quota, as the operator sets them (#145, likewise).
            || f == "crates/apiserver/src/platform/quotas.rs"
            || f == "crates/seam/src/server/tests.rs"
            || f == "crates/controller/src/scheduler/view/tests/mod.rs"
            || f == "crates/controller/src/interfaces.rs"
            || f == "crates/apiserver/src/platform/provider_networks.rs"
            || f == "crates/seam/src/remove_instance.rs"
            || f == "crates/controller/src/disks.rs"
            || f == "crates/controller/src/storage.rs"
            || f == "crates/controller/src/images.rs"
            || f == "crates/apiserver/src/tenancy.rs"
            || f == "crates/apiserver/src/tenancy/platform.rs"
            || f == "crates/apiserver/src/platform/organizations.rs"
            || f == "crates/apiserver/src/platform/state.rs"
            || f == "crates/controller/src/volume_keys.rs"
            || f == "crates/apiserver/src/auth/proof.rs"
            || f == "crates/apiserver/src/load/tests/proof.rs"
            || f == "crates/apiserver/src/load/tests/folders.rs"
            || f == "crates/apiserver/src/auth/exchange.rs"
            || f == "crates/apiserver/src/auth/browser.rs"
            || f == "crates/apiserver/src/load/tests/tokens/exchange.rs"
            || f == "crates/apiserver/src/auth/passkey.rs"
            || f == "crates/apiserver/src/load/tests/tokens/passkey.rs"
            || f == "crates/controller/tests/suspension.rs"
            || f == "crates/members/src/proved.rs"
            || f == "crates/apiserver/src/power.rs"
            || f == "crates/controller/src/scheduler/starts.rs"
    };
    for ident in ["Command::Transaction", "Transaction::new"] {
        let found = files_using(ident);
        let outside: Vec<_> = found.iter().filter(|f| !allowed(f)).collect();
        assert!(
            outside.is_empty(),
            "{ident} named where the design does not allow it: {outside:?}"
        );
        // The scan finds the store's own uses.
        assert!(
            found.iter().any(|f| f.starts_with("crates/store/src/")),
            "{ident}: {found:?}"
        );
    }
    assert!(uses(
        "s.raft().client_write(Command::Transaction(t))",
        "Command::Transaction"
    ));
    assert!(uses("types::Transaction::new(c, o)", "Transaction::new"));
    assert!(!uses("Command::TransactionX", "Command::Transaction"));
}

/// `transact_in` (#157 PR B1: a transaction pinned to a lead) is `transact` with a lead; its
/// callers are pinned by file as `transact`'s: its definition, the store's tests, the
/// scheduler's placements (`crates/controller/src/node_refs.rs`, `place_in`), and the scheduling
/// caller's handle with its tests (`crates/seam/src/lib.rs`, `crates/seam/src/tests/scheduling.rs`,
/// #144 S2-4a: the pinned write behind the fence), the seam's server and client with the
/// server's tests (`crates/seam/src/server/mod.rs`, `crates/seam/src/client/mod.rs`,
/// `crates/seam/src/server/tests.rs`, #144 S2-5d-3: the pinned write spoken over the scheduling
/// caller's socket, the server calling the handle's), and the scheduler view's tests (#144 S2-4b:
/// a pinned write through another scheduling handle checks the pair the scheduler left current).
/// A change that adds a caller adds its file here by name.
#[test]
fn transact_in_is_called_only_where_allowed() {
    const ALLOWED: [&str; 11] = [
        "crates/store/src/lib.rs",
        // It names the function, as a string, and calls nothing.
        "crates/seam/src/tests/quotas.rs",
        // A customer's write that adds to what a quota counts, in the lead that let it in (#145).
        "crates/seam/src/ledger/places.rs",
        // The grant of a start whose instance has no node yet (#145).
        "crates/controller/src/scheduler/starts.rs",
        "crates/controller/src/node_refs.rs",
        "crates/seam/src/lib.rs",
        "crates/seam/src/tests/scheduling.rs",
        "crates/seam/src/server/mod.rs",
        "crates/seam/src/client/mod.rs",
        "crates/seam/src/server/tests.rs",
        "crates/controller/src/scheduler/view/tests/mod.rs",
    ];
    let found = files_using("transact_in");
    assert!(
        found
            .iter()
            .all(|f| f.starts_with("crates/store/tests/") || ALLOWED.contains(&f.as_str())),
        "Store::transact_in used where the design does not allow it: {found:?}"
    );
    for f in ALLOWED {
        assert!(found.iter().any(|x| x == f), "{f}: {found:?}");
    }
    assert!(uses("s.transact_in(&t, x)", "transact_in"));
    assert!(!uses("s.transact(t)", "transact_in"));
}

/// Checks that only the files of `allowed` (and the store's tests) have `ident` as `found_in`
/// finds it ([`calls`] or [`uses`]), and that each of them still does.
fn only_found_in(ident: &str, found_in: fn(&str, &str) -> bool, allowed: &[&str]) {
    let found = files_where(|text| found_in(text, ident));
    assert!(
        found
            .iter()
            .all(|f| f.starts_with("crates/store/tests/") || allowed.contains(&f.as_str())),
        "{ident} found where the design does not allow it: {found:?}"
    );
    for f in allowed {
        assert!(found.iter().any(|x| x == f), "{f}: {found:?}");
    }
}

/// `barrier` (#157 PR B1) is the scheduler's alone: its callers are pinned by file, as
/// `transact_in`'s (#144 S2-4a): its definition, the store's tests, the scheduler's view
/// (`crates/controller/src/scheduler/view.rs`), and the scheduling caller's handle with its tests
/// (`crates/seam/src/lib.rs`, `crates/seam/src/tests/scheduling.rs`: the barrier behind the
/// fence), the seam's server and client with the server's tests (#144 S2-5d-3: the barrier
/// spoken over the scheduling caller's socket), and the scheduler view's tests (#144 S2-4b: a
/// barrier of a later view, through another scheduling handle, fences a placement). A change that
/// adds a caller adds its file here by name. A call, not a word: `barrier` is common in comments.
#[test]
fn barrier_is_called_only_where_allowed() {
    only_found_in(
        "barrier",
        calls,
        &[
            "crates/store/src/lib.rs",
            "crates/controller/src/scheduler/view.rs",
            "crates/controller/src/scheduler/view/tests/mod.rs",
            "crates/seam/src/lib.rs",
            "crates/seam/src/tests/scheduling.rs",
            "crates/seam/src/server/mod.rs",
            "crates/seam/src/client/mod.rs",
            "crates/seam/src/server/tests.rs",
            // What a quota holds for a customer's write whose answer was lost (#145).
            "crates/seam/src/ledger/places.rs",
        ],
    );
    assert!(calls("s.barrier().await", "barrier"));
    assert!(calls("pub async fn barrier(&self)", "barrier"));
    assert!(calls("s.barrier\n    ().await", "barrier"));
    assert!(!calls("/// a barrier (the view's)", "barrier"));
    assert!(!calls("x(); // then s.barrier()", "barrier"));
    assert!(!calls("s.my_barrier()", "barrier"));
}

/// `lead_token` (#157 PR B1) is the scheduler's alone: its callers are pinned by file (#144
/// S2-4a): its definition, the store's tests, the scheduler's confirmation, its view and the
/// view's tests, the count of how long the controller has led (`sched.rs`, the scheduling round's,
/// since #144 S2-4b; `lib.rs` before), the scheduling caller's handle with its tests
/// (`crates/seam/src/lib.rs`, `crates/seam/src/tests/scheduling.rs`), and the seam's server and
/// client with the server's tests (#144 S2-5d-3: the lead spoken over the scheduling caller's
/// socket, as its two parts), and the uids given to the customers' API
/// (`crates/seam/src/issued.rs`, #571: those of another lead are forgotten; nothing is written by it).
/// A change that adds a caller adds its file here by name. A use of the
/// word, not only a call: the stricter check, as `transact_in`'s (the word is rare in prose).
#[test]
fn lead_token_is_called_only_where_allowed() {
    only_found_in(
        "lead_token",
        uses,
        &[
            "crates/store/src/lib.rs",
            "crates/seam/src/lib.rs",
            "crates/seam/src/issued.rs",
            // The lead in which a quota lets a customer's write in, and its test (#145).
            "crates/seam/src/ledger/places.rs",
            "crates/seam/src/ledger/tests/limits.rs",
            "crates/seam/src/tests/scheduling.rs",
            "crates/seam/src/server/mod.rs",
            "crates/seam/src/client/mod.rs",
            "crates/seam/src/server/tests.rs",
            "crates/controller/src/sched.rs",
            "crates/controller/src/scheduler.rs",
            "crates/controller/src/scheduler/view.rs",
            "crates/controller/src/scheduler/view/tests/mod.rs",
        ],
    );
}

/// Readers never see part of a transaction (#258): each view of the state (a local view, a
/// linearizable read of several prefixes) holds every key a transaction wrote at its revision,
/// or the state before it, while transactions are applied as fast as they come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_during_an_apply_sees_all_of_a_transaction_or_none() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    let done = Arc::new(AtomicBool::new(false));
    const NAMES: [&str; 4] = ["p", "q", "r", "s"];
    let names = NAMES;
    // Each view: every key at one revision with one value, or none of them.
    let whole = move |rows: Vec<(String, u64, Vec<u8>)>| {
        let mine: Vec<_> = rows
            .into_iter()
            .filter(|(k, _, _)| names.iter().any(|n| *k == key(n).to_string()))
            .collect();
        assert!(
            mine.is_empty()
                || (mine.len() == names.len()
                    && mine
                        .iter()
                        .all(|(_, r, v)| (r, v) == (&mine[0].1, &mine[0].2))),
            "a view holds part of a transaction: {mine:?}"
        );
    };
    let mut readers = Vec::new();
    for _ in 0..3 {
        let (s, done) = (s.clone(), done.clone());
        readers.push(tokio::task::spawn_blocking(move || {
            let mut views = 0;
            while !done.load(Ordering::SeqCst) {
                whole(
                    s.local_view(&[Prefix::new("compute", []).unwrap()])
                        .unwrap()
                        .into_stale_rows()
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v.revision, v.value))
                        .collect(),
                );
                views += 1;
            }
            views
        }));
    }
    let linear = {
        let (s, done) = (s.clone(), done.clone());
        tokio::spawn(async move {
            while !done.load(Ordering::SeqCst) {
                let (rows, _) = s
                    .read_prefixes(&[Prefix::new("compute", []).unwrap()])
                    .await
                    .unwrap();
                whole(
                    rows.into_iter()
                        .map(|(k, v)| (k.to_string(), v.revision, v.value))
                        .collect(),
                );
            }
        })
    };
    for i in 0..200u32 {
        let v = i.to_be_bytes();
        let ops = names
            .iter()
            .map(|n| Operation::Put {
                key: key(n),
                value: v.to_vec(),
            })
            .collect();
        s.transact(Transaction::new(vec![], ops)).await.unwrap();
    }
    done.store(true, Ordering::SeqCst);
    for r in readers {
        assert!(r.await.unwrap() > 0);
    }
    linear.await.unwrap();
    s.shutdown().await.unwrap();
}

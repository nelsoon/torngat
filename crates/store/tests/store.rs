//! Integration tests: single node, restart, three-node membership growth and leader failover.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
mod common;

use common::{members, open, wait_leader};
use torngat_store::{Key, Node, NodeId, Precondition, Prefix, Store, StoreError, default_config};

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

/// `local_get` is not linearizable: it may only serve the peer transport's authorization.
/// Scans the workspace's crates for any other file that uses the identifier (a call, a path, a
/// method reference, a comment).
#[test]
fn local_get_is_called_only_where_allowed() {
    // The definition, and this test file (which tests it). The peer transport's file must be
    // added here by name in the change that adds it, and nothing else.
    const ALLOWED: [&str; 2] = ["crates/store/src/lib.rs", "crates/store/tests/store.rs"];
    // The bare identifier: not part of a longer one such as `my_local_get` or `local_get_all`.
    let uses = |text: &str| {
        text.match_indices("local_get").any(|(i, m)| {
            let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            !word(text[..i].chars().next_back()) && !word(text[i + m.len()..].chars().next())
        })
    };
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
                && uses(&std::fs::read_to_string(&path).unwrap())
            {
                let rel = path.strip_prefix(&root).unwrap();
                found.push(rel.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    assert!(
        found.iter().all(|f| ALLOWED.contains(&f.as_str())),
        "Store::local_get used outside the peer transport: {found:?}"
    );
    // The scan itself works: it finds the definition.
    assert!(found.iter().any(|f| f == ALLOWED[0]), "{found:?}");
    // And the matcher is a word match.
    assert!(uses("s.local_get(&k)") && uses("[`Store::local_get`]") && uses("local_get"));
    assert!(!uses("my_local_get(") && !uses("local_get_all()") && !uses("local_getx"));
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

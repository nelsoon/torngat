//! Integration tests of the all-or-nothing write across several keys (`Store::transact`, #258):
//! its answers, its refusals before anything is proposed, readers and watchers that see all of a
//! transaction or none, unknown outcomes, leader changes, snapshots, and what a replica does with
//! an entry it must not apply.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use openraft::async_runtime::WatchReceiver;
use tempfile::TempDir;
use torngat_store::testnet::TestNet;
use torngat_store::{
    Command, Condition, FailedCondition, Key, MAX_CONDITIONS, MAX_OPERATIONS,
    MAX_TRANSACTION_BYTES, NodeId, Operation, Precondition, Prefix, Response, Store, StoreError,
    Transaction,
};
mod common;

use common::{members, open, wait_leader};

fn key(name: &str) -> Key {
    Key::new("compute", ["orgs", "acme", "instances", name]).unwrap()
}

fn prefix() -> Prefix {
    Prefix::new("compute", []).unwrap()
}

fn put(name: &str, value: &[u8]) -> Operation {
    Operation::Put {
        key: key(name),
        value: value.to_vec(),
    }
}

fn del(name: &str) -> Operation {
    Operation::Delete { key: key(name) }
}

fn at(name: &str, revision: u64) -> Condition {
    Condition::Revision {
        key: key(name),
        revision,
    }
}

fn absent(name: &str) -> Condition {
    Condition::Absent { key: key(name) }
}

fn txn(conditions: Vec<Condition>, operations: Vec<Operation>) -> Transaction {
    Transaction::new(conditions, operations)
}

/// One voter, leading.
async fn one(net: &TestNet, dir: &TempDir) -> Store {
    let s = open(net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s
}

/// The value and revision of `name` on `s` (linearizable).
async fn get(s: &Store, name: &str) -> Option<(u64, Vec<u8>)> {
    s.get(&key(name))
        .await
        .unwrap()
        .map(|v| (v.revision, v.value))
}

/// Every key under the test prefix on `s`'s own state, with revisions and values.
fn local_rows(s: &Store) -> Vec<(String, u64, Vec<u8>)> {
    s.local_view(&[prefix()])
        .unwrap()
        .into_stale_rows()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.revision, v.value))
        .collect()
}

/// A transaction answers the revision of its entry, which every put carries; one whose
/// conditions fail answers every failed condition (position, revision then) and writes nothing;
/// each is one write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_answers_its_revision_or_every_failed_condition() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let r1 = s
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    let (_, writes) = s.op_counts();
    let r2 = s
        .transact(txn(
            vec![at("a", r1), absent("b")],
            vec![put("b", b"2"), put("c", b"3"), del("a")],
        ))
        .await
        .unwrap();
    assert!(r2 > r1);
    assert_eq!(s.op_counts().1, writes + 1, "one write");
    assert_eq!(get(&s, "a").await, None);
    assert_eq!(get(&s, "b").await, Some((r2, b"2".to_vec())));
    assert_eq!(get(&s, "c").await, Some((r2, b"3".to_vec())));

    let e = s
        .transact(txn(
            vec![absent("b"), absent("x"), at("c", r1), at("a", r1)],
            vec![put("x", b"no"), del("c")],
        ))
        .await
        .unwrap_err();
    let failed = |position, current| FailedCondition { position, current };
    assert!(
        matches!(&e, StoreError::ConditionFailed { failed: f }
            if *f == vec![failed(0, Some(r2)), failed(2, Some(r2)), failed(3, None)]),
        "{e:?}"
    );
    assert_eq!(s.op_counts().1, writes + 2, "a refused one is a write too");
    assert_eq!(get(&s, "x").await, None);
    assert_eq!(get(&s, "c").await, Some((r2, b"3".to_vec())));
    s.shutdown().await.unwrap();
}

/// What breaks a rule is refused before anything is proposed: nothing enters the log and no
/// write is counted. Each limit is taken at the limit and refused one past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rules_are_checked_before_anything_is_proposed() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let (last, _, _) = s.progress();
    let (_, writes) = s.op_counts();
    let invalid = |r: Result<u64, StoreError>, why: &str| {
        assert!(
            matches!(&r, Err(StoreError::InvalidTransaction(m)) if m == why),
            "{r:?}"
        );
    };
    invalid(
        s.transact(txn(vec![absent("a")], vec![])).await,
        "a transaction with no operation",
    );
    invalid(
        s.transact(txn(vec![], vec![put("a", b"1"), del("a")]))
            .await,
        "a key twice among a transaction's operations",
    );
    invalid(
        s.transact(txn(vec![absent("a"), at("a", 1)], vec![put("b", b"1")]))
            .await,
        "a key twice among a transaction's conditions",
    );
    let mut later = txn(vec![], vec![put("a", b"1")]);
    later.version = 2;
    invalid(
        s.transact(later).await,
        "transaction version 2 is unknown to this release; refused",
    );
    let too_large = |r: Result<u64, StoreError>| {
        assert!(matches!(r, Err(StoreError::TransactionTooLarge)), "{r:?}");
    };
    let conditions = |n: usize| (0..n).map(|i| absent(&format!("c{i}"))).collect();
    let deletes = |n: usize| (0..n).map(|i| del(&format!("d{i}"))).collect();
    too_large(
        s.transact(txn(conditions(MAX_CONDITIONS + 1), vec![put("a", b"1")]))
            .await,
    );
    too_large(s.transact(txn(vec![], deletes(MAX_OPERATIONS + 1))).await);
    let room = MAX_TRANSACTION_BYTES - key("a").as_str().len();
    too_large(
        s.transact(txn(vec![], vec![put("a", &vec![7; room + 1])]))
            .await,
    );
    assert_eq!(s.progress().0, last, "nothing was proposed");
    assert_eq!(s.op_counts().1, writes, "nothing was counted");

    // At the limits: taken.
    s.transact(txn(conditions(MAX_CONDITIONS), vec![put("a", b"1")]))
        .await
        .unwrap();
    s.transact(txn(vec![], deletes(MAX_OPERATIONS)))
        .await
        .unwrap();
    let r = s
        .transact(txn(vec![], vec![put("a", &vec![7; room])]))
        .await
        .unwrap();
    assert_eq!(get(&s, "a").await.unwrap().0, r);
    s.shutdown().await.unwrap();
}

/// Readers never see part of a transaction: each view of the state (a local view, a
/// linearizable read of several prefixes) holds every key a transaction wrote at its revision,
/// or the state before it, while transactions are applied as fast as they come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_during_an_apply_sees_all_of_a_transaction_or_none() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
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
                whole(local_rows(&s));
                views += 1;
            }
            views
        }));
    }
    let linear = {
        let (s, done) = (s.clone(), done.clone());
        tokio::spawn(async move {
            while !done.load(Ordering::SeqCst) {
                let (rows, _) = s.read_prefixes(&[prefix()]).await.unwrap();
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
        let ops = names.iter().map(|n| put(n, &v)).collect();
        s.transact(txn(vec![], ops)).await.unwrap();
    }
    done.store(true, Ordering::SeqCst);
    for r in readers {
        assert!(r.await.unwrap() > 0);
    }
    linear.await.unwrap();
    s.shutdown().await.unwrap();
}

/// A watch gets a transaction's changes as one group, in key order, queued before `transact`
/// returns; `next` and `try_next` give them one by one, and `next_group` after `next` the rest
/// of the group; a watch of a prefix sees only its keys; a transaction that failed, or changed
/// nothing, sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_gets_a_transactions_changes_together() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let r0 = s
        .put(key("d"), b"0".to_vec(), Precondition::None)
        .await
        .unwrap();
    let mut all = s.watch(prefix());
    let mut groups = s.watch(prefix());
    let mut only_e = s.watch(Prefix::from(&key("e")));
    let other = Key::new("platform", ["x"]).unwrap();
    let ops = vec![
        put("e", b"1"),
        del("d"),
        put("b", b"2"),
        Operation::Put {
            key: other.clone(),
            value: b"3".to_vec(),
        },
    ];
    let r = s.transact(txn(vec![at("d", r0)], ops)).await.unwrap();
    let shown = |e: &torngat_store::Event| (e.key.clone(), e.revision, e.value.is_some());

    // Queued before `transact` returned, one by one, in key order, all at its revision.
    let one_by_one: Vec<_> = std::iter::from_fn(|| all.try_next())
        .map(|e| shown(&e.unwrap()))
        .collect();
    let expected = vec![
        (key("b"), r, true),
        (key("d"), r, false),
        (key("e"), r, true),
    ];
    assert_eq!(one_by_one, expected);
    // Whole.
    let g = groups.next_group().await.unwrap();
    assert_eq!(g.iter().map(shown).collect::<Vec<_>>(), expected);
    // Under a prefix: only its keys.
    let g = only_e.next_group().await.unwrap();
    assert_eq!(
        g.iter().map(shown).collect::<Vec<_>>(),
        vec![(key("e"), r, true)]
    );

    // `next` takes the first of a group, `next_group` the rest of it.
    let r2 = s
        .transact(txn(
            vec![],
            vec![put("x", b"1"), put("y", b"2"), put("z", b"3")],
        ))
        .await
        .unwrap();
    assert_eq!(shown(&all.next().await.unwrap()), (key("x"), r2, true));
    let rest = all.next_group().await.unwrap();
    assert_eq!(
        rest.iter().map(shown).collect::<Vec<_>>(),
        vec![(key("y"), r2, true), (key("z"), r2, true)]
    );

    // Failed, or only deletes of absent keys: nothing.
    let e = s
        .transact(txn(vec![absent("x")], vec![put("w", b"no")]))
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::ConditionFailed { .. }), "{e:?}");
    s.transact(txn(vec![], vec![del("nothing"), del("none")]))
        .await
        .unwrap();
    assert!(all.try_next().is_none(), "nothing queued");
    assert_eq!(groups.next_group().await.unwrap().len(), 3);
    let r3 = s
        .put(key("w"), b"4".to_vec(), Precondition::None)
        .await
        .unwrap();
    // A single write is a group of one.
    let g = groups.next_group().await.unwrap();
    assert_eq!(
        g.iter().map(shown).collect::<Vec<_>>(),
        vec![(key("w"), r3, true)]
    );
    s.shutdown().await.unwrap();
}

/// A watcher that falls behind is told so between groups, never inside one: after the lag it
/// gets whole groups only, and the rest of a group it had begun comes before the lag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lag_never_splits_a_group() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let mut begun = s.watch(prefix());
    let mut late = s.watch(prefix());
    let triple = |i: usize| {
        txn(
            vec![],
            ["a", "b", "c"]
                .iter()
                .map(|n| put(&format!("{n}{}", i % 50), &i.to_be_bytes()))
                .collect(),
        )
    };
    s.transact(triple(0)).await.unwrap();
    assert_eq!(begun.next().await.unwrap().key, key("a0"));
    // More groups than the channel holds (it counts entries): three keys each, so that the
    // oldest change it keeps would fall inside a group if changes were sent one by one (3 x 4400
    // - 4096 is not a multiple of 3).
    const GROUPS: usize = 4400;
    const { assert!(GROUPS > torngat_store::sm::WATCH_BUFFER) };
    let writers: Vec<_> = (0..16)
        .map(|w| {
            let s = s.clone();
            tokio::spawn(async move {
                for i in (1 + w..=GROUPS).step_by(16) {
                    s.transact(triple(i)).await.unwrap();
                }
            })
        })
        .collect();
    for w in writers {
        w.await.unwrap();
    }
    // The rest of the group begun, then the lag.
    let rest = begun.next_group().await.unwrap();
    assert_eq!(
        rest.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
        vec![key("b0"), key("c0")]
    );
    assert!(matches!(begun.next().await, Err(StoreError::WatchLagged)));
    let lag = late.next_group().await;
    assert!(matches!(lag, Err(StoreError::WatchLagged)), "{lag:?}");
    for w in [&mut begun, &mut late] {
        // After the lag: whole groups, one revision each, also taken one by one.
        for _ in 0..100 {
            let first = w.next().await.unwrap();
            let rest = w.next_group().await.unwrap();
            assert_eq!(rest.len(), 2, "a group split by the lag");
            assert!(rest.iter().all(|e| e.revision == first.revision));
        }
    }
    s.shutdown().await.unwrap();
}

/// On a stalled disk a transaction answers `Unavailable` at the store's bound, an unknown
/// outcome: once the disk is back it is there whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_on_a_stalled_disk_is_unavailable_in_time_and_commits_later() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let bound = Duration::from_millis(400);
    let s = open(&net, dir.path(), 1).await.with_timeouts(bound, bound);
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    s.put(key("before"), b"0".to_vec(), Precondition::None)
        .await
        .unwrap();
    let stall = Duration::from_secs(3);
    s.stall_apply_until(tokio::time::Instant::now() + stall)
        .unwrap();
    let started = Instant::now();
    let r = s
        .transact(txn(vec![absent("m")], vec![put("m", b"1"), put("n", b"2")]))
        .await;
    let took = started.elapsed();
    assert!(matches!(r, Err(StoreError::Unavailable)), "{r:?}");
    assert!(
        took >= bound && took < bound + Duration::from_secs(1),
        "{took:?}"
    );
    tokio::time::sleep(stall).await;
    let (m, n) = loop {
        match (s.get(&key("m")).await, s.get(&key("n")).await) {
            (Ok(m), Ok(n)) => break (m.unwrap(), n.unwrap()),
            _ => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    };
    assert_eq!(
        (m.value.as_slice(), n.value.as_slice()),
        (&b"1"[..], &b"2"[..])
    );
    assert_eq!(m.revision, n.revision);
    s.shutdown().await.unwrap();
}

/// Three replicas, the store's bounds shortened.
async fn three(net: &TestNet, dirs: &[TempDir], config: openraft::Config) -> Vec<Store> {
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let s = Store::open(d.path(), id, config.clone(), net.factory(id))
            .await
            .unwrap()
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    stores
}

/// The leader among `stores` (other than `exclude`) and the others.
async fn leader_of(stores: &[Store], exclude: Option<NodeId>) -> (Store, Vec<Store>) {
    let id = wait_leader(&stores.iter().collect::<Vec<_>>(), exclude).await;
    let leader = stores.iter().find(|s| s.id() == id).unwrap().clone();
    let others = stores.iter().filter(|s| s.id() != id).cloned().collect();
    (leader, others)
}

/// A transaction through whichever replica leads (other than `exclude`), tried again for a while
/// as a client would after an election.
async fn transact_on_leader(stores: &[Store], exclude: Option<NodeId>, t: Transaction) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (leader, _) = leader_of(stores, exclude).await;
        match leader.transact(t.clone()).await {
            Ok(r) => return r,
            Err(e) => assert!(Instant::now() < deadline, "never accepted: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn applied(s: &Store, index: u64) {
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

/// A transaction committed before a leader change is whole on the new leader; one proposed on a
/// leader cut off from its majority is, once the cluster heals, absent on every replica or whole
/// on every replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_change_leaves_a_transaction_whole_or_absent_everywhere() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs, torngat_store::default_config()).await;
    let r = transact_on_leader(
        &stores,
        None,
        txn(vec![], vec![put("a", b"1"), put("b", b"1")]),
    )
    .await;
    let (old, _) = leader_of(&stores, None).await;
    net.isolate(old.id());
    // Proposed on the cut-off leader: unknown outcome.
    let cut = old
        .transact(txn(vec![], vec![put("c", b"2"), put("d", b"2")]))
        .await;
    assert!(
        matches!(
            cut,
            Err(StoreError::Unavailable | StoreError::NotLeader { .. })
        ),
        "{cut:?}"
    );
    let (new, _) = leader_of(&stores, Some(old.id())).await;
    assert_eq!(get(&new, "a").await, Some((r, b"1".to_vec())));
    assert_eq!(get(&new, "b").await, Some((r, b"1".to_vec())));
    net.heal();
    let last = transact_on_leader(&stores, None, txn(vec![], vec![put("end", b"x")])).await;
    let mut views = Vec::new();
    for s in &stores {
        applied(s, last).await;
        let rows = local_rows(s);
        let cd: Vec<_> = rows
            .iter()
            .filter(|(k, _, _)| *k == key("c").to_string() || *k == key("d").to_string())
            .collect();
        assert!(
            cd.is_empty() || (cd.len() == 2 && cd[0].1 == cd[1].1),
            "replica {}: {cd:?}",
            s.id()
        );
        views.push(rows);
    }
    assert!(views.windows(2).all(|w| w[0] == w[1]), "{views:?}");
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A follower that was cut off while transactions were made catches up through a snapshot (the
/// log behind them purged) and then holds exactly the leader's state: a snapshot holds the
/// state, whatever entries made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_after_transactions_gives_a_follower_the_same_state() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let config = openraft::Config {
        max_in_snapshot_log_to_keep: 0,
        ..torngat_store::default_config()
    };
    let stores = three(&net, &dirs, config).await;
    transact_on_leader(&stores, None, txn(vec![], vec![put("settled", b"1")])).await;
    let (leader, others) = leader_of(&stores, None).await;
    let behind = others[0].clone();
    net.isolate(behind.id());
    let mut last = 0;
    for i in 0..30u32 {
        let v = i.to_be_bytes();
        last = leader
            .transact(txn(
                vec![],
                vec![
                    put(&format!("k{}", i % 7), &v),
                    put("total", &v),
                    del("settled"),
                ],
            ))
            .await
            .unwrap();
    }
    for s in stores.iter().filter(|s| s.id() != behind.id()) {
        applied(s, last).await;
        s.raft().trigger().snapshot().await.unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.snapshot.map(|l| l.index) >= Some(last), "snapshot")
            .await
            .unwrap();
        s.raft().trigger().purge_log(last).await.unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.purged.map(|l| l.index) >= Some(last), "purged")
            .await
            .unwrap();
    }
    net.heal();
    applied(&behind, last).await;
    let snapshot_index = behind
        .raft()
        .metrics()
        .borrow_watched()
        .snapshot
        .map(|l| l.index);
    assert!(snapshot_index >= Some(last), "caught up by a snapshot");
    assert_eq!(local_rows(&behind), local_rows(&leader));
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// An entry of a transaction version this release does not know (no correct leader of this
/// release writes one: it is put in the log here past `transact`) stops the replica: `fatal`
/// says why, and the entry's writes are nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_transaction_version_stops_the_replica() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let fatal = tokio::spawn({
        let s = s.clone();
        async move { s.fatal().await }
    });
    let mut later = txn(vec![], vec![put("v2", b"1")]);
    later.version = 2;
    let r = s.raft().client_write(Command::Transaction(later)).await;
    assert!(r.is_err(), "{r:?}");
    let e = tokio::time::timeout(Duration::from_secs(10), fatal)
        .await
        .expect("fatal ends")
        .unwrap();
    assert!(
        matches!(&e, StoreError::Raft(m) if m.contains("transaction version 2 is unknown")),
        "{e:?}"
    );
    assert!(s.local_dump().unwrap().is_empty());
    s.shutdown().await.unwrap();
}

/// A committed version 1 transaction that breaks a rule (put in the log past `transact`, which
/// refuses it) is applied as nothing and answered invalid; the replica goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_invalid_transaction_is_applied_as_nothing_and_the_replica_goes_on() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    let twice = txn(vec![], vec![put("t", b"1"), put("t", b"2")]);
    let r = s
        .raft()
        .client_write(Command::Transaction(twice))
        .await
        .unwrap();
    assert_eq!(
        r.data,
        Response::Invalid {
            reason: "a key twice among a transaction's operations".into()
        }
    );
    assert_eq!(get(&s, "t").await, None);
    let after = s
        .transact(txn(vec![absent("t")], vec![put("t", b"3")]))
        .await
        .unwrap();
    assert_eq!(get(&s, "t").await, Some((after, b"3".to_vec())));
    s.shutdown().await.unwrap();
}

/// After `shutdown`, `transact` answers `Closed`; so does one asked while Raft stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transact_answers_closed_after_shutdown() {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = one(&net, &dir).await;
    s.stop_raft_as_shutdown_does().await.unwrap();
    let r = s.transact(txn(vec![], vec![put("a", b"1")])).await;
    assert!(matches!(r, Err(StoreError::Closed)), "{r:?}");
    s.shutdown().await.unwrap();
    let r = s.transact(txn(vec![], vec![put("a", b"1")])).await;
    assert!(matches!(r, Err(StoreError::Closed)), "{r:?}");
}

/// A log of `put` and `delete` entries only (as every release before transactions wrote it:
/// their encoding is pinned by known answers) is read back and applied again as before: the state
/// machine is thrown away, and the log alone rebuilds the same state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_of_puts_and_deletes_applies_as_before() {
    let dir = TempDir::new().unwrap();
    let before = {
        let net = TestNet::default();
        let s = one(&net, &dir).await;
        for i in 0..20u8 {
            s.put(key(&format!("k{}", i % 6)), vec![i], Precondition::None)
                .await
                .unwrap();
            if i % 4 == 0 {
                s.delete(key(&format!("k{}", i % 5)), Precondition::None)
                    .await
                    .unwrap();
            }
        }
        let rows = local_rows(&s);
        s.shutdown().await.unwrap();
        rows
    };
    std::fs::remove_dir_all(dir.path().join("sm")).unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1).await;
    wait_leader(&[&s], None).await;
    let last = s.progress().0;
    applied(&s, last).await;
    assert_eq!(local_rows(&s), before);
    s.shutdown().await.unwrap();
}

/// Display and Debug of the new errors show positions, revisions and rules, never a key or a
/// value.
#[test]
fn the_transaction_errors_show_no_key_and_no_value() {
    let errors = [
        StoreError::ConditionFailed {
            failed: vec![FailedCondition {
                position: 1,
                current: Some(9),
            }],
        },
        StoreError::InvalidTransaction("a transaction with no operation".into()),
        StoreError::TransactionTooLarge,
    ];
    for e in errors {
        let shown = format!("{e} {e:?} {e:#?}");
        assert!(
            !shown.contains("compute") && !shown.contains("acme"),
            "{shown}"
        );
    }
    let e = StoreError::ConditionFailed {
        failed: vec![FailedCondition {
            position: 1,
            current: Some(9),
        }],
    };
    assert_eq!(
        e.to_string(),
        "transaction conditions failed: [FailedCondition { position: 1, current: Some(9) }]"
    );
}

//! The store's lead token, its pinned transaction and its barrier (#157 PR B1, owner's decisions
//! Q333 d, Q340 a, Q341 a).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
mod common;

use common::{members, open, open_unregistered, wait_leader};
use torngat_store::{
    Key, NodeId, Operation, Precondition, Prefix, Store, StoreError, Transaction, default_config,
};

fn key(name: &str) -> Key {
    Key::new("compute", ["orgs", "acme", "instances", name]).unwrap()
}

/// A transaction that puts `name`.
fn put(name: &str, v: &[u8]) -> Transaction {
    Transaction::new(
        vec![],
        vec![Operation::Put {
            key: key(name),
            value: v.to_vec(),
        }],
    )
}

async fn one() -> (TempDir, Store) {
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    (dir, s)
}

/// Three voters on a slow election clock, so that only the test moves the lead.
async fn three(net: &TestNet, dirs: &[TempDir]) -> Vec<Store> {
    let config = openraft::Config {
        heartbeat_interval: 300,
        election_timeout_min: 3000,
        election_timeout_max: 6000,
        ..default_config()
    };
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let s = open_unregistered(net, d.path(), id, config.clone()).await;
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    stores
}

/// The replica that leads and has committed an entry of its lead, and its token: a leader just
/// elected may refuse its first write.
async fn ready_leader(stores: &[Store]) -> Store {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let all: Vec<&Store> = stores.iter().collect();
        let id = wait_leader(&all, None).await;
        let leader = stores.iter().find(|s| s.id() == id).unwrap();
        if leader
            .put(key("ready"), b"1".to_vec(), Precondition::None)
            .await
            .is_ok()
            && leader.lead_token().is_ok()
        {
            return leader.clone();
        }
        assert!(Instant::now() < deadline, "no leader ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A barrier answers only once every write sent before it is applied: a write answered
/// `Unavailable` (the apply held beyond its timeout), then a barrier; when the barrier answers,
/// the write's change is already in a watch's queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_is_applied_after_every_write_answered_before_it() {
    let (_dir, s) = one().await;
    let mut watch = s.watch(Prefix::new("compute", ["orgs"]).unwrap());
    let short = s
        .clone()
        .with_timeouts(Duration::from_millis(300), Duration::from_millis(300));
    s.stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .unwrap();
    let e = short
        .put(key("late"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::Unavailable), "{e:?}");
    assert!(watch.try_next().is_none(), "not applied yet");
    let index = s.barrier().await.unwrap();
    let ev = watch
        .try_next()
        .expect("applied before the barrier")
        .unwrap();
    assert_eq!(ev.key, key("late"));
    assert!(ev.revision < index, "{} < {index}", ev.revision);
    s.shutdown().await.unwrap();
}

/// The confirmation's read index covers every write answered before it, and a watch subscribed
/// before holds each of their changes at once, without waiting: `try_next_group` gives them
/// group by group, whole (a transaction's two keys together, also after `next` took one of
/// them), then `None`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_drained_after_a_confirmation_holds_every_change_up_to_its_index() {
    let (_dir, s) = one().await;
    let mut watch = s.watch(Prefix::new("compute", ["orgs"]).unwrap());
    assert!(watch.try_next_group().is_none());
    let a = s
        .put(key("a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let two = Transaction::new(
        vec![],
        vec![
            Operation::Put {
                key: key("b"),
                value: b"2".to_vec(),
            },
            Operation::Put {
                key: key("c"),
                value: b"3".to_vec(),
            },
        ],
    );
    let bc = s.transact(two.clone()).await.unwrap();
    let again = s.transact(two).await.unwrap();
    let index = s.confirm_leader_index().await.unwrap();
    assert!(index >= again, "{index} < {again}");
    let revs = |g: &[torngat_store::Event]| -> Vec<(u64, String)> {
        g.iter()
            .map(|e| (e.revision, e.key.as_str().to_owned()))
            .collect()
    };
    let g1 = watch.try_next_group().unwrap().unwrap();
    assert_eq!(revs(&g1), vec![(a, key("a").as_str().to_owned())]);
    let g2 = watch.try_next_group().unwrap().unwrap();
    assert_eq!(g2.len(), 2);
    assert!(g2.iter().all(|e| e.revision == bc));
    // `next` takes one change of the third group; the rest comes whole.
    assert_eq!(watch.next().await.unwrap().revision, again);
    let rest = watch.try_next_group().unwrap().unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].revision, again);
    assert!(watch.try_next_group().is_none());
    s.refuse_confirmations(true);
    assert!(matches!(
        s.confirm_leader_index().await,
        Err(StoreError::NotLeader { .. })
    ));
    s.shutdown().await.unwrap();
}

/// A barrier writes no key and makes no change a watch sees; it is counted as a write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_changes_no_key_and_wakes_no_watch() {
    let (_dir, s) = one().await;
    s.put(key("a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let spaces = [
        "compute", "images", "keys", "network", "ops", "platform", "storage", "store",
    ];
    let mut watch = s.watch_any(spaces.iter().map(|k| Prefix::new(k, []).unwrap()).collect());
    let before = s.export().await.unwrap();
    let writes = s.op_counts().1;
    let first = s.barrier().await.unwrap();
    let second = s.barrier().await.unwrap();
    assert!(second > first, "{first} then {second}");
    assert_eq!(s.op_counts().1, writes + 2);
    assert_eq!(s.export().await.unwrap(), before, "no key changed");
    assert!(watch.try_next().is_none(), "no change seen");
    // The watch still sees a write after them.
    s.put(key("b"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(watch.try_next().unwrap().unwrap().key, key("b"));
    s.shutdown().await.unwrap();
}

/// A barrier and a lead token are refused off the leader, before anything is appended; a write
/// pinned to the leader's token is refused there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_is_refused_off_the_leader() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs).await;
    let leader = ready_leader(&stores).await;
    let follower = stores.iter().find(|s| s.id() != leader.id()).unwrap();
    let e = follower.barrier().await.unwrap_err();
    assert!(matches!(e, StoreError::NotLeader { .. }), "{e:?}");
    leader.barrier().await.unwrap();
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A follower has no lead token, and a write pinned to the leader's token is refused on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lead_token_is_refused_to_a_follower() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs).await;
    let leader = ready_leader(&stores).await;
    let token = leader.lead_token().unwrap();
    for follower in stores.iter().filter(|s| s.id() != leader.id()) {
        let e = follower.lead_token().unwrap_err();
        assert!(matches!(e, StoreError::NotLeader { .. }), "{e:?}");
        let e = follower
            .transact_in(&token, put("off", b"1"))
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::NotLeader { .. }), "{e:?}");
    }
    assert_eq!(leader.get(&key("off")).await.unwrap(), None);
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A write pinned to the lead that holds lands, at a revision, counted as one write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_write_lands_while_its_lead_holds() {
    let (_dir, s) = one().await;
    let token = s.lead_token().unwrap();
    assert_eq!(s.lead_token().unwrap(), token, "the same lead");
    let writes = s.op_counts().1;
    let rev = s.transact_in(&token, put("a", b"1")).await.unwrap();
    assert_eq!(s.op_counts().1, writes + 1);
    let v = s.get(&key("a")).await.unwrap().unwrap();
    assert_eq!((v.revision, v.value), (rev, b"1".to_vec()));
    s.shutdown().await.unwrap();
}

/// #157 PR B1 (owner's decision Q340 a): a write pinned to a lead is refused once that lead is
/// over, also when the same replica has won the lead again: the lead is handed away and back,
/// the replica leads again with another token, and a transaction pinned to the old token
/// answers `NotLeader` and writes nothing; the same transaction pinned to the new token, and
/// unpinned, lands. Limit: the write is sent after the lead came back, not held in openraft's
/// queue across it; openraft makes its check when its core takes the write, the same point for
/// both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_pinned_to_a_lost_lead_is_refused_after_the_lead_is_won_again() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs).await;
    let first = ready_leader(&stores).await;
    let old = first.lead_token().unwrap();
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    first
        .transfer_leader(other.id(), Duration::from_secs(10))
        .await
        .unwrap();
    let next = ready_leader(&stores).await;
    assert_eq!(next.id(), other.id());
    next.transfer_leader(first.id(), Duration::from_secs(10))
        .await
        .unwrap();
    let back = ready_leader(&stores).await;
    assert_eq!(back.id(), first.id(), "the lead won again");
    let new = back.lead_token().unwrap();
    assert_ne!(new, old, "another lead");
    let e = back
        .transact_in(&old, put("pinned", b"old"))
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::NotLeader { .. }), "{e:?}");
    assert_eq!(back.get(&key("pinned")).await.unwrap(), None, "not written");
    back.transact_in(&new, put("pinned", b"new")).await.unwrap();
    back.transact(put("unpinned", b"1")).await.unwrap();
    let v = back.get(&key("pinned")).await.unwrap().unwrap();
    assert_eq!(v.value, b"new".to_vec());
    assert!(back.get(&key("unpinned")).await.unwrap().is_some());
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

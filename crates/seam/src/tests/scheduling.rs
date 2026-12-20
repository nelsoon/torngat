//! The scheduling caller's handle (#144 S2-4a, spec-144-s2-4 revision 3, 3.6): its lists, its
//! three calls of its own (the lead, the barrier and the write pinned to the lead), the fence
//! behind the last two (owner's decision Q402 a), the one question it may ask (Q459 a), and a
//! watch's progress in the first form.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
use torngat_store::{
    Condition, Event, Key, Operation, Precondition, Store, StoreError, Transaction, default_config,
};
use uuid::Uuid;

use super::{key, open, prefix, refused, two_forms};
use crate::{
    Caller, Fence, QuestionFuture, REMEMBERED_RUNS, Run, SCHEDULING_READS, SCHEDULING_WRITES,
    SchedulingQuestions, Seam,
};

/// One key under each prefix of `list`.
fn under(list: &[&str]) -> Vec<Key> {
    list.iter().map(|p| key(&format!("{p}/x"))).collect()
}

fn put_txn(k: &Key, v: &[u8]) -> Transaction {
    Transaction::new(
        vec![],
        vec![Operation::Put {
            key: k.clone(),
            value: v.to_vec(),
        }],
    )
}

/// The lead the handle's replica holds, taken after a confirmation as the scheduler takes it (a
/// replica just elected may not answer one before).
async fn lead(seam: &Seam) -> torngat_store::LeadToken {
    seam.confirm_leader().await.unwrap();
    seam.lead_token().await.unwrap()
}

/// A placement's key, under `compute/`.
fn placed(name: &str) -> Key {
    key(&format!("compute/orgs/acme/instances/{name}"))
}

/// Keys the scheduling caller may neither read nor write: the key records, the CA's place, the
/// member records, the administrator keys, a join token, and what the serving program alone
/// reads.
const NOT_READABLE: &[&str] = &[
    "keys/platform",
    "keys/volumes/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b",
    "pki/ca",
    "platform/members/1",
    "platform/raft/members/1",
    "platform/settings/adminkeys",
    "platform/jointokens/t1",
    "platform/nodeidentities/n1",
    "platform/hostnetworks/h1",
    "platform/settings/tpm",
];

/// Keys it reads and may not write.
const READ_ONLY: &[&str] = &["platform/providernetworks/p1", "platform/volumetypes/fast"];

/// Spec test 1 (fails first): each prefix of the two lists passes; a key record, the CA's place,
/// a member record, the administrator keys and a join token are refused for every kind of read and
/// write, a transaction's condition and operation included; a provider network and a volume type
/// are read and refused every write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_reads_and_writes_only_its_lists() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    assert_eq!(seam.caller(), Caller::Scheduling);
    for k in under(SCHEDULING_WRITES.allowed) {
        let rev = seam
            .put(k.clone(), b"1".to_vec(), Precondition::None)
            .await
            .unwrap_or_else(|e| panic!("put {k}: {e}"));
        let txn = Transaction::new(
            vec![Condition::Revision {
                key: k.clone(),
                revision: rev,
            }],
            vec![Operation::Put {
                key: k.clone(),
                value: b"2".to_vec(),
            }],
        );
        seam.transact(txn)
            .await
            .unwrap_or_else(|e| panic!("transact {k}: {e}"));
        seam.delete(k.clone(), Precondition::None)
            .await
            .unwrap_or_else(|e| panic!("delete {k}: {e}"));
    }
    let reads = under(SCHEDULING_READS.allowed);
    for k in &reads {
        seam.get(k).await.unwrap_or_else(|e| panic!("get {k}: {e}"));
    }
    for p in SCHEDULING_READS.allowed {
        let p = prefix(&format!("{p}/x"));
        seam.list(&p, None, 10).await.unwrap();
        seam.read_prefixes(std::slice::from_ref(&p)).await.unwrap();
        seam.watch_any(vec![p.clone()]).await.unwrap();
    }
    for path in NOT_READABLE {
        let k = key(path);
        let p = prefix(path);
        assert!(refused(seam.get(&k).await), "get {path}");
        assert!(refused(seam.list(&p, None, 10).await), "list {path}");
        assert!(
            refused(seam.read_prefixes(std::slice::from_ref(&p)).await),
            "read_prefixes {path}"
        );
        assert!(
            refused(seam.watch_any(vec![p.clone()]).await),
            "watch {path}"
        );
        assert!(refused(seam.local_get(&k).await), "local_get {path}");
        let cond = Transaction::new(
            vec![Condition::Absent { key: k.clone() }],
            vec![Operation::Put {
                key: placed("c"),
                value: b"1".to_vec(),
            }],
        );
        assert!(refused(seam.transact(cond).await), "condition {path}");
    }
    for path in NOT_READABLE.iter().chain(READ_ONLY) {
        let k = key(path);
        assert!(
            refused(seam.put(k.clone(), b"x".to_vec(), Precondition::None).await),
            "put {path}"
        );
        assert!(
            refused(seam.delete(k.clone(), Precondition::None).await),
            "delete {path}"
        );
        assert!(refused(seam.transact(put_txn(&k, b"x")).await), "op {path}");
        assert_eq!(store.get(&k).await.unwrap(), None, "{path} written");
    }
    assert_eq!(store.get(&placed("c")).await.unwrap(), None);
    for path in READ_ONLY {
        seam.get(&key(path)).await.unwrap();
        seam.list(&prefix(path), None, 10).await.unwrap();
    }
    // No local get at all, also of the serving program's one key.
    assert!(SCHEDULING_READS.but.is_empty());
    assert!(Caller::Scheduling.local_gets().is_empty());
    store.shutdown().await.unwrap();
}

/// The lists themselves, by whole segments: every key it writes it reads; no `keys/`.
#[test]
fn the_scheduling_lists_hold_no_key_record() {
    let reads = Caller::Scheduling.reads();
    let writes = Caller::Scheduling.writes();
    for w in SCHEDULING_WRITES.allowed {
        assert!(reads.holds_prefix(w), "{w}");
    }
    assert!(!reads.holds_prefix("keys") && !reads.holds_key("keys/volumes/x"));
    assert!(reads.holds_key("network/allocations/provider/p1"));
    assert!(writes.holds_key("network/allocations/provider/p1"));
    assert!(!reads.holds_key("platform/nodesx/n1"));
    assert!(!writes.holds_key("platform/providernetworks/p1"));
}

/// Spec test 2 (fails first): a serving handle, in either form, has no lead token, no barrier and
/// no pinned write: each is refused before the store is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_caller_has_no_lead_no_barrier_and_no_pinned_write() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    store.confirm_leader().await.unwrap();
    let lead = store.lead_token().unwrap();
    let (here, over) = two_forms(&store).await;
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    for seam in [&here, &over.seam] {
        let writes = store.op_counts().1;
        assert!(refused(seam.lead_token().await));
        assert!(refused(seam.barrier(fence).await));
        assert!(refused(
            seam.transact_in(&lead, fence, put_txn(&placed("s"), b"1"))
                .await
        ));
        assert_eq!(store.op_counts().1, writes, "nothing sent");
    }
    assert_eq!(store.get(&placed("s")).await.unwrap(), None);
    drop(over);
    store.shutdown().await.unwrap();
}

/// Spec test 3 (fails first): a pinned write of view 1, its apply stalled, is in flight when the
/// barrier of view 2 is asked: the barrier is not sent to the store (no write counted) and does
/// not answer before the write ended; once both answered, the write is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_waits_for_the_placements_of_an_older_view() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    seam.barrier(v1).await.unwrap();
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1500))
        .unwrap();
    let write = tokio::spawn({
        let seam = seam.clone();
        async move {
            seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
                .await
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while seam.fence_table().unwrap().in_flight() == 0 {
        assert!(Instant::now() < deadline, "the write never got in");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let writes = store.op_counts().1;
    let barrier = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(v2).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!write.is_finished(), "the stall held the write");
    assert!(!barrier.is_finished(), "the barrier answered first");
    assert_eq!(store.op_counts().1, writes, "the barrier was sent first");
    let rev = write.await.unwrap().unwrap();
    barrier.await.unwrap().unwrap();
    assert_eq!(
        store.get(&placed("a")).await.unwrap().unwrap().revision,
        rev
    );
    store.shutdown().await.unwrap();
}

/// Spec test 4 (fails first): once the barrier of view 2 was taken, a placement of view 1 is
/// refused and writes nothing, and so is a barrier of view 1 again; one of view 2 lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_of_an_older_view_is_refused_after_the_next_barrier() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    let lead = lead(&seam).await;
    seam.barrier(v1).await.unwrap();
    seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
        .await
        .unwrap();
    seam.barrier(v2).await.unwrap();
    let writes = store.op_counts().1;
    assert!(refused(
        seam.transact_in(&lead, v1, put_txn(&placed("b"), b"1"))
            .await
    ));
    assert!(refused(seam.barrier(v1).await));
    assert_eq!(store.op_counts().1, writes, "nothing sent");
    assert_eq!(store.get(&placed("b")).await.unwrap(), None);
    seam.transact_in(&lead, v2, put_txn(&placed("b"), b"2"))
        .await
        .unwrap();
    // A barrier of the same view again is taken.
    seam.barrier(v2).await.unwrap();
    store.shutdown().await.unwrap();
}

/// Spec test 4 (fails first): before any barrier no placement is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_before_any_barrier_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let lead = lead(&seam).await;
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    assert!(refused(
        seam.transact_in(&lead, fence, put_txn(&placed("a"), b"1"))
            .await
    ));
    assert_eq!(store.get(&placed("a")).await.unwrap(), None);
    store.shutdown().await.unwrap();
}

/// Spec test 5 (fails first): once run B took a barrier, run A's later barrier and its placement
/// are refused, whatever view number A names; B's placement lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_run_fences_the_old_one() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let lead = lead(&seam).await;
    let (a, b) = (Run::new(), Run::new());
    seam.barrier(Fence { run: a, view: 7 }).await.unwrap();
    seam.barrier(Fence { run: b, view: 1 }).await.unwrap();
    assert!(refused(seam.barrier(Fence { run: a, view: 8 }).await));
    assert!(refused(
        seam.transact_in(
            &lead,
            Fence { run: a, view: 7 },
            put_txn(&placed("a"), b"1")
        )
        .await
    ));
    assert_eq!(store.get(&placed("a")).await.unwrap(), None);
    seam.transact_in(
        &lead,
        Fence { run: b, view: 1 },
        put_txn(&placed("b"), b"1"),
    )
    .await
    .unwrap();
    store.shutdown().await.unwrap();
}

/// The stated limit: the last [`REMEMBERED_RUNS`] runs replaced are refused; a run replaced
/// before them is taken for a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fence_remembers_the_last_runs_it_replaced() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let runs: Vec<Run> = (0..=REMEMBERED_RUNS + 1).map(|_| Run::new()).collect();
    for r in &runs {
        seam.barrier(Fence { run: *r, view: 1 }).await.unwrap();
    }
    // `runs[0]` was replaced 17 runs ago: forgotten. `runs[1]` 16 ago: still refused.
    assert!(refused(
        seam.barrier(Fence {
            run: runs[1],
            view: 2
        })
        .await
    ));
    seam.barrier(Fence {
        run: runs[0],
        view: 2,
    })
    .await
    .unwrap();
    store.shutdown().await.unwrap();
}

/// Spec test 6: a barrier that waits longer than the store's write timeout for an older view's
/// write answers `Unavailable` and sends nothing; the older view stays refused, and the next
/// barrier of the same pair, once the write ended, is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path())
        .await
        .with_timeouts(Duration::from_secs(5), Duration::from_millis(300));
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    let lead = lead(&seam).await;
    seam.barrier(v1).await.unwrap();
    // A write of view 1 let in and not ended (held here: a store call ends within its own
    // timeout, so only a call held between the fence and the store can outlast the wait).
    let table = seam.fence_table().unwrap();
    let held = table.admit(v1).unwrap();
    let writes = store.op_counts().1;
    let asked = Instant::now();
    assert!(matches!(
        seam.barrier(v2).await,
        Err(StoreError::Unavailable)
    ));
    assert!(asked.elapsed() >= Duration::from_millis(300));
    assert_eq!(store.op_counts().1, writes, "no barrier sent");
    assert!(refused(
        seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
            .await
    ));
    drop(held);
    seam.barrier(v2).await.unwrap();
    seam.transact_in(&lead, v2, put_txn(&placed("a"), b"2"))
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

/// A fake answer to the question: true for the uids of `destroyed`, and counts its calls.
#[derive(Default)]
struct Answers {
    destroyed: Vec<Uuid>,
    asked: std::sync::atomic::AtomicUsize,
}

impl SchedulingQuestions for Answers {
    fn volume_key_destroyed(&self, volume: Uuid) -> QuestionFuture<'_> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let destroyed = self.destroyed.contains(&volume);
        Box::pin(async move { Ok(destroyed) })
    }
}

/// Spec test 7: the clones of one scheduling handle share its fence, also a clone given the
/// questions after it was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clones_of_the_scheduling_handle_share_one_fence() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let a = Seam::scheduling(store.clone());
    let b = a.clone();
    let c = a
        .clone()
        .with_scheduling_questions(Arc::new(Answers::default()));
    let lead = lead(&a).await;
    let run = Run::new();
    let v = |view| Fence { run, view };
    a.barrier(v(1)).await.unwrap();
    b.transact_in(&lead, v(1), put_txn(&placed("a"), b"1"))
        .await
        .unwrap();
    b.barrier(v(2)).await.unwrap();
    assert!(refused(
        a.transact_in(&lead, v(1), put_txn(&placed("b"), b"1"))
            .await
    ));
    c.barrier(v(3)).await.unwrap();
    assert!(refused(
        a.transact_in(&lead, v(2), put_txn(&placed("b"), b"1"))
            .await
    ));
    a.transact_in(&lead, v(3), put_txn(&placed("b"), b"1"))
        .await
        .unwrap();
    // Another handle has a table of its own (the stated limit: one per store per process).
    let other = Seam::scheduling(store.clone());
    assert!(refused(
        other
            .transact_in(&lead, v(3), put_txn(&placed("c"), b"1"))
            .await
    ));
    store.shutdown().await.unwrap();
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
        let id = i as u64 + 1;
        let s = Store::open(d.path(), id, config.clone(), net.factory(id))
            .await
            .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    let members: BTreeMap<_, _> = (1..=3)
        .map(|id| (id, torngat_store::Node::default()))
        .collect();
    stores[0].initialize(members).await.unwrap();
    stores
}

/// The replica that leads and has committed an entry of its lead.
async fn ready_leader(stores: &[Store]) -> Store {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for s in stores {
            if s.believes_leader()
                && s.put(key("compute/ready"), b"1".to_vec(), Precondition::None)
                    .await
                    .is_ok()
                && s.lead_token().is_ok()
            {
                return s.clone();
            }
        }
        assert!(Instant::now() < deadline, "no leader ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Spec test 8: the store's `a_write_pinned_to_a_lost_lead_is_refused_after_the_lead_is_won_again`
/// through the handle: the lead is handed away and back; a placement pinned to the old token is
/// refused `NotLeader` and writes nothing, also under the fence's current pair; pinned to the new
/// token it lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_write_through_the_handle_lands_in_its_lead_or_never() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs).await;
    let first = ready_leader(&stores).await;
    let seam = Seam::scheduling(first.clone());
    let old = seam.lead_token().await.unwrap();
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    first
        .transfer_leader(other.id(), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(ready_leader(&stores).await.id(), other.id());
    other
        .transfer_leader(first.id(), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(ready_leader(&stores).await.id(), first.id(), "won again");
    let new = seam.lead_token().await.unwrap();
    assert_ne!(new, old, "another lead");
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    seam.barrier(fence).await.unwrap();
    let e = seam
        .transact_in(&old, fence, put_txn(&placed("pinned"), b"old"))
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::NotLeader { .. }), "{e:?}");
    assert_eq!(first.get(&placed("pinned")).await.unwrap(), None);
    seam.transact_in(&new, fence, put_txn(&placed("pinned"), b"new"))
        .await
        .unwrap();
    let v = first.get(&placed("pinned")).await.unwrap().unwrap();
    assert_eq!(v.value, b"new".to_vec());
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// Spec test 9: in the first form, a watch opened before writes holds every change up to the
/// read index of a confirmation once `reached` returned: a drain gives them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_that_reached_an_index_holds_every_change_up_to_it() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let mut watch = seam
        .watch_any(vec![prefix("compute/orgs/acme/instances")])
        .await
        .unwrap();
    let mut written = Vec::new();
    for i in 0..20 {
        let k = placed(&format!("w{i}"));
        let rev = seam
            .put(k.clone(), b"1".to_vec(), Precondition::None)
            .await
            .unwrap();
        written.push((k, rev));
    }
    let index = seam.confirm_leader_index().await.unwrap();
    watch
        .reached(index, tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let mut seen = Vec::new();
    while let Some(group) = watch.try_next_group() {
        seen.extend(
            group
                .unwrap()
                .into_iter()
                .map(|e: Event| (e.key, e.revision)),
        );
    }
    assert_eq!(seen, written);
    store.shutdown().await.unwrap();
}

/// Until the client asks a progress mark (S2-5d-3), `reached` over the socket is refused rather
/// than answered as if the watch held what it may not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_over_the_socket_does_not_claim_its_progress_yet() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, over) = two_forms(&store).await;
    let mut watch = over
        .seam
        .watch_any(vec![prefix("compute/orgs")])
        .await
        .unwrap();
    let index = store.confirm_leader_index().await.unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    assert!(refused(watch.reached(index, by).await));
    drop(over);
    store.shutdown().await.unwrap();
}

/// Spec test 10 (fails first): the scheduling caller asks whether a volume's key was destroyed and
/// gets one bit back, the controller program's answer; without the answers given, and on a
/// serving handle in either form, the question is refused and nobody is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let gone = Uuid::new_v4();
    let answers = Arc::new(Answers {
        destroyed: vec![gone],
        ..Default::default()
    });
    let seam = Seam::scheduling(store.clone()).with_scheduling_questions(answers.clone());
    // The answer's type: a bool and nothing else.
    let destroyed: Result<bool, StoreError> = seam.volume_key_destroyed(gone).await;
    assert!(destroyed.unwrap());
    assert!(!seam.volume_key_destroyed(Uuid::new_v4()).await.unwrap());
    assert_eq!(answers.asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(refused(
        Seam::scheduling(store.clone())
            .volume_key_destroyed(gone)
            .await
    ));
    let (here, over) = two_forms(&store).await;
    for serving in [
        here.with_scheduling_questions(answers.clone()),
        over.seam.clone().with_scheduling_questions(answers.clone()),
    ] {
        assert!(refused(serving.volume_key_destroyed(gone).await));
    }
    assert_eq!(answers.asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    drop(over);
    store.shutdown().await.unwrap();
}

//! Tests of the scheduler's view and its loop (#157 PR B1, spec section 6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use futures::FutureExt;
use futures::future::BoxFuture;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::compute::Instance;
use torngat_store::testnet::TestNet;
use torngat_store::{Operation, Precondition, Store, StoreError, Transaction, default_config};

use super::super::{
    Lane, MAX_INSTANCES_PER_NODE, Outcome, ScheduleError, hooks, list_all, outcome, pass,
    read_nodes, schedule_once, store_outcome, tally,
};
use super::*;
use crate::node_index::tests::{caller, ikey, instance, logged, n, node_uid, okey, store};
use crate::{Controller, keys};

mod history;
mod parked;
mod starts;
mod suspension;

/// `ctl`'s store with the store's own bounds, for the test's own writes and reads: a test gives
/// the controller's handle short ones (300 ms, 1 s) only for the passes it stalls (#139: through
/// them, a setup write on a loaded machine failed `Unavailable`). Counts are shared with it.
fn plain(ctl: &Controller) -> Store {
    ctl.store
        .clone()
        .with_timeouts(torngat_store::READ_TIMEOUT, torngat_store::WRITE_TIMEOUT)
}

fn controller_of(store: Store) -> Controller {
    Controller::new(
        store,
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    )
}

async fn controller() -> (TempDir, Controller) {
    let (dir, store) = store().await;
    (dir, controller_of(store))
}

fn node_value(name: &str, uid: Uuid, mem_mib: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": uid, "generation": 1},
        "spec": {"roles": ["compute"]},
        "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": mem_mib << 20}]}},
    }))
    .unwrap()
}

/// Puts node `name` with `mem_mib` of memory, `compute`, active; heard now if `live`.
///
/// A node is live for `LIVENESS_TIMEOUT` (10 s of real time) after it was heard: a test whose
/// setup or stall can run past that on a loaded machine hears its nodes again just before the
/// passes that must place (#139: a setup of 80 writes took longer, and the pass found no live node
/// and placed nothing).
async fn put_node(ctl: &Controller, name: &str, mem_mib: u64, live: bool) -> u64 {
    let rev = plain(ctl)
        .put(
            keys::node(&n(name)).unwrap(),
            node_value(name, node_uid(name), mem_mib),
            Precondition::None,
        )
        .await
        .unwrap();
    if live {
        ctl.live.touch(&caller(name));
    }
    rev
}

async fn put_instance(ctl: &Controller, name: &str, value: Vec<u8>) -> u64 {
    plain(ctl)
        .put(ikey(name), value, Precondition::None)
        .await
        .unwrap()
}

/// The instance `name` as stored.
async fn get(ctl: &Controller, name: &str) -> Instance {
    let v = plain(ctl).get(&ikey(name)).await.unwrap().unwrap();
    serde_json::from_slice(&v.value).unwrap()
}

async fn on(ctl: &Controller, name: &str) -> Option<Name> {
    get(ctl, name).await.status.node
}

/// How many builds of the view there were for `why`.
async fn settles(ctl: &Controller, why: Why) -> u64 {
    ctl.sched.views.pass().await.settles.of(why)
}

/// A pass of the scheduler's loop, on the controlled clock `now`.
async fn loop_pass(ctl: &Controller, now: Instant) -> Result<usize, ScheduleError> {
    loop_pass_on(&ctl.sched, now).await
}

/// [`loop_pass`] of the scheduler `s`.
async fn loop_pass_on(s: &Sched, now: Instant) -> Result<usize, ScheduleError> {
    pass(s, None, Lane::Handed, MAX_INSTANCES_PER_NODE, &move || now).await
}

/// `ctl`'s scheduler (its run, view, placements in flight, state and liveness, all shared) on a
/// handle of its store with the store's own bounds. A test that gives the controller's handle
/// short bounds for the passes it stalls makes its other passes through this one: on a loaded
/// machine a barrier or a placement took more than 300 ms, and a pass that must place failed
/// `Unavailable` (#139). Its handle has no scheduling questions (the controller's has the volume
/// key question): only for tests whose instances have no volume.
fn unhurried(ctl: &Controller) -> Sched {
    Sched {
        seam: torngat_seam::Seam::scheduling(plain(ctl)),
        ..ctl.sched.clone()
    }
}

/// `ctl`'s scheduler, as [`unhurried`], whose writes are waited for 300 ms: for a pass that the store is
/// to leave without an answer.
fn hurried(ctl: &Controller) -> Sched {
    let store =
        (ctl.store.clone()).with_timeouts(Duration::from_secs(60), Duration::from_millis(300));
    Sched {
        seam: torngat_seam::Seam::scheduling(store),
        ..ctl.sched.clone()
    }
}

/// Waits until `f` holds, at most `limit`.
async fn until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let by = tokio::time::Instant::now() + limit;
    while !f() {
        if tokio::time::Instant::now() >= by {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// A seam that holds the first placement's write until `go`, telling `reached` when it holds it;
/// every later write goes through.
#[derive(Default)]
struct Gate {
    taken: AtomicBool,
    reached: Arc<tokio::sync::Notify>,
    go: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

impl hooks::Placement for Gate {
    fn before_write(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn place(&self, real: BoxFuture<'static, hooks::Answer>) -> BoxFuture<'static, hooks::Answer> {
        if self.taken.swap(true, SeqCst) {
            return real;
        }
        let (reached, go) = (self.reached.clone(), self.go.clone());
        Box::pin(async move {
            reached.notify_one();
            go.notified().await;
            real.await
        })
    }
}

/// A seam that answers each placement with the next of its answers, sending none of them.
#[derive(Default)]
struct Answers(std::sync::Mutex<Vec<hooks::Answer>>);

impl std::fmt::Debug for Answers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Answers")
    }
}

impl hooks::Placement for Answers {
    fn before_write(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn place(&self, real: BoxFuture<'static, hooks::Answer>) -> BoxFuture<'static, hooks::Answer> {
        match self.0.lock().unwrap().pop() {
            Some(answer) => Box::pin(async move { answer }),
            None => real,
        }
    }
}

/// The instances the view `number` holds as due.
fn held_due(ctl: &Controller, number: u64) -> Vec<torngat_store::Key> {
    let lead = ctl.store.lead_token().unwrap();
    let due = ctl.sched.views.due(number, &lead, usize::MAX).unwrap();
    due.into_iter().map(|(k, ..)| k).collect()
}

/// #157 PR B1 (spec case 1, 4.2): after a pass whose write answered `Unavailable` (the apply held
/// beyond the write's timeout), the next pass makes one barrier and one read, and places nothing
/// while its barrier is unanswered; the late write is then in its view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_write_rebuilds_the_view() {
    let (_dir, s) = store().await;
    let ctl = controller_of(s.with_timeouts(Duration::from_secs(60), torngat_store::WRITE_TIMEOUT));
    // The pass whose write goes unanswered, through 300 ms; the others have the store's bound
    // for writes and barriers, which on a loaded machine took longer (#139).
    // Its scheduling handle on that store (#144 S2-4b: the scheduler writes through it), sharing
    // the view, the placements in flight and, the same store, the fence.
    let short = {
        let store =
            (ctl.store.clone()).with_timeouts(Duration::from_secs(60), Duration::from_millis(300));
        let mut short = ctl.clone();
        short.sched.seam = torngat_seam::Seam::scheduling(store.clone());
        Controller { store, ..short }
    };
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    // Built, and nothing placed: n1 is not heard yet.
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
    assert!(ctl.sched.views.current().unwrap().2);
    ctl.live.touch(&caller("n1"));
    // 6 s: the second pass is checked still waiting after 1 s, with 5 s to spare.
    let held = tokio::time::Instant::now() + Duration::from_secs(6);
    ctl.store.stall_apply_until(held).unwrap();
    let r = schedule_once(short.sched(), None).await;
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::Unavailable))),
        "{r:?}"
    );
    assert!(!ctl.sched.views.current().unwrap().2, "not settled");
    // The placement is committed, not applied, before the next pass confirms: on a slow disk the
    // write's 300 ms ran out before its entry was even in the log, and the next pass's
    // confirmation, taken before that entry, needed nothing applied: it went on to its barrier
    // at once (#139: "nothing written", one write more).
    ctl.store
        .raft()
        .wait(Some(Duration::from_secs(4)))
        .metrics(
            |m| m.local_committed.map(|l| l.index) > m.last_applied.map(|l| l.index),
            "the placement committed, not applied",
        )
        .await
        .unwrap();
    let (reads, writes) = ctl.store.op_counts();
    let next = tokio::spawn({
        let ctl = ctl.clone();
        async move { schedule_once(ctl.sched(), None).await }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !next.is_finished(),
        "answered while the store applies nothing"
    );
    assert_eq!(ctl.store.op_counts(), (reads, writes), "nothing written");
    assert_eq!(next.await.unwrap().unwrap(), 0, "the late write landed");
    assert_eq!(
        ctl.store.op_counts(),
        (reads + 1, writes + 1),
        "one barrier, one read"
    );
    assert_eq!(settles(&ctl, Why::Unknown).await, 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.2, 4.3 step 6): an unknown answer keeps the room and unsettles the view,
/// so the next pass builds it again behind a barrier; a refusal gives the room back and leaves
/// the view settled, so the next pass writes only its placement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_room_is_kept_on_an_unknown_answer_and_given_back_on_a_refusal() {
    assert_eq!(
        outcome(&ScheduleError::Store(StoreError::Unavailable)),
        Outcome::Unknown
    );
    let refused = StoreError::ConditionFailed { failed: vec![] };
    assert_eq!(outcome(&refused.into()), Outcome::Refused);
    for (answer, unknown) in [
        (Err(StoreError::Unavailable.into()), true),
        (Ok(crate::node_refs::Placed::ObjectChanged), false),
    ] {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", 1024, true).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        ctl.sched
            .placing
            .set_hook(Arc::new(Answers(std::sync::Mutex::new(vec![answer]))));
        let r = schedule_once(ctl.sched(), None).await;
        assert_eq!(r.is_err(), unknown, "{r:?}");
        assert_eq!(ctl.sched.views.current().unwrap().2, !unknown, "settled");
        let writes = ctl.store.op_counts().1;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        let barrier = u64::from(unknown);
        assert_eq!(ctl.store.op_counts().1 - writes, 1 + barrier);
        ctl.store.shutdown().await.unwrap();
    }
}

/// A hook that, before the first placement's write, has another scheduling handle on the same
/// store take a barrier of the next view of the scheduler's own run: the fence then lets in no
/// placement of the view the pass decided from.
#[derive(Debug)]
struct NextView {
    sched: crate::Sched,
    store: Store,
    taken: AtomicBool,
}

impl hooks::Placement for NextView {
    fn before_write(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn place(&self, real: BoxFuture<'static, hooks::Answer>) -> BoxFuture<'static, hooks::Answer> {
        if self.taken.swap(true, SeqCst) {
            return real;
        }
        let (number, ..) = self.sched.views.current().unwrap();
        let fence = torngat_seam::Fence {
            run: self.sched.run,
            view: number + 1,
        };
        let other = torngat_seam::Seam::scheduling(self.store.clone());
        Box::pin(async move {
            other.barrier(fence).await.unwrap();
            real.await
        })
    }
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 5, 3.4; fails first): a placement the handle's fence refuses
/// (a barrier of a later view was taken between its decision and its write) is a refusal: its room
/// is given back and nothing lands; and, unlike any other refusal, it unsettles the view, so the
/// next pass builds a view again, counted for that reason, and places.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fenced_placement_gives_its_room_back_and_unsettles_the_view() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    ctl.sched.placing.set_hook(Arc::new(NextView {
        sched: ctl.sched.clone(),
        store: plain(&ctl),
        taken: AtomicBool::new(false),
    }));
    let r = schedule_once(ctl.sched(), None).await;
    let e = r.unwrap_err();
    assert!(
        matches!(e, ScheduleError::Store(StoreError::Refused(_))),
        "{e:?}"
    );
    assert_eq!(outcome(&e), Outcome::Refused, "its room given back");
    assert_eq!(on(&ctl, "a").await, None, "nothing landed");
    assert!(!ctl.sched.views.current().unwrap().2, "not settled");
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
    assert_eq!(settles(&ctl, Why::Refused).await, 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    ctl.store.shutdown().await.unwrap();
}

/// #144 S2-4b (spec-144-s2-4 4.4 test 6): the scheduler's barrier and its placements carry its run
/// and its view's number. After a pass that built its view and placed, and a second one that built
/// it again (so that the view before it is one the scheduler took a barrier of), the handle's
/// current pair is that run and that view: another handle on the store is let in with exactly
/// that pair, and refused with the view before it, the view after it or another run; and the
/// passes' placements landed, which the fence lets in only with their pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduler_s_barrier_and_placements_carry_its_run_and_view() {
    use torngat_seam::{Fence, Run, Seam};
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    let (first, ..) = ctl.sched.views.current().unwrap();
    // A second view, built behind a barrier of its own, places the next instance.
    ctl.sched.views.unsettle(first, Why::Behind);
    put_instance(&ctl, "b", instance("b", None, &[])).await;
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
    assert_eq!(on(&ctl, "b").await, Some(n("n1")));
    let (number, ..) = ctl.sched.views.current().unwrap();
    assert!(number > first, "{first} then {number}");
    let other = Seam::scheduling(plain(&ctl));
    other.confirm_leader().await.unwrap();
    let lead = other.lead_token().await.unwrap();
    let probe = |view, run| {
        let other = other.clone();
        async move {
            let txn = Transaction::new(
                vec![],
                vec![Operation::Put {
                    key: ikey("probe"),
                    value: b"{}".to_vec(),
                }],
            );
            other.transact_in(&lead, Fence { run, view }, txn).await
        }
    };
    let run = ctl.sched.run;
    assert!(matches!(
        probe(number - 1, run).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        probe(number + 1, run).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        probe(number, Run::new()).await,
        Err(StoreError::Refused(_))
    ));
    assert!(probe(number, run).await.is_ok());
    ctl.store.shutdown().await.unwrap();
}

/// Every kind of store error a placement's write can answer is a refusal or an unknown outcome
/// (spec 4.2: one function, every kind named).
#[test]
fn every_store_error_is_refused_or_unknown() {
    use Outcome::{Refused, Unknown};
    let cases = [
        (StoreError::ValueTooLarge, Refused),
        (StoreError::PreconditionFailed { current: None }, Refused),
        (StoreError::ConditionFailed { failed: vec![] }, Refused),
        (StoreError::InvalidTransaction(String::new()), Refused),
        (StoreError::TransactionTooLarge, Refused),
        (StoreError::NotLeader { leader: None }, Refused),
        (StoreError::Refused(String::new()), Refused),
        (StoreError::WatchLagged, Unknown),
        (StoreError::Closed, Unknown),
        (StoreError::Unavailable, Unknown),
        (StoreError::Raft(String::new()), Unknown),
        (StoreError::Io(std::io::Error::other("disk")), Unknown),
    ];
    for (e, want) in cases {
        assert_eq!(store_outcome(&e), want, "{e:?}");
    }
}

/// #157 PR B1 (spec 4.4, case 21; docs/SECURITY-NOTES.md, leader-only work): on a leader just
/// deposed (its store answers reads and writes, but refuses the confirmation), with a live node
/// and a pending instance, the scheduler's loop makes no barrier, no read and no placement; once
/// confirmed, it places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_placement_is_decided_only_by_the_confirmed_leader() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    // #157 PR B2: and an operation due, which the same loop completes.
    let op = Uuid::now_v7();
    put_instance(&ctl, "done", due("done", op)).await;
    ctl.store.refuse_confirmations(true);
    let before = ctl.store.op_counts();
    let task = tokio::spawn(super::super::run(
        ctl.sched.clone(),
        Duration::from_millis(20),
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        ctl.store.op_counts(),
        before,
        "no barrier, no read, no placement"
    );
    assert!(!completed(&ctl, "done", op).await, "no completion");
    assert!(ctl.sched.views.current().is_none(), "no view");
    assert_eq!(ctl.scheduler_state(), None);
    ctl.store.refuse_confirmations(false);
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    while on(&ctl, "a").await.is_none() {
        assert!(tokio::time::Instant::now() < by, "placed once confirmed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // #157 PR B2, round 2: and the operation completed once confirmed.
    while !completed(&ctl, "done", op).await {
        assert!(tokio::time::Instant::now() < by, "completed once confirmed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
    let _ = task.await;
    ctl.store.shutdown().await.unwrap();
}

/// Three voters on a slow election clock, so that only the test moves the lead.
async fn three() -> (Vec<TempDir>, Vec<Store>) {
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
        let id = i as u64 + 1;
        let s = Store::open(d.path(), id, config.clone(), net.factory(id))
            .await
            .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0]
        .initialize(
            (1..=3)
                .map(|id| (id, torngat_store::Node::default()))
                .collect(),
        )
        .await
        .unwrap();
    (dirs, stores)
}

/// The replica that leads and has committed an entry of its lead.
async fn ready(stores: &[Store]) -> Store {
    let by = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(s) = stores.iter().find(|s| s.believes_leader())
            && s.put(ikey("ready"), b"1".to_vec(), Precondition::None)
                .await
                .is_ok()
            && s.lead_token().is_ok()
        {
            return s.clone();
        }
        assert!(tokio::time::Instant::now() < by, "no leader ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Hands the lead from `from` to `to` and waits until `to` is ready.
async fn hand(stores: &[Store], from: &Store, to: u64) {
    from.transfer_leader(to, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(ready(stores).await.id(), to);
}

/// #157 PR B1 (owner's decision Q340 a; spec 4.4, case 19, 20): a pass is held between its
/// decision and its write; the lead goes away and comes back to the same controller; the write is
/// let go: it answers `NotLeader` and writes nothing, its room is given back, and the next pass
/// builds a new view (another lead) and places the instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_placement_decided_in_a_lost_lead_is_refused() {
    let (_dirs, stores) = three().await;
    let first = ready(&stores).await;
    let long = Duration::from_secs(60);
    let ctl = controller_of(first.clone().with_timeouts(long, long));
    put_node(&ctl, "n1", 64, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "the view built"
    );
    let gate = Arc::new(Gate::default());
    ctl.sched.placing.set_hook(gate.clone());
    ctl.live.touch(&caller("n1"));
    let held = tokio::spawn({
        let ctl = ctl.clone();
        async move { schedule_once(ctl.sched(), None).await }
    });
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("the placement is decided");
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    hand(&stores, &first, other.id()).await;
    hand(&stores, other, first.id()).await;
    gate.go.notify_one();
    let r = held.await.unwrap();
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert_eq!(on(&ctl, "a").await, None, "not written");
    assert!(
        ctl.sched.views.current().unwrap().2,
        "a refusal leaves it settled"
    );
    // Heard again: the hand-overs may have taken longer than its liveness lasts.
    ctl.live.touch(&caller("n1"));
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    assert_eq!(settles(&ctl, Why::First).await, 2, "a view per lead");
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// #157 PR B1 (spec 4.1, 4.4, case 7): a view is never used in another lead. While another
/// controller leads, this one's pass ends at its confirmation and drops its view; the other
/// places an instance on n1, which fills it; once the lead is back, this one builds a new view,
/// counts that instance, and places nothing more on n1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_is_never_used_in_another_lead() {
    let (_dirs, stores) = three().await;
    let first = ready(&stores).await;
    let a = controller_of(first.clone());
    put_node(&a, "n1", 64, false).await;
    assert_eq!(schedule_once(a.sched(), None).await.unwrap(), 0);
    let (old, ..) = a.sched.views.current().unwrap();
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    hand(&stores, &first, other.id()).await;
    let r = schedule_once(a.sched(), None).await;
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert!(a.sched.views.current().is_none(), "dropped with its lead");
    assert!(a.sched.views.feed_ended(old).await);
    let b = controller_of(other.clone());
    b.live.touch(&caller("n1"));
    put_instance(&b, "x", instance("x", None, &[])).await;
    assert_eq!(schedule_once(b.sched(), None).await.unwrap(), 1);
    hand(&stores, other, first.id()).await;
    a.live.touch(&caller("n1"));
    put_instance(&a, "y", instance("y", None, &[])).await;
    assert_eq!(
        schedule_once(a.sched(), None).await.unwrap(),
        0,
        "n1 is full"
    );
    assert_ne!(a.sched.views.current().unwrap().0, old, "a new view");
    assert_eq!(settles(&a, Why::First).await, 2);
    assert_eq!(on(&a, "y").await, None);
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// What the generator of [`the_view_equals_a_full_read`] holds: the instances and node records
/// it wrote (a node's id, or none for one that does not decode).
#[derive(Default)]
struct Model {
    instances: BTreeMap<String, ()>,
    nodes: BTreeMap<String, Option<Uuid>>,
    next: usize,
}

/// An instance value: on no node or on one (with its id, a stale id, or a name that is not
/// there), stopped or being deleted at times, or one that does not decode.
fn any_instance(r: &mut torngat_store::testnet::SplitMix64, name: &str, m: &Model) -> Vec<u8> {
    if r.below(12) == 0 {
        return b"{\"metadata\": 7".to_vec();
    }
    let mut v: Value = serde_json::from_slice(&instance(name, None, &[])).unwrap();
    // #157 PR B2: an operation pending on about half of them (due once it is finished), and
    // about half of those on a node running, chosen from the name's hash: the generator draws
    // nothing more, so the history is the one it was.
    let op = Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes());
    let hash = op.as_bytes()[0];
    if hash & 1 == 0 {
        v["status"]["pending_operation"] = json!(op);
    }
    v["spec"]["memory_mib"] = json!([64, 128, 512][r.below(3) as usize]);
    match r.below(5) {
        0 | 1 => {}
        2 => {
            let node = format!("n{}", r.below(4));
            let uid = m.nodes.get(&node).copied().flatten();
            v["status"]["node"] = json!(node);
            v["status"]["node_uid"] = json!(uid.unwrap_or_else(|| Uuid::from_u128(0xdead)));
            if hash & 2 == 0 {
                v["status"]["phase"] = json!("running");
            } else if hash & 4 == 0 {
                // #145: stopped there, parked or yet to be, chosen the same way.
                v["spec"]["power_state"] = json!("stopped");
                v["status"]["phase"] = json!("stopped");
                v["status"]["observed_generation"] = json!(9);
                v["status"]["parked"] = json!(hash & 8 == 0);
            }
        }
        3 => v["spec"]["power_state"] = json!("stopped"),
        _ => v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z"),
    }
    serde_json::to_vec(&v).unwrap()
}

/// One event of the history: its last revision.
async fn event(ctl: &Controller, r: &mut torngat_store::testnet::SplitMix64, m: &mut Model) -> u64 {
    let names: Vec<String> = m.instances.keys().cloned().collect();
    let some = |r: &mut torngat_store::testnet::SplitMix64| {
        (!names.is_empty()).then(|| names[r.below(names.len() as u64) as usize].clone())
    };
    let node = format!("n{}", r.below(4));
    let s = &ctl.store;
    match r.below(10) {
        0..=2 => {
            let name = format!("i{:03}", m.next);
            m.next += 1;
            m.instances.insert(name.clone(), ());
            put_instance(ctl, &name, any_instance(r, &name, m)).await
        }
        3 => match some(r) {
            Some(name) => {
                m.instances.remove(&name);
                s.delete(ikey(&name), Precondition::None).await.unwrap()
            }
            None => put_node(ctl, "n0", 1024, false).await,
        },
        4 => match some(r) {
            Some(name) => put_instance(ctl, &name, any_instance(r, &name, m)).await,
            None => put_node(ctl, "n0", 1024, false).await,
        },
        5 => {
            // A report, or the node joins again under a new id.
            let uid = if r.below(3) == 0 {
                Uuid::from_u128(u128::from(r.next_u64()))
            } else {
                m.nodes
                    .get(&node)
                    .copied()
                    .flatten()
                    .unwrap_or(node_uid(&node))
            };
            m.nodes.insert(node.clone(), Some(uid));
            let value = node_value(&node, uid, [1024, 2048][r.below(2) as usize]);
            s.put(keys::node(&n(&node)).unwrap(), value, Precondition::None)
                .await
                .unwrap()
        }
        6 if m.nodes.contains_key(&node) => {
            m.nodes.remove(&node);
            s.delete(keys::node(&n(&node)).unwrap(), Precondition::None)
                .await
                .unwrap()
        }
        7 => {
            m.nodes.insert(node.clone(), None);
            s.put(
                keys::node(&n(&node)).unwrap(),
                b"not a node".to_vec(),
                Precondition::None,
            )
            .await
            .unwrap()
        }
        _ => {
            // Two keys in one entry: a new instance and another one changed or a node.
            let name = format!("i{:03}", m.next);
            m.next += 1;
            m.instances.insert(name.clone(), ());
            let mut ops = vec![Operation::Put {
                key: ikey(&name),
                value: any_instance(r, &name, m),
            }];
            match some(r).filter(|x| *x != name) {
                Some(other) => ops.push(Operation::Put {
                    key: ikey(&other),
                    value: any_instance(r, &other, m),
                }),
                None => {
                    let uid = node_uid(&node);
                    m.nodes.insert(node.clone(), Some(uid));
                    ops.push(Operation::Put {
                        key: keys::node(&n(&node)).unwrap(),
                        value: node_value(&node, uid, 1024),
                    });
                }
            }
            s.transact(Transaction::new(vec![], ops)).await.unwrap()
        }
    }
}

/// Nodes as compared: name, id, revision and the whole record.
fn nodes_of(nodes: &[(Node, u64)]) -> Vec<(Name, Uuid, u64, Value)> {
    nodes
        .iter()
        .map(|(n, r)| {
            (
                n.metadata.name.clone(),
                n.metadata.uid,
                *r,
                serde_json::to_value(n).unwrap(),
            )
        })
        .collect()
}

/// #157 PR B1 (spec 4.1, 4.5): after every step of generated histories (creates, deletes,
/// placements, reports, node removal and a node joining again under its name, records that do not
/// decode, transactions of two keys), once the feed has reached the step's revision, the nodes and
/// the tally of the view equal those of a full read. The failure names its seed and step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_view_equals_a_full_read() {
    let seeds = std::env::var("TORNGAT_VIEW_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(8, |n| n.max(8));
    let mut compared = 0;
    let mut due_compared = 0;
    for seed in 0..seeds {
        let mut r = torngat_store::testnet::SplitMix64::new(seed);
        let (_dir, ctl) = controller().await;
        let mut m = Model::default();
        // Some state before the view is built.
        for _ in 0..10 {
            event(&ctl, &mut r, &mut m).await;
        }
        assert_eq!(
            schedule_once(ctl.sched(), None).await.unwrap(),
            0,
            "no node is live"
        );
        let (number, ..) = ctl.sched.views.current().unwrap();
        for step in 0..40 {
            let mut rev = 0;
            for _ in 0..=r.below(3) {
                rev = event(&ctl, &mut r, &mut m).await;
            }
            let by = tokio::time::Instant::now() + Duration::from_secs(10);
            assert!(
                ctl.sched.views.caught_up(number, rev, by).await,
                "seed {seed} step {step}: the feed reaches {rev}"
            );
            let full_nodes = read_nodes(ctl.sched()).await.unwrap();
            let rows = list_all(&ctl.store, &keys::all_instances().unwrap())
                .await
                .unwrap();
            // #157 PR B2: the operations due, as the view holds them and as a scan finds them.
            let due_keys =
                |d: Vec<(torngat_store::Key, u64, Arc<Instance>)>| -> Vec<(String, u64)> {
                    d.iter()
                        .map(|(k, r, _)| (k.as_str().to_owned(), *r))
                        .collect()
                };
            let scanned = due_keys(crate::ops::scan_due(rows.clone(), &Suspended::default()));
            let lead = ctl.store.lead_token().unwrap();
            let held = due_keys(ctl.sched.views.due(number, &lead, usize::MAX).unwrap());
            assert_eq!(held, scanned, "seed {seed} step {step}: due");
            due_compared += usize::from(!scanned.is_empty());
            let full = tally(&full_nodes, rows);
            let view_nodes = ctl.sched.views.nodes(number).unwrap();
            assert_eq!(
                nodes_of(&view_nodes),
                nodes_of(&full_nodes),
                "seed {seed} step {step}: nodes"
            );
            let (_, t) = ctl.sched.views.snapshot(number, Some(view_nodes)).unwrap();
            let at = format!("seed {seed} step {step}");
            assert_eq!(t.used, full.used, "{at}: memory used");
            assert_eq!(t.count, full.count, "{at}: instances counted");
            let keys = |t: &Tally| -> Vec<(String, u64)> {
                t.pending
                    .iter()
                    .map(|(k, r, _)| (k.as_str().to_owned(), *r))
                    .collect()
            };
            assert_eq!(keys(&t), keys(&full), "{at}: pending");
            compared += usize::from(!full.used.is_empty() && !full.pending.is_empty());
        }
        ctl.store.shutdown().await.unwrap();
    }
    assert!(
        compared >= 40,
        "{compared} steps with instances counted and pending"
    );
    assert!(
        due_compared >= 40,
        "{due_compared} steps with operations due"
    );
}

/// Writes more changes than a watch holds, so that one not drained lags.
async fn overflow(s: &Store) {
    let mut writes = tokio::task::JoinSet::new();
    let key = |i: usize| torngat_store::Key::new("ops", ["filler", &format!("f{i}")]).unwrap();
    for i in 0..torngat_store::sm::WATCH_BUFFER + 64 {
        if writes.len() >= 64 {
            writes.join_next().await.unwrap().unwrap();
        }
        let s = s.clone();
        writes.spawn(async move {
            s.put(key(i), b"1".to_vec(), Precondition::None)
                .await
                .unwrap();
        });
    }
    while let Some(w) = writes.join_next().await {
        w.unwrap();
    }
}

/// A seam that overflows the view's watch once, after it is opened and before the barrier.
#[derive(Default)]
struct LagOnce(std::sync::Mutex<Option<Store>>);

impl std::fmt::Debug for LagOnce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LagOnce")
    }
}

impl hooks::Placement for LagOnce {
    fn before_write(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn place(&self, real: BoxFuture<'static, hooks::Answer>) -> BoxFuture<'static, hooks::Answer> {
        real
    }

    fn subscribed(&self) -> BoxFuture<'static, ()> {
        let s = self.0.lock().unwrap().take();
        Box::pin(async move {
            if let Some(s) = s {
                overflow(&s).await;
            }
        })
    }
}

/// #157 PR B1 (spec 4.5, case 10): a watch that lagged before its feed started (more changes than
/// it holds) leaves its view unsettled; the next pass makes a barrier and a read, and counts
/// what the lagged feed missed: an instance put on n1 since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_that_lags_unsettles_its_view_and_nothing_is_placed_before_a_new_one() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 128, false).await;
    for name in ["a", "b"] {
        put_instance(&ctl, name, instance(name, None, &[])).await;
    }
    ctl.sched
        .placing
        .set_hook(Arc::new(LagOnce(std::sync::Mutex::new(Some(
            ctl.store.clone(),
        )))));
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "n1 not heard"
    );
    let views = ctl.sched.views.clone();
    assert!(
        until(Duration::from_secs(10), || views
            .current()
            .is_some_and(|(_, _, settled)| !settled))
        .await,
        "the lagged feed unsettles its view"
    );
    // Missed by the lagged feed: room for one instance left on n1.
    put_instance(&ctl, "c", instance("c", Some("n1"), &[])).await;
    ctl.live.touch(&caller("n1"));
    let (reads, writes) = ctl.store.op_counts();
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        1,
        "room for one"
    );
    let (r2, w2) = ctl.store.op_counts();
    assert_eq!(
        (r2 - reads, w2 - writes),
        (1, 2),
        "a read, a barrier, a placement"
    );
    assert_eq!(settles(&ctl, Why::Lagged).await, 1);
    let placed = [on(&ctl, "a").await, on(&ctl, "b").await];
    assert_eq!(placed.iter().filter(|p| p.is_some()).count(), 1);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.5): a feed changes only the view it was started for. A feed of an earlier
/// view, given a watch that lagged, ends without touching the view in place: still settled, at
/// its own index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_changes_only_the_view_it_was_started_for() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, false).await;
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
    let (first, ..) = ctl.sched.views.current().unwrap();
    let watch = ctl.store.watch_any(vec![keys::nodes().unwrap()]);
    overflow(&ctl.store).await;
    // A new view, the first one's number left behind.
    ctl.sched.views.unsettle(first, Why::Unknown);
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
    let (now, index, settled) = ctl.sched.views.current().unwrap();
    assert!(now != first && settled);
    // Asked for nothing, and never told its view is gone: only its watch ends it.
    let (_asking, asked) = tokio::sync::watch::channel((0, tokio::time::Instant::now()));
    let stale = tokio::spawn(feed(
        Arc::downgrade(&ctl.sched.views.0),
        first,
        watch.into(),
        asked,
    ));
    tokio::time::timeout(Duration::from_secs(5), stale)
        .await
        .expect("the stale feed ends")
        .unwrap();
    assert_eq!(ctl.sched.views.current().unwrap(), (now, index, true));
    // The view's own feed still applies.
    let rev = put_node(&ctl, "n2", 1024, false).await;
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    assert!(ctl.sched.views.caught_up(now, rev, by).await);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec case 12): a pass dropped with a write in flight leaves the view unsettled;
/// the write is left to end, and the next pass waits for it, builds a new view and counts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_pass_leaves_the_view_unsettled() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    for name in ["a", "b"] {
        put_instance(&ctl, name, instance(name, None, &[])).await;
    }
    let gate = Arc::new(Gate::default());
    ctl.sched.placing.set_hook(gate.clone());
    let pass = tokio::spawn({
        let ctl = ctl.clone();
        async move { schedule_once(ctl.sched(), None).await }
    });
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("a placement in flight");
    pass.abort();
    let _ = pass.await;
    let (number, _, settled) = ctl.sched.views.current().unwrap();
    assert!(!settled, "unsettled by the drop");
    let lead = ctl.store.lead_token().unwrap();
    assert_eq!(ctl.sched.views.settled(&lead), Err(Why::Dropped));
    gate.go.notify_one();
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "n1 is full"
    );
    assert_ne!(ctl.sched.views.current().unwrap().0, number);
    assert_eq!(settles(&ctl, Why::Dropped).await, 1);
    assert_eq!(
        [on(&ctl, "a").await, on(&ctl, "b").await]
            .iter()
            .filter(|p| p.is_some())
            .count(),
        1
    );
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec case 4, 4.7): a barrier that is not answered in time places nothing and
/// pauses the scheduler (`store_unanswered`, since the pass that found the view unsettled); once
/// a barrier is answered, it places again and the state is `placing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_that_fails_places_nothing() {
    let (_dir, s) = store().await;
    let ctl = controller_of(s.with_timeouts(Duration::from_secs(60), Duration::from_secs(2)));
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    // 6 s against a barrier timeout of 2 s: the first pass's barrier fails, and the next pass's
    // writes (its barrier, the placement), made once the store applies again, have room for slow
    // fsyncs under a loaded test run (300 ms had not, on CI).
    ctl.store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(6))
        .unwrap();
    let r = loop_pass(&ctl, t0).await;
    assert!(
        matches!(r, Err(ScheduleError::NotSettled(StoreError::Unavailable))),
        "{r:?}"
    );
    assert_eq!(
        ctl.scheduler_state(),
        Some(SchedulerState::Paused {
            reason: STORE_UNANSWERED,
            since: t0,
            tries: 1
        })
    );
    assert!(ctl.sched.views.current().is_none(), "no view");
    // The next pass waits for the store, then builds and places.
    assert_eq!(
        loop_pass(&ctl, t0 + Duration::from_secs(5)).await.unwrap(),
        1
    );
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    let memory = ctl.sched.views.pass().await;
    assert_eq!(
        (memory.settles.failed, memory.settles.of(Why::First)),
        (1, 1)
    );
    drop(memory);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec case 27, 4.3 step 3): a view whose feed ended, or that does not reach a
/// placement of its own (the pass's confirmation, which covers it) in time, is built again, and
/// counts that placement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_that_does_not_reach_an_own_placement_is_settled_again() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, false).await;
    for name in ["a", "b"] {
        put_instance(&ctl, name, instance(name, None, &[])).await;
    }
    // The view built, then its feed held: it never applies the placement of `a`.
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "n1 not heard"
    );
    ctl.sched.views.hold_feed(true);
    ctl.live.touch(&caller("n1"));
    let (number, ..) = ctl.sched.views.current().unwrap();
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
    let started = Instant::now();
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "n1 is full"
    );
    assert!(started.elapsed() >= torngat_store::READ_TIMEOUT);
    assert_eq!(settles(&ctl, Why::Behind).await, 1);
    let (number2, ..) = ctl.sched.views.current().unwrap();
    assert_ne!(number2, number);
    ctl.sched.views.hold_feed(false);
    // Its feed ends (as by a panic): the next pass builds again.
    ctl.sched.views.abort_feed().await;
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
    assert_eq!(settles(&ctl, Why::Ended).await, 1);
    assert_ne!(ctl.sched.views.current().unwrap().0, number2);
    let placed = [on(&ctl, "a").await, on(&ctl, "b").await];
    assert_eq!(placed.iter().filter(|p| p.is_some()).count(), 1);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.3, case 26): two passes never run at once on a controller: one waits while
/// another holds the pass, reading and writing nothing, and goes on once it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_passes_never_run_at_once_on_a_controller() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let held = ctl.sched.views.pass().await;
    let before = ctl.store.op_counts();
    let second = tokio::spawn({
        let ctl = ctl.clone();
        async move { schedule_once(ctl.sched(), None).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!second.is_finished());
    assert_eq!(ctl.store.op_counts(), before);
    drop(held);
    assert_eq!(second.await.unwrap().unwrap(), 1);
    ctl.store.shutdown().await.unwrap();
}

/// The project of [`instance`]'s instances.
fn project() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// Instance `name` with the volume `data`, ready on a pool of `node` and attached to it: placed
/// only on `node` (as in the removals' tests).
async fn put_instance_with_volume(ctl: &Controller, name: &str, node: &str) {
    let pool_uid = Uuid::now_v7();
    let pool = json!({
        "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": pool_uid, "generation": 1},
        "spec": {"node": node, "driver": "lvm", "source": "data"},
        "status": {"claimed": true, "ready": true, "node_uid": node_uid(node)},
    });
    ctl.store
        .put(
            keys::storage_pool(&n("p1")).unwrap(),
            serde_json::to_vec(&pool).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let uid = Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes());
    let volume = json!({
        "metadata": {"name": "data", "scope": project(), "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"volume_type": "fast", "size_gib": 1},
        "status": {"phase": "ready", "pool": {"name": "p1", "uid": pool_uid}, "attached_to": uid},
    });
    ctl.store
        .put(
            keys::volume(&project(), &n("data")).unwrap(),
            serde_json::to_vec(&volume).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let mut v: Value = serde_json::from_slice(&instance(name, None, &[])).unwrap();
    v["spec"]["disks"] = json!([{"volume": "data"}]);
    put_instance(ctl, name, serde_json::to_vec(&v).unwrap()).await;
}

/// A lead token of another replica (another store, of id 2).
async fn other_lead() -> (TempDir, Store, LeadToken) {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = Store::open(dir.path(), 2, default_config(), net.factory(2))
        .await
        .unwrap();
    net.register(2, s.raft().clone());
    s.initialize(BTreeMap::from([(2, torngat_store::Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(2, "leader")
        .await
        .unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = loop {
        if let Ok(t) = s.lead_token() {
            break t;
        }
        assert!(tokio::time::Instant::now() < by);
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    (dir, s, token)
}

/// #157 PR B1 (owner's decision Q342 a; spec 4.6, cases 22, 23): the `World` the round hands is
/// taken by one pass and used once; one handed again replaces the one not taken; one of another
/// lead is dropped, and the instance with disks waits for the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_world_is_used_by_one_pass_only_and_one_of_another_lead_is_dropped() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    let world = || async {
        crate::disks::World::read(&ctl.store)
            .await
            .unwrap()
            .unwrap()
    };
    // Read before the instance was made: it does not list it.
    let early = world().await;
    put_instance_with_volume(&ctl, "app", "n1").await;
    let lead = ctl.store.lead_token().unwrap();
    let (_odir, other, theirs) = other_lead().await;
    assert_ne!(theirs, lead);
    // Heard again after the setup (`put_node`): only the `World` decides here.
    ctl.live.touch(&caller("n1"));
    // Of another lead: dropped, and the instance waits.
    ctl.sched.views.hand_world(theirs, world().await);
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert!(ctl.sched.views.take_world(&theirs).is_none(), "dropped");
    assert_eq!(on(&ctl, "app").await, None);
    // Two handed: the second (which lists `app`) replaces the first (which does not, and with
    // which `app` would wait); taken by one pass.
    ctl.sched.views.hand_world(lead, early);
    ctl.sched.views.hand_world(lead, world().await);
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 1);
    assert!(ctl.sched.views.take_world(&lead).is_none(), "used once");
    assert_eq!(on(&ctl, "app").await, Some(n("n1")));
    other.shutdown().await.unwrap();
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.6, case 24): an instance with disks made after the `World` was read is not
/// in it: it waits, and nothing is written about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_with_disks_missing_from_the_world_waits_and_is_told_nothing() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    let world = crate::disks::World::read(&ctl.store)
        .await
        .unwrap()
        .unwrap();
    // With a boot disk not made yet: `needs` would answer that it has no volume.
    let mut v: Value = serde_json::from_slice(&instance("late", None, &[])).unwrap();
    v["spec"]["boot_disk"] = json!({"volume_type": "fast", "size_gib": 10});
    let rev = put_instance(&ctl, "late", serde_json::to_vec(&v).unwrap()).await;
    assert_eq!(schedule_once(ctl.sched(), Some(&world)).await.unwrap(), 0);
    let stored = ctl.store.get(&ikey("late")).await.unwrap().unwrap();
    assert_eq!(stored.revision, rev, "nothing written about it");
    assert_eq!(get(&ctl, "late").await.status.message, None);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.6, case 25): an instance with disks and one without, a node with room for
/// one, the scheduler and the rounds running: one is placed, never both (one decider).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_with_disks_and_one_without_never_overfill_a_node() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    put_instance_with_volume(&ctl, "app", "n1").await;
    put_instance(&ctl, "web", instance("web", None, &[])).await;
    let task = tokio::spawn(ctl.clone().run_scheduler(Duration::from_millis(50)));
    // The first may take a while on a busy machine; then 3 s more, in which the other must not
    // follow. The node is heard all along, so that it is only its room that refuses it.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut placed_at = None;
    while placed_at.is_none_or(|at: Instant| at.elapsed() < Duration::from_secs(3)) {
        assert!(Instant::now() < deadline, "nothing placed");
        ctl.live.touch(&caller("n1"));
        if on(&ctl, "app").await.is_some() || on(&ctl, "web").await.is_some() {
            placed_at.get_or_insert_with(Instant::now);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    task.abort();
    let _ = task.await;
    let placed = [on(&ctl, "app").await, on(&ctl, "web").await];
    assert_eq!(
        placed.iter().filter(|p| p.is_some()).count(),
        1,
        "{placed:?}"
    );
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec case 11): a burst stopped mid-way by a restart of the controller (its store
/// shut down and opened again, a new controller with no view): the first pass after it builds a
/// view behind a barrier, and in the end every instance is on one node and no node holds more
/// than its memory or its count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_placed_twice_or_over_a_nodes_room_across_a_kill_and_a_new_view() {
    const NODES: [(&str, u64); 3] = [("n1", 2048), ("n2", 4096), ("n3", 1024)];
    const MAX: usize = 40;
    const BURST: usize = 80;
    for seed in 0..4u64 {
        let mut r = torngat_store::testnet::SplitMix64::new(seed);
        let dir = TempDir::new().unwrap();
        let open = || async {
            let net = TestNet::default();
            let s = Store::open(dir.path(), 1, default_config(), net.factory(1))
                .await
                .unwrap();
            net.register(1, s.raft().clone());
            (net, s)
        };
        let (_net, s) = open().await;
        s.initialize(BTreeMap::from([(1, torngat_store::Node::default())]))
            .await
            .unwrap();
        let long = Duration::from_secs(60);
        let ctl = controller_of(
            ready(std::slice::from_ref(&s))
                .await
                .with_timeouts(long, long),
        );
        for (name, mem) in NODES {
            put_node(&ctl, name, mem, true).await;
        }
        for i in 0..BURST {
            let name = format!("i{i:03}");
            put_instance(&ctl, &name, instance(&name, None, &[])).await;
        }
        // Heard again after the burst's writes (`put_node`).
        for (name, _) in NODES {
            ctl.live.touch(&caller(name));
        }
        let writes = ctl.store.op_counts().1;
        let stop_after = 2 + r.below(40);
        let mut pass = tokio::spawn({
            let ctl = ctl.clone();
            async move { super::super::schedule_with(&ctl.sched, None, MAX).await }
        });
        let st = ctl.store.clone();
        until(Duration::from_secs(10), || {
            st.op_counts().1 >= writes + stop_after || pass.is_finished()
        })
        .await;
        let made = st.op_counts().1 - writes;
        assert!(
            made >= stop_after,
            "seed {seed}: {made} writes of {stop_after}, the pass's answer (none: running): {:?}",
            (&mut pass).now_or_never()
        );
        // The kill: the pass and the store stop with writes in flight.
        pass.abort();
        let _ = pass.await;
        ctl.store.shutdown().await.unwrap();
        drop(ctl);
        let (_net, s) = open().await;
        let ctl = controller_of(
            ready(std::slice::from_ref(&s))
                .await
                .with_timeouts(long, long),
        );
        for _ in 0..10 {
            for (name, _) in NODES {
                ctl.live.touch(&caller(name));
            }
            if super::super::schedule_with(&ctl.sched, None, MAX)
                .await
                .unwrap()
                == 0
            {
                break;
            }
        }
        assert_eq!(settles(&ctl, Why::First).await, 1, "seed {seed}");
        let mut on_node: HashMap<Uuid, (u64, usize)> = HashMap::new();
        for i in 0..BURST {
            let inst = get(&ctl, &format!("i{i:03}")).await;
            let uid = inst.status.node_uid.expect("an instance lost");
            let e = on_node.entry(uid).or_default();
            e.0 += inst.spec.memory_mib;
            e.1 += 1;
        }
        for (name, mem) in NODES {
            let (used, count) = on_node.get(&node_uid(name)).copied().unwrap_or_default();
            assert!(
                used <= mem && count <= MAX,
                "seed {seed}: {name}: {used} MiB, {count}"
            );
        }
        ctl.store.shutdown().await.unwrap();
    }
}

/// #157 PR B1 (spec 4.7): the paused state on the leader's clock. A build fails at t0: paused
/// since t0, one line; failed again within the minute: no line; a minute after the last line:
/// one more, with how long and how many tries; built again: one line, and the state is cleared.
/// A view built at the first try is never shown paused.
#[test]
fn a_scheduler_without_a_barrier_is_paused_and_says_so_each_minute() {
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);
    let mut p = Pause::default();
    p.unsettled(t0);
    assert_eq!(p.settled(at(1)), None, "built at the first try");
    p.unsettled(t0);
    let paused = |tries| SchedulerState::Paused {
        reason: STORE_UNANSWERED,
        since: t0,
        tries,
    };
    assert_eq!(
        p.failed(at(2)),
        (paused(1), Some(Line::Paused { tries: 1 }))
    );
    assert_eq!(p.failed(at(30)), (paused(2), None));
    assert_eq!(
        p.failed(at(61)),
        (paused(3), None),
        "a minute after its line"
    );
    let still = Line::Still {
        paused_for: Duration::from_secs(62),
        tries: 4,
    };
    assert_eq!(p.failed(at(62)), (paused(4), Some(still)));
    assert_eq!(p.failed(at(100)), (paused(5), None));
    let still = Line::Still {
        paused_for: Duration::from_secs(122),
        tries: 6,
    };
    assert_eq!(p.failed(at(122)), (paused(6), Some(still)));
    let resumed = Line::Resumed {
        paused_for: Duration::from_secs(130),
        tries: 6,
    };
    assert_eq!(p.settled(at(130)), Some(resumed));
    assert_eq!(p.settled(at(131)), None, "cleared");
}

/// #157 PR B1 (spec 4.7): once a barrier is answered, the scheduler places again: a pass on a
/// store whose apply is held fails and pauses (its confirmation, then its barrier, answer late);
/// the store back, the next pass builds the view, places, and the state is `placing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduler_places_again_once_a_barrier_is_answered() {
    let (_dir, s) = store().await;
    let short = Duration::from_millis(300);
    let ctl = controller_of(s.with_timeouts(short, short));
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    let until_ = tokio::time::Instant::now() + Duration::from_secs(3);
    ctl.store.stall_apply_until(until_).unwrap();
    let mut tries = 0;
    let mut at = t0;
    // A pass takes at most 600 ms here (a confirmation and a barrier of 300 ms each): the last
    // one starts a second before the store applies again.
    while tokio::time::Instant::now() + Duration::from_secs(1) < until_ {
        let r = loop_pass(&ctl, at).await;
        assert!(matches!(r, Err(ScheduleError::NotSettled(_))), "{r:?}");
        tries += 1;
        assert!(
            matches!(ctl.scheduler_state(), Some(SchedulerState::Paused { since, tries: t, .. }) if since == t0 && t == tries)
        );
        at += Duration::from_secs(10);
    }
    tokio::time::sleep_until(until_).await;
    assert!(tries >= 2, "{tries}");
    // The store applies again: within 10 s (its backlog, under a loaded test run), a pass
    // builds the view and places; until then each pass is still paused since t0. These passes
    // have the store's own bounds (`unhurried`), and the node is heard again (`put_node`).
    let steady = unhurried(&ctl);
    ctl.live.touch(&caller("n1"));
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match loop_pass_on(&steady, at).await {
            Ok(placed) => {
                assert_eq!(placed, 1);
                break;
            }
            Err(e) => {
                assert!(matches!(e, ScheduleError::NotSettled(_)), "{e:?}");
                assert!(
                    matches!(ctl.scheduler_state(), Some(SchedulerState::Paused { since, .. }) if since == t0)
                );
                assert!(tokio::time::Instant::now() < by, "never placed again");
            }
        }
    }
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.7): a pause belongs to its lead. Paused at t0, the lead lost and won
/// again, and a try failing at t2: paused since t2, its first try, with a `paused` line (not one
/// carried from the lost lead).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_of_a_lost_lead_is_not_carried_into_the_next() {
    let (_dir, s) = store().await;
    let ctl = controller_of(s.with_timeouts(Duration::from_secs(60), Duration::from_millis(300)));
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    let stall = |secs| {
        let until = tokio::time::Instant::now() + Duration::from_secs(secs);
        ctl.store.stall_apply_until(until).unwrap();
        until
    };
    let until = stall(2);
    let r = loop_pass(&ctl, t0).await;
    assert!(matches!(r, Err(ScheduleError::NotSettled(_))), "{r:?}");
    assert!(
        matches!(ctl.scheduler_state(), Some(SchedulerState::Paused { since, tries: 1, .. }) if since == t0)
    );
    tokio::time::sleep_until(until + Duration::from_millis(500)).await;
    // The lead lost: no state.
    ctl.store.refuse_confirmations(true);
    let r = loop_pass(&ctl, t0 + Duration::from_secs(50)).await;
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert_eq!(ctl.scheduler_state(), None);
    // Won again, and a try fails at t2.
    ctl.store.refuse_confirmations(false);
    let t2 = t0 + Duration::from_secs(100);
    stall(6);
    let r = loop_pass(&ctl, t2).await;
    assert!(matches!(r, Err(ScheduleError::NotSettled(_))), "{r:?}");
    assert_eq!(
        ctl.scheduler_state(),
        Some(SchedulerState::Paused {
            reason: STORE_UNANSWERED,
            since: t2,
            tries: 1
        })
    );
    let memory = ctl.sched.views.pass().await;
    assert_eq!(memory.pause.logged, Some(t2), "a `paused` line at t2");
    drop(memory);
    ctl.store.shutdown().await.unwrap();
}

/// Instance `name` of `mib` MiB, on `node` or pending.
fn sized(name: &str, node: Option<&str>, mib: u64) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&instance(name, node, &[])).unwrap();
    v["spec"]["memory_mib"] = json!(mib);
    serde_json::to_vec(&v).unwrap()
}

/// #157 PR B1 (review): a pass waits at the gate before it confirms, so its read index covers a
/// placement that landed while it waited. A placement call is held in flight (its permit taken);
/// a pass starts and waits at the gate; meanwhile the feed is held and an instance that fills n1
/// lands; the call ends. The pass's confirmation covers that write, so it waits for the feed and
/// places nothing on the full node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_confirms_only_after_the_placements_before_it_ended() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "b", sized("b", None, 1024)).await;
    assert_eq!(
        schedule_once(ctl.sched(), None).await.unwrap(),
        0,
        "n1 not heard"
    );
    ctl.live.touch(&caller("n1"));
    let permit = ctl.sched.placing.permit().await.unwrap();
    let pass = tokio::spawn({
        let ctl = ctl.clone();
        async move { schedule_once(ctl.sched(), None).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!pass.is_finished(), "waits at the gate");
    ctl.sched.views.hold_feed(true);
    put_instance(&ctl, "a", sized("a", Some("n1"), 1024)).await;
    drop(permit);
    tokio::time::sleep(Duration::from_secs(1)).await;
    ctl.sched.views.hold_feed(false);
    assert_eq!(pass.await.unwrap().unwrap(), 0, "n1 is full");
    assert_eq!(on(&ctl, "b").await, None);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B1 (spec 4.7): a controller that does not lead has no scheduler state, also one that
/// led and lost its lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_does_not_lead_has_no_scheduler_state() {
    let (_dir, ctl) = controller().await;
    assert_eq!(ctl.scheduler_state(), None, "before any pass");
    assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    ctl.store.refuse_confirmations(true);
    let r = schedule_once(ctl.sched(), None).await;
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert_eq!(ctl.scheduler_state(), None);
    assert!(ctl.sched.views.current().is_none());
    ctl.store.shutdown().await.unwrap();
}

/// The hold of the tests that turn it on: the product's.
const HOLD: Duration = crate::PLACEMENT_HOLD;

/// `ctl`'s scheduler waiting for its nodes since `since`.
fn waiting(since: Instant) -> Option<SchedulerState> {
    Some(SchedulerState::Paused {
        reason: WAITING_FOR_NODES,
        since,
        tries: 0,
    })
}

/// #157 PR B2, round 1 (L1): when the view a pass decides from is gone (replaced since by its
/// feed's end), the hold is decided by its time alone: it holds within the hold's limit and not
/// after it (the pass then places nothing from the gone view, and the next one, from a new view,
/// ends the hold), and nothing is said or marked from nodes it cannot count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gone_view_holds_only_within_the_hold() {
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let t0 = Instant::now();
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), waiting(t0), "n1 not heard");
    let gone = u64::MAX;
    let mut memory = ctl.sched.views.pass().await;
    let at = |t: Instant| move || t;
    let within = super::super::held(
        &ctl.sched,
        &mut memory,
        gone,
        &at(t0 + Duration::from_secs(1)),
    );
    assert_eq!(within, Some(t0), "within the hold");
    let after = super::super::held(&ctl.sched, &mut memory, gone, &at(t0 + HOLD));
    assert_eq!(after, None, "the hold ran out");
    assert!(
        !memory.lead.as_ref().unwrap().hold.is_over(),
        "not ended from a gone view"
    );
    drop(memory);
    ctl.store.shutdown().await.unwrap();
}

/// What the API shows of `ctl`'s scheduler: its state and reason.
fn shown(ctl: &Controller) -> Option<(torngat_api::node::SchedulerRunState, Option<String>)> {
    ctl.scheduler_status().get().map(|s| (s.state, s.reason))
}

/// #157 PR B2 (owner's decisions Q299 b, Q359 a; spec 4.7): with the hold on, a new lead places
/// nothing until every node that takes instances was heard in it, or for the hold at most. Case 1:
/// two such nodes, one heard: nothing placed, the state `paused` / `waiting_for_nodes` since the
/// lead began, also as the API shows it, no write and the `World` not taken; the second heard:
/// placed. Case 2: the second never heard: placed once the hold ran out (on the first). Case 3: no
/// such node: the hold is over at once. Case 4: a heartbeat older than the lead's start does not
/// count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_lead_places_nothing_until_its_nodes_are_heard() {
    use torngat_api::node::SchedulerRunState::{Paused, Placing};
    let s = |n| Duration::from_secs(n);
    // Cases 1 and 2.
    for heard in [true, false] {
        let (_dir, st) = store().await;
        let ctl = controller_of(st).with_placement_hold(HOLD);
        put_node(&ctl, "n1", 1024, false).await;
        put_node(&ctl, "n2", 1024, false).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let t0 = Instant::now();
        ctl.live.touch_at(node_uid("n1"), t0);
        let lead = ctl.store.lead_token().unwrap();
        let world = crate::disks::World::read(&ctl.store)
            .await
            .unwrap()
            .unwrap();
        ctl.sched.views.hand_world(lead, world);
        assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
        assert_eq!(ctl.scheduler_state(), waiting(t0));
        assert_eq!(shown(&ctl), Some((Paused, Some(WAITING_FOR_NODES.into()))));
        let writes = ctl.store.op_counts().1;
        assert_eq!(loop_pass(&ctl, t0 + s(19)).await.unwrap(), 0);
        assert_eq!(ctl.store.op_counts().1, writes, "nothing written");
        assert_eq!(on(&ctl, "a").await, None);
        assert_eq!(ctl.scheduler_state(), waiting(t0), "since the lead began");
        let at = if heard {
            ctl.live.touch_at(node_uid("n2"), t0 + s(1));
            t0 + s(2)
        } else {
            t0 + HOLD
        };
        // Its `World` was not used: still there for the pass that places.
        assert!(
            ctl.sched.views.take_world(&lead).is_some(),
            "the World not taken"
        );
        assert_eq!(loop_pass(&ctl, at).await.unwrap(), 1, "heard: {heard}");
        assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
        assert_eq!(shown(&ctl), Some((Placing, None)));
        ctl.store.shutdown().await.unwrap();
    }
    // Case 3: no node that takes instances.
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(HOLD);
    let t0 = Instant::now();
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    ctl.store.shutdown().await.unwrap();
    // Case 4: both nodes heard before the lead began, then again in it.
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_node(&ctl, "n2", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    for n in ["n1", "n2"] {
        ctl.live.touch_at(node_uid(n), t0 - s(1));
    }
    assert_eq!(
        loop_pass(&ctl, t0).await.unwrap(),
        0,
        "heard before the lead"
    );
    assert_eq!(ctl.scheduler_state(), waiting(t0));
    for n in ["n1", "n2"] {
        ctl.live.touch_at(node_uid(n), t0 + s(1));
    }
    assert_eq!(loop_pass(&ctl, t0 + s(1)).await.unwrap(), 1);
    ctl.store.shutdown().await.unwrap();
}

/// #144 S2-4c (spec-144-s2-4 5.1, owner's decision Q311 a; fails first: the hold counted from the
/// lead's first confirmation alone): a liveness source that opens again after the lead began (one
/// fed from another program that started again) has heard nothing before its new opening, so the
/// hold counts from it. The lead begins at 0 with n1 not heard; n1 is heard at 1 s and the source
/// opens again at 2 s: n1 is not heard since, so nothing is placed (before, n1 counted as heard and
/// the hold ended), until the hold has run from the opening.
async fn the_hold_counts_from_the_liveness_source_s_opening_over(over: crate::Over) {
    let s = |n| Duration::from_secs(n);
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    // 2 s back, so that no heartbeat of the test is ahead of the real clock (the liveness stream
    // refuses one).
    let t0 = Instant::now() - s(2);
    let source = crate::TestSource::new(over, &ctl.live, Some(t0)).await;
    ctl.sched.live = source.heard();
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), waiting(t0), "n1 not heard");
    source.touch_at(node_uid("n1"), t0 + s(1)).await;
    source.set(Some(t0 + s(2))).await;
    assert_eq!(loop_pass(&ctl, t0 + s(3)).await.unwrap(), 0);
    assert_eq!(
        ctl.scheduler_state(),
        waiting(t0 + s(2)),
        "since the opening"
    );
    assert_eq!(loop_pass(&ctl, t0 + s(2) + HOLD - s(1)).await.unwrap(), 0);
    assert_eq!(on(&ctl, "a").await, None);
    assert_eq!(loop_pass(&ctl, t0 + s(2) + HOLD).await.unwrap(), 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    ctl.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_counts_from_the_liveness_source_s_opening() {
    the_hold_counts_from_the_liveness_source_s_opening_over(crate::Over::Table).await;
}

/// The same over the liveness stream (#144 S2-8a, spec-144-s2-8 S2-8a: the tests of a
/// source opened by the test pass a second time over the streamed source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_counts_from_the_liveness_source_s_opening_over_the_stream() {
    the_hold_counts_from_the_liveness_source_s_opening_over(crate::Over::Stream).await;
}

/// #144 S2-8a (spec-144-s2-8 S10, the S2-4c review's case; fails first: the hold kept the opening
/// it saw at the lead's first confirmation and moved only to one seen later, so an opening read at
/// that confirmation and later than the leader's clock was never counted): the source opened at
/// 5 s while the lead is first confirmed at 0 (a source that opened again between the two reads,
/// or one fed from another program). n1 heard at 2 s, before the opening, is not heard since it:
/// nothing is placed, and the hold counts from the opening.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_counts_from_an_opening_later_than_the_lead_s_first_confirmation() {
    let s = |n| Duration::from_secs(n);
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    let source = crate::OpenedAt::new(&ctl.live, Some(t0 + s(5)));
    ctl.sched.live = source.clone();
    ctl.live.touch_at(node_uid("n1"), t0 + s(2));
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0, "n1 not heard since");
    assert_eq!(
        ctl.scheduler_state(),
        waiting(t0 + s(5)),
        "since the opening"
    );
    assert_eq!(on(&ctl, "a").await, None);
    ctl.live.touch_at(node_uid("n1"), t0 + s(6));
    assert_eq!(loop_pass(&ctl, t0 + s(6)).await.unwrap(), 1);
    ctl.store.shutdown().await.unwrap();
}

/// The liveness source of a test that opens again, with only `after` heard, when it was asked
/// `asks` times whether a node is live.
#[derive(Debug)]
struct OpensAgain {
    asks: std::sync::atomic::AtomicUsize,
    before: Arc<crate::OpenedAt>,
    after: Arc<crate::OpenedAt>,
}

impl OpensAgain {
    fn now(&self) -> &crate::OpenedAt {
        if self.asks.load(SeqCst) == 0 {
            &self.after
        } else {
            &self.before
        }
    }
}

impl crate::Heard for OpensAgain {
    fn is_live(&self, node: Uuid) -> bool {
        let live = self.now().is_live(node);
        let _ = self
            .asks
            .fetch_update(SeqCst, SeqCst, |n| Some(n.saturating_sub(1)));
        live
    }
    fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.now().last_heard(node)
    }
    fn since(&self) -> Option<Instant> {
        self.now().since()
    }
}

/// #144 S2-8c (review round 1; fails first: 397 of 400 on n1): the liveness source opens again
/// under a pass, with one of four nodes heard since. The pass places nothing more, the hold starts
/// again, and once the others are heard the rest is spread over the four.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_ends_when_the_liveness_source_opens_again_under_it() {
    const PENDING: usize = 400;
    let s = |n| Duration::from_secs(n);
    let nodes = ["n1", "n2", "n3", "n4"];
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    for name in nodes {
        put_node(&ctl, name, 1 << 20, false).await;
    }
    let names: Vec<String> = (0..PENDING).map(|i| format!("i{i}")).collect();
    for name in &names {
        put_instance(&ctl, name, instance(name, None, &[])).await;
    }
    let (first, second) = (crate::Liveness::default(), crate::Liveness::default());
    let t0 = Instant::now();
    for name in nodes {
        first.touch_at(node_uid(name), t0);
    }
    second.touch_at(node_uid("n1"), t0 + s(1));
    let after = crate::OpenedAt::new(&second, Some(t0 + s(1)));
    ctl.sched.live = Arc::new(OpensAgain {
        // Under the fourth decision, whose first question the old table still answered.
        asks: 4.into(),
        before: crate::OpenedAt::new(&first, Some(t0)),
        after,
    });
    let spread = || async {
        let mut on_node = BTreeMap::new();
        for name in &names {
            if let Some(node) = on(&ctl, name).await {
                *on_node.entry(node.to_string()).or_insert(0) += 1;
            }
        }
        on_node
    };
    assert_eq!(
        loop_pass(&ctl, t0).await.unwrap(),
        3,
        "{:?}",
        spread().await
    );
    assert_eq!(loop_pass(&ctl, t0 + s(2)).await.unwrap(), 0);
    assert_eq!(
        ctl.scheduler_state(),
        waiting(t0 + s(1)),
        "since the opening"
    );
    // Ahead of the real clock, so that no node stops being live during a slow pass (#139).
    let later = Instant::now() + s(10);
    for name in nodes {
        second.touch_at(node_uid(name), later);
    }
    assert_eq!(loop_pass(&ctl, later).await.unwrap(), PENDING - 3);
    let spread = spread().await;
    assert!(
        spread.len() == 4 && spread.values().all(|n| *n == PENDING / 4),
        "{spread:?}"
    );
    ctl.store.shutdown().await.unwrap();
}

/// #144 S2-4c (spec-144-s2-4 5.1 and 7, "the liveness source broke"): while the liveness source
/// cannot tell since when it listens, the hold holds, past its time too, and the reachability
/// pass writes nothing; once it answers again, the hold counts from its new opening (a node heard
/// before it is not heard) and the pass's minute too.
async fn a_liveness_source_that_cannot_tell_holds_placements_and_writes_no_offline_over(
    over: crate::Over,
) {
    let s = |n| Duration::from_secs(n);
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    // 62 s back, so that no heartbeat of the test is ahead of the real clock (the liveness stream
    // refuses one).
    let t0 = Instant::now() - s(62);
    ctl.live.touch_at(node_uid("n1"), t0);
    let source = crate::TestSource::new(over, &ctl.live, None).await;
    ctl.sched.live = source.heard();
    // Placements: held, within the hold and past it.
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), waiting(t0));
    assert_eq!(loop_pass(&ctl, t0 + HOLD + s(30)).await.unwrap(), 0);
    assert_eq!(on(&ctl, "a").await, None);
    // Answering again at 60 s: n1's heartbeat at 0 is before it; heard again, it is placed.
    source.set(Some(t0 + s(60))).await;
    assert_eq!(loop_pass(&ctl, t0 + s(61)).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), waiting(t0 + s(60)));
    source.touch_at(node_uid("n1"), t0 + s(61)).await;
    assert_eq!(loop_pass(&ctl, t0 + s(62)).await.unwrap(), 1);
    // Reachability, through the scheduling round's ticks: n1 is silent from now on.
    let key = keys::node(&n("n1")).unwrap();
    let reachability = || async {
        let v = plain(&ctl).get(&key).await.unwrap().unwrap();
        let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
        node.status.reachability
    };
    source.set(None).await;
    let clock = std::sync::Mutex::new(t0);
    let now = || *clock.lock().unwrap();
    let mut rounds = crate::sched::Rounds::default();
    for secs in [100, 200] {
        *clock.lock().unwrap() = t0 + s(secs);
        crate::sched::tick(&ctl.sched, &mut rounds, &now).await;
        assert_eq!(reachability().await, None, "{secs} s: nothing written");
    }
    // It can tell again, since 200 s: a minute later, n1 is offline.
    source.set(Some(t0 + s(200))).await;
    for (secs, offline) in [(205, false), (260, true)] {
        *clock.lock().unwrap() = t0 + s(secs);
        crate::sched::tick(&ctl.sched, &mut rounds, &now).await;
        let state = reachability().await.map(|r| r.state);
        let want = offline.then_some(torngat_api::node::ReachabilityState::Offline);
        assert_eq!(state, want, "{secs} s");
    }
    ctl.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_liveness_source_that_cannot_tell_holds_placements_and_writes_no_offline() {
    a_liveness_source_that_cannot_tell_holds_placements_and_writes_no_offline_over(
        crate::Over::Table,
    )
    .await;
}

/// The same over the liveness stream (#144 S2-8a, spec-144-s2-8 S2-8a: the tests of a
/// source opened by the test pass a second time over the streamed source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_liveness_source_that_cannot_tell_holds_placements_and_writes_no_offline_over_the_stream()
{
    a_liveness_source_that_cannot_tell_holds_placements_and_writes_no_offline_over(
        crate::Over::Stream,
    )
    .await;
}

/// #144 S2-4c, round 1 (F4): a hold that holds because the liveness source cannot tell warns
/// once when the source stops telling and says once when it tells again, not at every pass.
async fn the_hold_warns_once_when_the_source_cannot_tell_over(over: crate::Over) {
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let t0 = Instant::now();
    let source = crate::TestSource::new(over, &ctl.live, Some(t0)).await;
    ctl.sched.live = source.heard();
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    let mut memory = ctl.sched.views.pass().await;
    let at = move || t0;
    let mut look = || {
        logged(|| {
            super::super::held(&ctl.sched, &mut memory, u64::MAX, &at);
        })
    };
    let warning = "cannot tell since when it listens";
    let again = "tells again since when it listens";
    assert!(!look().contains(warning), "it tells");
    source.set(None).await;
    let first = look();
    assert!(first.contains("WARN") && first.contains(warning), "{first}");
    assert!(!look().contains(warning), "once, not at every pass");
    source.set(Some(t0 + Duration::from_secs(1))).await;
    let back = look();
    assert!(back.contains(again) && !back.contains(warning), "{back}");
    assert!(!look().contains(again), "once");
    drop(memory);
    ctl.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_warns_once_when_the_source_cannot_tell() {
    the_hold_warns_once_when_the_source_cannot_tell_over(crate::Over::Table).await;
}

/// The same over the liveness stream (#144 S2-8a, spec-144-s2-8 S2-8a: the tests of a
/// source opened by the test pass a second time over the streamed source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_warns_once_when_the_source_cannot_tell_over_the_stream() {
    the_hold_warns_once_when_the_source_cannot_tell_over(crate::Over::Stream).await;
}

/// #571 AS-3 (fails first: since the lead began, however long the scheduler had placed since): a
/// scheduler whose liveness source stops telling after its hold ended says so itself, since the pass
/// that found it so, and keeps that beginning; it is not one that does not run.
async fn a_blind_scheduler_says_since_when_it_waits_over(over: crate::Over) {
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let s = Duration::from_secs;
    let t0 = Instant::now();
    let source = crate::TestSource::new(over, &ctl.live, Some(t0)).await;
    ctl.sched.live = source.heard();
    assert_eq!(loop_pass(&ctl, t0).await.unwrap(), 0);
    source.touch_at(node_uid("n1"), t0 + s(1)).await;
    assert_eq!(loop_pass(&ctl, t0 + s(2)).await.unwrap(), 0);
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    source.set(None).await;
    for later in [40, 41, 100] {
        assert_eq!(loop_pass(&ctl, t0 + s(later)).await.unwrap(), 0);
        assert_eq!(ctl.scheduler_state(), waiting(t0 + s(40)), "{later} s");
    }
    let told = ctl.scheduler_status().get().unwrap();
    assert_eq!(told.reason.as_deref(), Some("waiting_for_nodes"));
    ctl.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blind_scheduler_says_since_when_it_waits() {
    a_blind_scheduler_says_since_when_it_waits_over(crate::Over::Table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blind_scheduler_says_since_when_it_waits_over_the_stream() {
    a_blind_scheduler_says_since_when_it_waits_over(crate::Over::Stream).await;
}

/// #157 PR B2: once the hold of a lead is over it stays over: a node that takes instances and is
/// not heard (added after the hold ended) holds nothing in the same lead, and neither does a pass
/// whose confirmation failed between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_is_not_started_again_in_the_same_lead() {
    let (_dir, s) = store().await;
    let ctl = controller_of(s.with_timeouts(Duration::from_secs(60), Duration::from_millis(300)))
        .with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    ctl.live.touch_at(node_uid("n1"), t0);
    // Only the stalled pass has the 300 ms bound (`unhurried`).
    let steady = unhurried(&ctl);
    assert_eq!(
        loop_pass_on(&steady, t0).await.unwrap(),
        1,
        "every node heard"
    );
    put_node(&ctl, "n2", 1024, false).await;
    put_instance(&ctl, "b", instance("b", None, &[])).await;
    assert_eq!(
        loop_pass_on(&steady, t0 + Duration::from_secs(1))
            .await
            .unwrap(),
        1
    );
    assert_eq!(on(&ctl, "b").await, Some(n("n1")));
    // A pass that fails at its view (the store stalled), then one that builds it again.
    put_instance(&ctl, "c", instance("c", None, &[])).await;
    ctl.store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .unwrap();
    ctl.sched
        .views
        .unsettle(ctl.sched.views.current().unwrap().0, Why::Unknown);
    let r = loop_pass(&ctl, t0 + Duration::from_secs(2)).await;
    assert!(matches!(r, Err(ScheduleError::NotSettled(_))), "{r:?}");
    tokio::time::sleep(Duration::from_secs(2)).await;
    // n1 heard again (`put_node`); n2 is still never heard, so a new hold would hold.
    ctl.live.touch(&caller("n1"));
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    while on(&ctl, "c").await.is_none() {
        assert!(
            tokio::time::Instant::now() < by,
            "placed without a new hold"
        );
        let _ = loop_pass_on(&steady, t0 + Duration::from_secs(3)).await;
    }
    assert_eq!(ctl.scheduler_state(), Some(SchedulerState::Placing));
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2: a new lead of the same controller holds again: the lead handed away and back, a
/// node heard only in the first lead holds the next one's placements until it is heard again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_lead_holds_again() {
    let (_dirs, stores) = three().await;
    let first = ready(&stores).await;
    let ctl = controller_of(first.clone()).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    ctl.live.touch_at(node_uid("n1"), t0);
    assert_eq!(
        loop_pass(&ctl, t0).await.unwrap(),
        1,
        "heard in the first lead"
    );
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    hand(&stores, &first, other.id()).await;
    hand(&stores, other, first.id()).await;
    put_instance(&ctl, "b", instance("b", None, &[])).await;
    let t1 = Instant::now();
    assert_eq!(loop_pass(&ctl, t1).await.unwrap(), 0, "a new lead holds");
    assert_eq!(ctl.scheduler_state(), waiting(t1));
    ctl.live.touch_at(node_uid("n1"), t1);
    assert_eq!(loop_pass(&ctl, t1).await.unwrap(), 1);
    assert_eq!(on(&ctl, "b").await, Some(n("n1")));
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// Puts node `name`, never heard, with `spec`, `phase` and the compute report `compute`.
async fn put_node_as(ctl: &Controller, name: &str, spec: Value, phase: &str, compute: Value) {
    let node = json!({
        "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": node_uid(name), "generation": 1},
        "spec": spec,
        "status": {"phase": phase, "compute": compute, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 30}]}},
    });
    ctl.store
        .put(
            keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// #157 PR B2 (owner's decision Q362 b): the hold waits only for the `active` nodes that take
/// instances by their record: not for one closed by an administrator, one whose compute side is
/// not ready, one without `compute`, nor one that is not `active`. A node that takes instances
/// and is not heard holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_waits_only_for_nodes_that_take_instances() {
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let active = json!({"state": "active"});
    let compute = json!({"roles": ["compute"]});
    put_node_as(
        &ctl,
        "closed",
        json!({"roles": ["compute"], "placement": "ineligible"}),
        "active",
        active.clone(),
    )
    .await;
    put_node_as(
        &ctl,
        "held",
        compute.clone(),
        "active",
        json!({"state": "held"}),
    )
    .await;
    put_node_as(
        &ctl,
        "storage",
        json!({"roles": ["storage"]}),
        "active",
        Value::Null,
    )
    .await;
    put_node_as(&ctl, "joining", compute.clone(), "joining", active.clone()).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let t0 = Instant::now();
    ctl.live.touch_at(node_uid("n1"), t0);
    assert_eq!(
        loop_pass(&ctl, t0).await.unwrap(),
        1,
        "none of them waited for"
    );
    // A second controller of the same store, a node that takes instances not heard: it holds.
    put_node_as(&ctl, "n2", compute, "active", active).await;
    let mut other = controller_of(ctl.store.clone()).with_placement_hold(HOLD);
    // Its table was made after t0: a source opened at t0, as a controller's table is opened
    // before its first lead (#144 S2-8a: a later opening restarts the hold).
    other.sched.live = crate::OpenedAt::new(&other.live, Some(t0));
    other.live.touch_at(node_uid("n1"), t0);
    put_instance(&ctl, "b", instance("b", None, &[])).await;
    assert_eq!(loop_pass(&other, t0).await.unwrap(), 0);
    assert_eq!(other.scheduler_state(), waiting(t0));
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2 (Q299 b): the hold is 20 s, the agent's longest backoff between ordinary
/// connection attempts, after which every node that is up has come back to a new leader.
#[test]
fn the_hold_is_twenty_seconds_the_agents_longest_wait() {
    assert_eq!(crate::PLACEMENT_HOLD, Duration::from_secs(20));
    assert_eq!(
        crate::PLACEMENT_HOLD,
        torngat_agent::backoff::Policy::AGENT.max
    );
}

/// Instance `name` running on a node the view does not have (so counted on none), its create's
/// operation `op` pending: due.
fn due(name: &str, op: Uuid) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&instance(name, Some("elsewhere"), &[])).unwrap();
    v["status"]["pending_operation"] = json!(op);
    serde_json::to_vec(&v).unwrap()
}

/// Whether instance `name`'s operation `op` is done and its link cleared.
async fn completed(ctl: &Controller, name: &str, op: Uuid) -> bool {
    let link = get(ctl, name).await.status.pending_operation;
    let record = plain(ctl).get(&okey(op)).await.unwrap();
    let done = record.is_some_and(|v| {
        serde_json::from_slice::<torngat_api::operation::Operation>(&v.value)
            .unwrap()
            .done
    });
    link.is_none() && done
}

/// #157 PR B2 (Q357 b): the pass completes the due operations in flight, through a window of
/// their own: with the store's apply held, more than one completion is written before the first
/// is answered; once it applies, every one is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operations_are_completed_in_flight() {
    let (_dir, s) = store().await;
    let long = Duration::from_secs(60);
    let ctl = controller_of(s.with_timeouts(long, long));
    assert_eq!(
        loop_pass(&ctl, Instant::now()).await.unwrap(),
        0,
        "the view"
    );
    let ops: Vec<(String, Uuid)> = (0..16).map(|i| (format!("d{i}"), Uuid::now_v7())).collect();
    for (name, op) in &ops {
        put_instance(&ctl, name, due(name, *op)).await;
    }
    let writes = ctl.store.op_counts().1;
    let until_ = tokio::time::Instant::now() + Duration::from_secs(3);
    ctl.store.stall_apply_until(until_).unwrap();
    let pass = tokio::spawn({
        let ctl = ctl.clone();
        async move { loop_pass(&ctl, Instant::now()).await }
    });
    let st = ctl.store.clone();
    assert!(
        until(Duration::from_secs(2), || st.op_counts().1 >= writes + 2).await,
        "{} written while none is answered",
        st.op_counts().1 - writes
    );
    assert!(tokio::time::Instant::now() < until_, "still held");
    assert!(!pass.is_finished());
    assert_eq!(pass.await.unwrap().unwrap(), 0);
    for (name, op) in &ops {
        assert!(completed(&ctl, name, *op).await, "{name}");
    }
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2 (Q357 b): a backlog of due operations larger than a pass takes never holds a
/// placement: the first pass places the pending instance and completes as many as its cap, the
/// next the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_does_not_starve_placement() {
    use crate::ops::COMPLETE_CAP;
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    let backlog = COMPLETE_CAP + 10;
    for i in 0..backlog {
        let name = format!("d{i:03}");
        put_instance(&ctl, &name, due(&name, Uuid::now_v7())).await;
    }
    put_instance(&ctl, "p", instance("p", None, &[])).await;
    // Heard again, as its agent's heartbeats keep it: the backlog's writes can outlast
    // `LIVENESS_TIMEOUT` on a loaded disk, and a node not heard for that long takes nothing (#139).
    ctl.live.touch(&caller("n1"));
    let pass = |ctl: Controller| async move {
        super::super::pass_counted(
            &ctl.sched,
            None,
            Lane::Handed,
            MAX_INSTANCES_PER_NODE,
            &Instant::now,
        )
        .await
        .unwrap()
    };
    let first = pass(ctl.clone()).await;
    assert_eq!((first.placed, first.completed), (1, COMPLETE_CAP));
    assert_eq!(on(&ctl, "p").await, Some(n("n1")));
    let second = pass(ctl.clone()).await;
    assert_eq!((second.placed, second.completed), (0, 10));
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2, round 1 (M1): once a completion of a pass gets a store error or an unknown
/// answer, the pass starts no other: with the store's apply held and a pass's whole cap due, the
/// pass ends within about one wave of the window (one timeout), not one timeout per wave; once
/// the store applies again, every operation is completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_starts_no_completion_after_the_store_failed_one() {
    use crate::ops::COMPLETE_CAP;
    let (_dir, s) = store().await;
    let timeout = Duration::from_secs(1);
    let ctl = controller_of(s.with_timeouts(timeout, timeout));
    assert_eq!(
        loop_pass_on(&unhurried(&ctl), Instant::now())
            .await
            .unwrap(),
        0,
        "the view"
    );
    let ops: Vec<(String, Uuid)> = (0..COMPLETE_CAP)
        .map(|i| (format!("d{i:03}"), Uuid::now_v7()))
        .collect();
    for (name, op) in &ops {
        put_instance(&ctl, name, due(name, *op)).await;
    }
    let stalled = tokio::time::Instant::now() + Duration::from_secs(10);
    ctl.store.stall_apply_until(stalled).unwrap();
    let start = tokio::time::Instant::now();
    let pass = loop_pass(&ctl, Instant::now()).await;
    let took = start.elapsed();
    assert!(tokio::time::Instant::now() < stalled, "still held");
    assert!(
        took < timeout * 5 / 2,
        "the pass took {took:?} (with {} waves of a window, at least one timeout each)",
        COMPLETE_CAP / crate::ops::COMPLETE_WINDOW
    );
    assert_eq!(pass.unwrap(), 0);
    tokio::time::sleep_until(stalled).await;
    let mut left = ops.len();
    for _ in 0..10 {
        let _ = loop_pass(&ctl, Instant::now()).await;
        left = 0;
        for (name, op) in &ops {
            left += usize::from(!completed(&ctl, name, *op).await);
        }
        if left == 0 {
            break;
        }
    }
    assert_eq!(left, 0, "not completed once the store applies again");
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2, round 2 (F1): a completion that fails on its own record (an operation record that
/// does not parse fails the same way at every pass) does not stop the others: with it first in
/// key order among more than a window of due operations, every other one is completed in that
/// pass, and the corrupt record is left as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_operation_record_does_not_stop_the_other_completions() {
    use crate::ops::COMPLETE_WINDOW;
    let (_dir, ctl) = controller().await;
    let ops: Vec<(String, Uuid)> = (0..COMPLETE_WINDOW + 36)
        .map(|i| (format!("d{i:03}"), Uuid::now_v7()))
        .collect();
    for (name, op) in &ops {
        put_instance(&ctl, name, due(name, *op)).await;
    }
    let corrupt = okey(ops[0].1);
    ctl.store
        .put(corrupt.clone(), b"{\"id\": 7".to_vec(), Precondition::None)
        .await
        .unwrap();
    let passed = super::super::pass_counted(
        &ctl.sched,
        None,
        Lane::Handed,
        MAX_INSTANCES_PER_NODE,
        &Instant::now,
    )
    .await
    .unwrap();
    assert_eq!(
        passed.completed,
        ops.len() - 1,
        "every other one, in that pass"
    );
    for (name, op) in &ops[1..] {
        assert!(completed(&ctl, name, *op).await, "{name}");
    }
    let kept = ctl.store.get(&corrupt).await.unwrap().unwrap();
    assert_eq!(kept.value, b"{\"id\": 7".to_vec(), "left as it was");
    assert!(
        get(&ctl, &ops[0].0)
            .await
            .status
            .pending_operation
            .is_some()
    );
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2: a pass with nothing due reads no instance and no operation (no scan): it completes
/// from its view; with one due, it reads that operation and writes one transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_with_nothing_due_reads_no_instance_and_no_operation() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    put_instance(&ctl, "a", instance("a", Some("n1"), &[])).await;
    // Its operation pending and not finished: placed, not running yet.
    let mut v: Value = serde_json::from_slice(&instance("b", Some("n1"), &[])).unwrap();
    v["status"]["phase"] = json!("scheduled");
    v["status"]["pending_operation"] = json!(Uuid::now_v7());
    put_instance(&ctl, "b", serde_json::to_vec(&v).unwrap()).await;
    assert_eq!(
        loop_pass(&ctl, Instant::now()).await.unwrap(),
        0,
        "the view"
    );
    let before = ctl.store.op_counts();
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(ctl.store.op_counts(), before, "no read, no write");
    let op = Uuid::now_v7();
    put_instance(&ctl, "c", due("c", op)).await;
    let (reads, writes) = ctl.store.op_counts();
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    let (r2, w2) = ctl.store.op_counts();
    assert_eq!(
        (r2 - reads, w2 - writes),
        (1, 1),
        "its operation read, one write"
    );
    assert!(completed(&ctl, "c", op).await);
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2 (spec section 10): the due list comes only from a view that is settled and of the
/// caller's lead; none from one of another lead or one no longer settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_completed_from_a_view_that_is_not_settled_or_of_another_lead() {
    let (_dir, ctl) = controller().await;
    let op = Uuid::now_v7();
    put_instance(&ctl, "c", due("c", op)).await;
    ctl.store.confirm_leader().await.unwrap();
    let lead = ctl.store.lead_token().unwrap();
    let number = build(&ctl.sched, &lead).await.unwrap();
    let keys = |d: Option<Vec<(torngat_store::Key, u64, Arc<Instance>)>>| {
        d.map(|d| d.into_iter().map(|(k, ..)| k).collect::<Vec<_>>())
    };
    assert_eq!(
        keys(ctl.sched.views.due(number, &lead, 8)),
        Some(vec![ikey("c")])
    );
    assert_eq!(
        keys(ctl.sched.views.due(number, &lead, 0)),
        Some(vec![]),
        "its cap"
    );
    let (_odir, other, theirs) = other_lead().await;
    assert_eq!(
        keys(ctl.sched.views.due(number, &theirs, 8)),
        None,
        "another lead"
    );
    ctl.sched.views.unsettle(number, Why::Unknown);
    assert_eq!(
        keys(ctl.sched.views.due(number, &lead, 8)),
        None,
        "not settled"
    );
    assert!(!completed(&ctl, "c", op).await);
    other.shutdown().await.unwrap();
    ctl.store.shutdown().await.unwrap();
}

/// #157 PR B2: a completion whose write answers `Unavailable` (the apply held beyond the write's
/// timeout) leaves the view settled: it takes no room, and its conditions make a second try
/// harmless. It lands once the store applies, and the next pass builds no view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_answer_to_a_completion_does_not_unsettle_the_view() {
    let (_dir, s) = store().await;
    let ctl = controller_of(s.with_timeouts(Duration::from_secs(60), Duration::from_millis(300)));
    // Only the pass whose write is held has to meet the short limit.
    let steady = unhurried(&ctl);
    assert_eq!(
        loop_pass_on(&steady, Instant::now()).await.unwrap(),
        0,
        "the view"
    );
    let op = Uuid::now_v7();
    put_instance(&ctl, "c", due("c", op)).await;
    let writes = ctl.store.op_counts().1;
    let held = tokio::time::Instant::now() + Duration::from_secs(2);
    ctl.store.stall_apply_until(held).unwrap();
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(ctl.store.op_counts().1 - writes, 1, "its write was sent");
    assert!(ctl.sched.views.current().unwrap().2, "still settled");
    tokio::time::sleep_until(held).await;
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    while !completed(&ctl, "c", op).await {
        assert!(tokio::time::Instant::now() < by, "the late write landed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(loop_pass_on(&steady, Instant::now()).await.unwrap(), 0);
    assert_eq!(settles(&ctl, Why::First).await, 1, "no view built again");
    assert_eq!(settles(&ctl, Why::Unknown).await, 0);
    ctl.store.shutdown().await.unwrap();
}

/// [`logged`] has its own thread's line, and that one alone, when another thread, without a
/// subscriber, reached the line first (#139).
#[test]
fn a_line_another_thread_reached_first_is_captured() {
    let log = || super::super::log_passes(&PassCounts::default(), Duration::from_secs(60));
    let text = logged(|| {
        std::thread::spawn(log).join().unwrap();
        log();
    });
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("window_s=60"), "{text}");
}

/// #144 S2-4b, promised fix (fails first: a pause for a refused fence said "the store answers no
/// barrier or read in time"): the line a pause logs says what its reason means. A refused fence
/// names the refusal and not a slow store; a store that does not answer keeps its words.
#[test]
fn a_pause_line_says_what_its_reason_means() {
    let settles = Settles::default();
    let paused = |reason| logged(|| super::super::log(Line::Paused { tries: 1 }, reason, &settles));
    let fence = paused(FENCE_REFUSED);
    assert!(fence.contains("fence_refused"), "{fence}");
    assert!(
        fence.contains("refused a call of the view's confirmation or build"),
        "{fence}"
    );
    assert!(
        !fence.contains("answers no barrier or read in time"),
        "{fence}"
    );
    let store = paused(STORE_UNANSWERED);
    assert!(
        store.contains("the store answers no barrier or read in time"),
        "{store}"
    );
}

/// #157: the passes' counts reach the log as one line, at most one a minute and only when
/// something moved, with the counts and durations and nothing else, and the time they cover as
/// it was (not the minute).
#[test]
fn the_passes_counts_are_logged_once_a_minute_with_their_fields_only() {
    let t0 = Instant::now();
    let every = Duration::from_secs(60);
    let mut memory = Memory::default();
    assert!(memory.take_counts(t0, every).is_none(), "the window begins");
    memory.counts.passes = 3;
    memory.counts.placed = 2;
    memory.counts.node_changed = 1;
    memory.counts.max_pending = 7;
    memory.counts.decide = Duration::from_millis(40);
    assert!(memory.take_counts(t0 + every / 2, every).is_none());
    let late = Duration::from_millis(1500);
    let (counts, window) = memory.take_counts(t0 + every + late, every).unwrap();
    assert_eq!(window, every + late);
    assert_eq!(memory.counts, PassCounts::default());
    // Nothing moved since: no line, however late.
    assert!(memory.take_counts(t0 + every * 3, every).is_none());
    memory.counts.passes = 1;
    assert!(memory.take_counts(t0 + every + every / 2, every).is_none());
    let (_, window) = memory.take_counts(t0 + every * 3, every).unwrap();
    assert_eq!(window, every * 2 - late, "from the last line");
    let text = logged(|| super::super::log_passes(&counts, every + late));
    for field in [
        "INFO",
        "window_s=61.5",
        "passes=3",
        "placed=2",
        "node_changed=1",
        "retried_placed=0",
        "retry_refused=0",
        "instance_changed=0",
        "unknown=0",
        "left_in_flight=0",
        "completed=0",
        "max_pending=7",
        "longest_pass_ms=0",
        "gate_ms=0",
        "confirm_ms=0",
        "catch_up_ms=0",
        "copy_ms=0",
        "decide_ms=40",
    ] {
        assert!(text.contains(field), "{field} in {text}");
    }
    // Only those fields and the message.
    assert_eq!(text.matches('=').count(), 17, "{text}");
}

/// #157: a lead lost or begun ends the counts' window: what moved is given with the time it
/// covers, and the next window begins then, with nothing in it.
#[test]
fn a_new_lead_starts_its_own_counts_and_window() {
    let t0 = Instant::now();
    let every = Duration::from_secs(60);
    let mut memory = Memory::default();
    assert!(memory.restart_counts(t0).is_none(), "nothing moved");
    memory.counts.placed = 5;
    let (counts, window) = memory.restart_counts(t0 + Duration::from_secs(7)).unwrap();
    assert_eq!((counts.placed, window), (5, Duration::from_secs(7)));
    assert_eq!(memory.counts, PassCounts::default());
    memory.counts.placed = 1;
    // A minute from the restart, not from the first window.
    assert!(memory.take_counts(t0 + every, every).is_none());
    let (counts, window) = memory
        .take_counts(t0 + Duration::from_secs(7) + every, every)
        .unwrap();
    assert_eq!((counts.placed, window), (1, every));
}

/// #157 PR B2 (spec 4.7): the paused reason is in the state and in the log lines, for both
/// reasons: `store_unanswered` (a build that failed) and `waiting_for_nodes` (the hold after a
/// new lead), whose lines give counts only.
#[test]
fn the_paused_reason_is_in_the_state_and_the_log_line() {
    let t0 = Instant::now();
    let mut p = Pause::default();
    let (state, line) = p.failed(t0);
    assert!(matches!(state, SchedulerState::Paused { reason, .. } if reason == "store_unanswered"));
    let text = logged(|| super::super::log(line.unwrap(), STORE_UNANSWERED, &Settles::default()));
    assert!(text.contains(r#"reason="store_unanswered""#), "{text}");
    let text = logged(|| {
        super::super::log(
            Line::Resumed {
                paused_for: Duration::from_secs(3),
                tries: 2,
            },
            STORE_UNANSWERED,
            &Settles::default(),
        )
    });
    assert!(text.contains(r#"reason="store_unanswered""#), "{text}");
    assert_eq!(WAITING_FOR_NODES, "waiting_for_nodes");
    for line in [
        HoldLine::Waits { nodes: 3 },
        HoldLine::Over {
            unheard: 0,
            waited: Duration::from_secs(4),
        },
        HoldLine::Over {
            unheard: 2,
            waited: HOLD,
        },
    ] {
        let text = logged(|| super::super::log_hold(line, HOLD));
        assert!(text.contains(r#"reason="waiting_for_nodes""#), "{text}");
    }
    // The hold's own lines: once when it starts, once when it ends.
    let lead = || Hold::new(t0);
    let mut l = lead();
    assert_eq!(
        l.holds(t0, 2, HOLD),
        (true, Some(HoldLine::Waits { nodes: 2 }))
    );
    assert_eq!(l.holds(t0 + Duration::from_secs(1), 1, HOLD), (true, None));
    let ended = HoldLine::Over {
        unheard: 1,
        waited: HOLD,
    };
    assert_eq!(l.holds(t0 + HOLD, 1, HOLD), (false, Some(ended)));
    assert_eq!(l.holds(t0 + HOLD, 1, HOLD), (false, None), "over");
    // Over at its first look: nothing to say.
    assert_eq!(lead().holds(t0, 0, HOLD), (false, None));
}

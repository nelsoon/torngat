//! The scheduling caller's handle (#144 S2-4a, spec-144-s2-4 revision 3, 3.6): its lists, its
//! three calls of its own (the lead, the barrier and the write pinned to the lead), the fence
//! behind the last two (owner's decision Q402 a), the one question it may ask (Q459 a), and a
//! watch's progress in the first form. Since S2-5d-3 the tests of spec 3.6 1, 3 to 8 and 10 run
//! in both forms of the handle (`Form`), the second over the scheduling caller's socket (2
//! already ran in both).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_api::node::MemberKind;
use torngat_api::{Name, Scope};
use torngat_members::cleared::How;
use torngat_members::leader::{Answer, Read, ReadIndexed};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::testnet::TestNet;
use torngat_store::{
    Condition, Event, Key, Operation, Precondition, ReadSet, SetRead, Store, StoreError,
    Transaction, default_config,
};
use uuid::Uuid;

use super::{key, n, open, prefix, refused, two_forms};
use crate::{
    AdminKeys, BackupFuture, BackupOperations, Caller, Certificate, Challenge, EndWait, Fence,
    FileKeyJoin, FirstCertificates, KeyFuture, OpError, OpFuture, Operations,
    PlatformKeyOperations, ProviderAt, ProviderSecretOperations, QuestionFuture, REMEMBERED_RUNS,
    Run, SCHEDULING_READS, SCHEDULING_WRITES, SchedulingQuestions, Seam, Secret, TpmAnswer,
    TpmJoin, VolumeKeyAnswer,
};

/// The form of the scheduling handle a test of S2-4a runs on: each runs in both (S2-5d-3, spec
/// test 9: the same test on a connected handle, no assertion edited).
#[derive(Debug, Clone, Copy)]
enum Form {
    Here,
    There,
}

/// A scheduling handle of a test's form (its methods, through `Deref`), the handle of the first
/// form behind it, whose fence's table a test reads, and, over the socket, its server.
struct Scheduling {
    seam: Seam,
    here: Seam,
    _over: Option<crate::testing::OverSocket>,
}

impl std::ops::Deref for Scheduling {
    type Target = Seam;
    fn deref(&self) -> &Seam {
        &self.seam
    }
}

impl Scheduling {
    /// The fence's table, the first form's: the server's handle's over the socket.
    fn fence_table(&self) -> Option<&crate::fence::Table> {
        self.here.fence_table()
    }
}

impl Form {
    /// A scheduling handle on `store` in this form, given no answers.
    async fn scheduling(self, store: &Store) -> Scheduling {
        self.given(store, None).await
    }

    /// A scheduling handle on `store` in this form, its first form given `questions`.
    async fn given(
        self,
        store: &Store,
        questions: Option<Arc<dyn SchedulingQuestions>>,
    ) -> Scheduling {
        let mut here = Seam::scheduling(store.clone());
        if let Some(q) = questions {
            here = here.with_scheduling_questions(q);
        }
        let over = match self {
            Form::Here => None,
            Form::There => Some(
                crate::testing::over_socket(
                    here.clone(),
                    Arc::new(crate::testing::LeaderReads(store.clone())),
                    Arc::new(|_| None),
                    torngat_store::ClusterUid::from_bytes([7; 16]),
                    "the CA's certificate".into(),
                )
                .await,
            ),
        };
        Scheduling {
            seam: over
                .as_ref()
                .map_or_else(|| here.clone(), |o| o.seam.clone()),
            here,
            _over: over,
        }
    }
}

/// One key under each prefix of `list`; for `*`, a segment.
pub(super) fn under(list: &[&str]) -> Vec<Key> {
    let one = |p: &&str| key(&format!("{}/x", p.replace('*', "any")));
    list.iter().map(one).collect()
}

pub(super) fn put_txn(k: &Key, v: &[u8]) -> Transaction {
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
    the_scheduling_caller_reads_and_writes_only_its_lists_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_reads_and_writes_only_its_lists_over_the_socket() {
    the_scheduling_caller_reads_and_writes_only_its_lists_in(Form::There).await;
}

async fn the_scheduling_caller_reads_and_writes_only_its_lists_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
    assert_eq!(seam.caller(), Caller::Scheduling);
    for k in under(SCHEDULING_WRITES.allowed) {
        // A node's record is on the list, and under a rule of its own (#571, `node_record.rs`): written
        // again as it is, on its revision, and neither made nor removed.
        if k.as_str().starts_with("platform/nodes/") {
            let record = serde_json::json!({
                "metadata": {"name": "x", "scope": Scope::Platform, "uid": Uuid::from_u128(1)},
                "spec": {"roles": []},
                "status": {"phase": "active"},
            });
            let record: torngat_api::node::Node = serde_json::from_value(record).unwrap();
            let record = serde_json::to_vec(&record).unwrap();
            let made = seam.put(k.clone(), record.clone(), Precondition::None);
            assert!(refused(made.await), "make {k}");
            let on = store.put(k.clone(), record.clone(), Precondition::None);
            let on = on.await.unwrap();
            let on = seam.put(k.clone(), record.clone(), Precondition::Revision(on));
            let revision = on.await.unwrap_or_else(|e| panic!("put {k}: {e}"));
            let on = Condition::Revision {
                key: k.clone(),
                revision,
            };
            let put = Operation::Put {
                key: k.clone(),
                value: record,
            };
            seam.transact(Transaction::new(vec![on], vec![put]))
                .await
                .unwrap_or_else(|e| panic!("transact {k}: {e}"));
            assert!(refused(seam.delete(k.clone(), Precondition::None).await));
            store.delete(k.clone(), Precondition::None).await.unwrap();
            continue;
        }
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

/// A write pinned to the lead is under the rule of a node's record too (#571; `node_record.rs`): of a
/// node it writes whether the leader hears it, on the record's revision, and no role; it makes and
/// removes none. Nothing of a refused one is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_write_of_a_node_is_only_of_its_reachability() {
    let at = || key("platform/nodes/n1");
    let node = |roles: &[&str], reachability: serde_json::Value| {
        let node = serde_json::json!({
            "metadata": {"name": "n1", "scope": Scope::Platform, "uid": Uuid::from_u128(1)},
            "spec": {"roles": roles},
            "status": {"phase": "active", "reachability": reachability},
        });
        let node: torngat_api::node::Node = serde_json::from_value(node).unwrap();
        serde_json::to_vec(&node).unwrap()
    };
    let none = serde_json::Value::Null;
    let heard = serde_json::json!({"state": "online", "since": "2026-01-01T00:00:00Z"});
    for form in [Form::Here, Form::There] {
        let dir = TempDir::new().unwrap();
        let store = open(dir.path()).await;
        let seam = form.scheduling(&store).await;
        let fence = Fence {
            run: Run::new(),
            view: 1,
        };
        seam.barrier(fence).await.unwrap();
        let lead = lead(&seam).await;
        let was = node(&["compute"], none.clone());
        let was = store.put(at(), was, Precondition::None).await.unwrap();
        let on = |revision| Condition::Revision {
            key: at(),
            revision,
        };
        let put = |value| Operation::Put { key: at(), value };
        let other = || Operation::Put {
            key: placed("a"),
            value: b"1".to_vec(),
        };
        let writes = store.op_counts().1;
        let reached = || put(node(&["compute"], heard.clone()));
        for (conditions, write) in [
            (vec![on(was)], put(node(&[], none.clone()))),
            (
                vec![on(was)],
                put(node(&["compute", "controller"], heard.clone())),
            ),
            (vec![on(was)], Operation::Delete { key: at() }),
            (vec![], reached()),
        ] {
            let txn = Transaction::new(conditions, vec![other(), write.clone()]);
            let wrote = seam.transact_in(&lead, fence, txn).await;
            assert!(refused(wrote), "{form:?}: {write:?}");
        }
        assert_eq!(store.op_counts().1, writes, "nothing sent");
        let txn = Transaction::new(vec![on(was)], vec![other(), reached()]);
        seam.transact_in(&lead, fence, txn).await.unwrap();
        // A node that is only a condition, as of a placement, is no write of it.
        let now = store.get(&at()).await.unwrap().unwrap().revision;
        let txn = Transaction::new(vec![on(now)], vec![other()]);
        seam.transact_in(&lead, fence, txn).await.unwrap();
        drop(seam);
        store.shutdown().await.unwrap();
    }
}

/// Spec test 3 (fails first): a pinned write of view 1, its apply stalled, is in flight when the
/// barrier of view 2 is asked: the barrier is not sent to the store (no write counted) and does
/// not answer before the write ended; once both answered, the write is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_waits_for_the_placements_of_an_older_view() {
    a_barrier_waits_for_the_placements_of_an_older_view_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_waits_for_the_placements_of_an_older_view_over_the_socket() {
    a_barrier_waits_for_the_placements_of_an_older_view_in(Form::There).await;
}

async fn a_barrier_waits_for_the_placements_of_an_older_view_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    seam.barrier(v1).await.unwrap();
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(3))
        .unwrap();
    // Read before the write is sent: the write counts itself after the fence let it in.
    let writes = store.op_counts().1;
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
    let barrier = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(v2).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!write.is_finished(), "the stall held the write");
    assert!(!barrier.is_finished(), "the barrier answered first");
    assert_eq!(
        store.op_counts().1,
        writes + 1,
        "the write only: the barrier was sent first"
    );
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
    a_placement_of_an_older_view_is_refused_after_the_next_barrier_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_of_an_older_view_is_refused_after_the_next_barrier_over_the_socket() {
    a_placement_of_an_older_view_is_refused_after_the_next_barrier_in(Form::There).await;
}

async fn a_placement_of_an_older_view_is_refused_after_the_next_barrier_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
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
    a_placement_before_any_barrier_is_refused_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_before_any_barrier_is_refused_over_the_socket() {
    a_placement_before_any_barrier_is_refused_in(Form::There).await;
}

async fn a_placement_before_any_barrier_is_refused_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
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
    a_new_run_fences_the_old_one_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_run_fences_the_old_one_over_the_socket() {
    a_new_run_fences_the_old_one_in(Form::There).await;
}

async fn a_new_run_fences_the_old_one_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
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
    a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken_over_the_socket() {
    a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken_in(Form::There).await;
}

async fn a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = form.scheduling(&store).await;
    // The short bound is only for the barrier that is to wait too long, on a handle of its own
    // behind the same fence (one per store): on a busy disk any other call can need more.
    let short = store
        .clone()
        .with_timeouts(Duration::from_secs(5), Duration::from_secs(2));
    let hurried = form.scheduling(&short).await;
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
        hurried.barrier(v2).await,
        Err(StoreError::Unavailable)
    ));
    assert!(asked.elapsed() >= Duration::from_secs(2));
    assert_eq!(store.op_counts().1, writes, "no barrier sent");
    assert!(refused(
        seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
            .await
    ));
    drop(held);
    // The handle that got `Unavailable` goes on: its next barrier is taken. Its short bound can be
    // too short again on a busy disk, so it asks until one is.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match hurried.barrier(v2).await {
            Ok(_) => break,
            Err(StoreError::Unavailable) if Instant::now() < deadline => {}
            Err(e) => panic!("the next barrier of the same handle: {e}"),
        }
    }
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
    clones_of_the_scheduling_handle_share_one_fence_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clones_of_the_scheduling_handle_share_one_fence_over_the_socket() {
    clones_of_the_scheduling_handle_share_one_fence_in(Form::There).await;
}

async fn clones_of_the_scheduling_handle_share_one_fence_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let a = form.scheduling(&store).await;
    let b = a.clone();
    let c = a
        .clone()
        .with_scheduling_questions(Arc::new(Answers::default()));
    let lead = lead(&a).await;
    let run = Run::new();
    let v = move |view| Fence { run, view };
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
    // Another handle made on the same store while these live shares their table (#144 S2-4b: one
    // fence per store per process, `one_fence_per_store_in_a_process`), in either form.
    let other = form.scheduling(&store).await;
    assert!(
        other
            .transact_in(&lead, v(3), put_txn(&placed("c"), b"1"))
            .await
            .is_ok()
    );
    store.shutdown().await.unwrap();
}

/// #144 S2-4b (fails first: before it, each `Seam::scheduling` had a table of its own): every
/// scheduling handle made on one store while another lives shares its fence, so a second handle,
/// made apart from the first and not a clone of it, cannot let in a placement the first one's
/// barrier refused; a handle on another store has its own; and once every handle of a store is
/// dropped, the next one starts with an empty table.
#[tokio::test]
async fn one_fence_per_store_in_a_process() {
    let (d1, d2) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (s1, s2) = (open(d1.path()).await, open(d2.path()).await);
    let first = Seam::scheduling(s1.clone());
    let second = Seam::scheduling(s1.clone());
    let lead1 = lead(&first).await;
    let (old, new) = (Run::new(), Run::new());
    // The second handle's barrier fences the first handle's run.
    first.barrier(Fence { run: old, view: 1 }).await.unwrap();
    second.barrier(Fence { run: new, view: 1 }).await.unwrap();
    assert!(refused(
        first
            .transact_in(
                &lead1,
                Fence { run: old, view: 1 },
                put_txn(&placed("a"), b"1")
            )
            .await
    ));
    assert!(refused(first.barrier(Fence { run: old, view: 2 }).await));
    first
        .transact_in(
            &lead1,
            Fence { run: new, view: 1 },
            put_txn(&placed("a"), b"1"),
        )
        .await
        .unwrap();
    assert_eq!(
        first.fence_table().map(|t| t as *const _),
        second.fence_table().map(|t| t as *const _),
        "one table"
    );
    // Another store: a table of its own, which knows neither run.
    let elsewhere = Seam::scheduling(s2.clone());
    let lead2 = lead(&elsewhere).await;
    elsewhere
        .barrier(Fence { run: old, view: 1 })
        .await
        .unwrap();
    elsewhere
        .transact_in(
            &lead2,
            Fence { run: old, view: 1 },
            put_txn(&placed("a"), b"1"),
        )
        .await
        .unwrap();
    // Every handle of the first store dropped: the next one starts anew, and takes the old run.
    drop((first, second));
    let again = Seam::scheduling(s1.clone());
    again.barrier(Fence { run: old, view: 1 }).await.unwrap();
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
}

/// Three voters on a slow election clock, so that only the test moves the lead.
pub(super) async fn three(net: &TestNet, dirs: &[TempDir]) -> Vec<Store> {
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
pub(super) async fn ready_leader(stores: &[Store]) -> Store {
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
    a_pinned_write_through_the_handle_lands_in_its_lead_or_never_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_write_through_the_handle_lands_in_its_lead_or_never_over_the_socket() {
    a_pinned_write_through_the_handle_lands_in_its_lead_or_never_in(Form::There).await;
}

async fn a_pinned_write_through_the_handle_lands_in_its_lead_or_never_in(form: Form) {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = three(&net, &dirs).await;
    let first = ready_leader(&stores).await;
    let seam = form.scheduling(&first).await;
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

/// `reached` over the socket never answers as if the watch held what it may not: since S2-5d-3 it
/// asks the server's progress mark, and for an index the replica has not applied no mark comes,
/// so it answers `Unavailable` at its time, not `Ok`. (Until S2-5d-3 it was refused outright; the
/// mark's own tests are in `server/tests.rs`.)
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
    let index = store.confirm_leader_index().await.unwrap() + 1000;
    let by = tokio::time::Instant::now() + Duration::from_millis(500);
    assert!(matches!(
        watch.reached(index, by).await,
        Err(StoreError::Unavailable)
    ));
    drop(over);
    store.shutdown().await.unwrap();
}

/// `toward` gives each change that comes before the index is reached, in order, and never says
/// `Reached` for an index the replica has not applied: `Late` at its time, the watch going on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_takes_the_changes_that_come_while_it_waits_for_an_index() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, over) = two_forms(&store).await;
    let prefixes = vec![prefix("compute/orgs")];
    let mut watch = over.seam.watch_any(prefixes).await.unwrap();
    let mut wrote = 0;
    for i in 0..5 {
        let key = Key::new("compute", ["orgs", &format!("t{i}")]).unwrap();
        let put = store.put(key, b"1".to_vec(), Precondition::None);
        wrote = put.await.unwrap();
    }
    let mut seen = Vec::new();
    let by = tokio::time::Instant::now() + Duration::from_millis(500);
    let last = loop {
        match watch.toward(wrote + 1000, by).await {
            crate::Toward::Change(change) => seen.push(change.unwrap().revision),
            last => break last,
        }
    };
    assert!(matches!(last, crate::Toward::Late), "{last:?}");
    assert_eq!((seen.len(), seen.last()), (5, Some(&wrote)));
    assert!(seen.is_sorted());
    // The ask is still unanswered: the watch goes on all the same.
    let key = Key::new("compute", ["orgs", "after"]).unwrap();
    let put = store.put(key, b"1".to_vec(), Precondition::None);
    let wrote = put.await.unwrap();
    assert_eq!(watch.next().await.unwrap().revision, wrote);
    drop(over);
    store.shutdown().await.unwrap();
}

/// Spec test 10 (fails first): the scheduling caller asks whether a volume's key was destroyed and
/// gets one bit back, the controller program's answer; without the answers given, and on a
/// serving handle in either form, the question is refused and nobody is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed() {
    the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed_in(Form::Here).await;
}

/// The same on a handle over the socket (S2-5d-3, spec test 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed_over_the_socket() {
    the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed_in(Form::There).await;
}

async fn the_scheduling_caller_learns_only_whether_a_volume_s_key_was_destroyed_in(form: Form) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let gone = Uuid::new_v4();
    let answers = Arc::new(Answers {
        destroyed: vec![gone],
        ..Default::default()
    });
    let seam = form.given(&store, Some(answers.clone())).await;
    // The answer's type: a bool and nothing else.
    let destroyed: Result<bool, StoreError> = seam.volume_key_destroyed(gone).await;
    assert!(destroyed.unwrap());
    assert!(!seam.volume_key_destroyed(Uuid::new_v4()).await.unwrap());
    assert_eq!(answers.asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(refused(
        form.scheduling(&store)
            .await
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

/// Operations, the platform key's, the backup's and a read source, as a test gives them: each
/// counts its calls and answers "a fake".
#[derive(Default)]
pub(super) struct Counted(std::sync::atomic::AtomicUsize);

impl Counted {
    pub(super) fn calls(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn fake<T>(&self) -> OpFuture<'_, T> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err(OpError::Invalid("a fake".into())) })
    }
}

impl Operations for Counted {
    fn renew_certificate(&self, _: Name, _: Uuid, _: Vec<u8>) -> OpFuture<'_, Certificate> {
        self.fake()
    }
    fn first_certificates(
        &self,
        _: Name,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
    ) -> OpFuture<'_, FirstCertificates> {
        self.fake()
    }
    fn join_file_key(&self, _: FileKeyJoin) -> OpFuture<'_, Certificate> {
        self.fake()
    }
    fn join_begin(&self, _: TpmJoin) -> OpFuture<'_, Challenge> {
        self.fake()
    }
    fn join_finish(&self, _: TpmAnswer) -> OpFuture<'_, Certificate> {
        self.fake()
    }
    fn join_resume(&self, _: Name, _: Vec<u8>, _: Option<SocketAddr>) -> OpFuture<'_, Certificate> {
        self.fake()
    }
    fn join_renew_with_token(
        &self,
        _: Secret,
        _: Vec<u8>,
        _: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        self.fake()
    }
    fn server_certificate(
        &self,
        _: torngat_pki::ServerRole,
        _: Vec<u8>,
    ) -> OpFuture<'_, Certificate> {
        self.fake()
    }
}

impl PlatformKeyOperations for Counted {
    fn volume_key(&self, _: Name, _: Uuid, _: Scope, _: Name, _: Uuid, _: u64) -> KeyFuture<'_> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            VolumeKeyAnswer {
                writes: 0,
                key: Err(OpError::Invalid("a fake".into())),
            }
        })
    }
}

impl ProviderSecretOperations for Counted {
    fn seal_provider_secret(
        &self,
        _: ProviderAt,
        _: Arc<torngat_keys::Text>,
        _: String,
        _: crate::Proof,
    ) -> OpFuture<'_, ()> {
        self.fake()
    }
    fn open_provider_secret(&self, _: ProviderAt) -> OpFuture<'_, torngat_keys::Text> {
        self.fake()
    }
}

impl BackupOperations for Counted {
    fn make_backup(&self) -> BackupFuture<'_> {
        self.fake()
    }
}

impl ReadIndexed for Counted {
    fn apply_read_index(&self, _: tokio::time::Instant) -> Answer<'_, u64> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err("a fake".into()) })
    }
    fn read_prefixes(
        &self,
        _: Vec<torngat_store::Prefix>,
        _: tokio::time::Instant,
    ) -> Answer<'_, Read> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err("a fake".into()) })
    }
    fn read_set(&self, _: ReadSet, _: tokio::time::Instant) -> Answer<'_, SetRead> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err("a fake".into()) })
    }
}

/// Every named operation of the handle, and its two reads behind the leader, with arguments no check
/// past the caller's list needs (the server certificate asked is `role`'s): each result's error as text
/// (`Ok` as "ok").
pub(super) async fn every_operation(
    seam: &Seam,
    source: &Counted,
    role: torngat_pki::ServerRole,
) -> Vec<(&'static str, String)> {
    fn text<T>(r: Result<T, OpError>) -> String {
        r.map_or_else(|e| format!("{e:?}"), |_| "ok".into())
    }
    let name = || n("n1");
    let secret = || Secret::new(b"secret".to_vec());
    let ending = EndWait {
        how: How::Forgotten,
        kind: None,
        by: None,
        drop_report_time: false,
    };
    let keys = AdminKeys::one(n("admin"), AdminFingerprint([1; 32]));
    let file_key = FileKeyJoin {
        node: name(),
        token_id: "0123456789abcdef".into(),
        token_secret: secret(),
        csr_der: b"csr".to_vec(),
        peer: None,
    };
    let begin = TpmJoin {
        node: name(),
        token_id: "0123456789abcdef".into(),
        token_secret: secret(),
        csr_der: b"csr".to_vec(),
        ek_cert_der: b"ek".to_vec(),
        ak_public: b"ak".to_vec(),
        node_key_public: b"key".to_vec(),
        root_disk: 0,
    };
    let finish = TpmAnswer {
        challenge_id: "c1".into(),
        activated_secret: secret(),
        certify_attest: b"attest".to_vec(),
        certify_signature: b"signature".to_vec(),
        boot: None,
        peer: None,
    };
    let token = torngat_pki::RenewalToken::generate(name())
        .unwrap()
        .record(time::OffsetDateTime::now_utc(), time::Duration::hours(1));
    let addr: SocketAddr = "10.0.0.9:7445".parse().unwrap();
    let uid = Uuid::now_v7();
    let provider = || ProviderAt {
        organization: n("acme"),
        provider: n("corp"),
        revision: 1,
    };
    let provider_secret = torngat_keys::Text::new(zeroize::Zeroizing::new("s".into())).unwrap();
    let provider_secret = Arc::new(provider_secret);
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    let read = seam
        .read_behind_leader(source, vec![prefix("compute/orgs")], by)
        .await;
    let read = match read {
        Ok(_) => "ok".to_owned(),
        Err(e) => match e.downcast::<StoreError>() {
            Ok(e) => format!("{:?}", OpError::Store(*e)),
            Err(e) => e.to_string(),
        },
    };
    let set = ReadSet::new(vec![], vec![prefix("compute/orgs")]).unwrap();
    let set = seam.read_set(set, by).await.map_err(OpError::Store);
    vec![
        ("read_set", text(set)),
        ("renews_certificates", text(seam.renews_certificates())),
        (
            "issues_member_certificates",
            text(seam.issues_member_certificates()),
        ),
        ("read_behind_leader", read),
        (
            "member_create",
            text(
                seam.member_create(&name(), MemberKind::NonVoting, crate::Proof::default())
                    .await,
            ),
        ),
        (
            "member_mark_removing",
            text(
                seam.member_mark_removing(9, MemberKind::NonVoting, crate::Proof::default())
                    .await,
            ),
        ),
        (
            "member_renew",
            text(seam.member_renew(&name(), crate::Proof::default()).await),
        ),
        (
            "member_set_address",
            text(
                seam.member_set_address(9, addr, crate::Proof::default())
                    .await,
            ),
        ),
        (
            "member_make_controller",
            text(
                seam.member_make_controller(9, crate::Proof::default())
                    .await,
            ),
        ),
        (
            "member_end_wait",
            text(
                seam.member_end_wait(&name(), 9, ending, crate::Proof::default())
                    .await,
            ),
        ),
        (
            "replace_admin_keys",
            text(seam.replace_admin_keys(&keys, 0).await),
        ),
        (
            "set_level_hold",
            text(seam.set_level_hold(true, crate::Proof::default()).await),
        ),
        ("scheduler_state", text(seam.scheduler_state().await)),
        (
            "quota_use",
            text({
                let acme = Scope::Organization { org: n("acme") };
                seam.quota_use(&acme, crate::QuotaAsk::Wait).await
            }),
        ),
        (
            "destroy_volume_key",
            text(
                seam.destroy_volume_key(&Scope::Platform, &n("v"), uid)
                    .await,
            ),
        ),
        (
            "end_project",
            text(seam.end_project(&Scope::Platform, uid, 1).await),
        ),
        (
            "renewal_token",
            text(
                seam.renewal_token(&name(), token, crate::Proof::default())
                    .await,
            ),
        ),
        ("remove_node", text(seam.remove_node(&n("n2")).await)),
        (
            "renew_certificate",
            text(seam.renew_certificate(name(), uid, b"csr".to_vec()).await),
        ),
        (
            "first_certificates",
            text(
                seam.first_certificates(name(), vec![1], vec![2], vec![3])
                    .await,
            ),
        ),
        (
            "volume_key",
            text(
                seam.volume_key(name(), uid, Scope::Platform, n("v"), uid, 1)
                    .await
                    .key,
            ),
        ),
        (
            "seal_provider_secret",
            text(
                seam.seal_provider_secret(
                    &provider(),
                    &provider_secret,
                    "admin",
                    crate::Proof::default(),
                )
                .await,
            ),
        ),
        (
            "open_provider_secret",
            text(seam.open_provider_secret(provider()).await),
        ),
        ("make_backup", text(seam.make_backup().await)),
        ("join_file_key", text(seam.join_file_key(file_key).await)),
        ("join_begin", text(seam.join_begin(begin).await)),
        ("join_finish", text(seam.join_finish(finish).await)),
        (
            "join_resume",
            text(seam.join_resume(name(), b"csr".to_vec(), None).await),
        ),
        (
            "join_renew_with_token",
            text(
                seam.join_renew_with_token(secret(), b"csr".to_vec(), None)
                    .await,
            ),
        ),
        (
            "server_certificate",
            text(seam.server_certificate(role, b"csr".to_vec()).await),
        ),
    ]
}

/// The calls of the operations' traits among [`every_operation`]'s, and its two reads behind the
/// leader: what reaches a trait object when the handle lets every call through.
const REACHING_A_TRAIT: usize = 14;

/// Those that more than one caller makes, each time but the first: a server certificate and a read
/// behind the leader by three callers, a set by two.
const ASKED_BY_MORE: usize = 5;

/// Senior review M1 (fails first): a scheduling handle given every operation's trait object is
/// refused each named operation and its read behind the leader, by the same list of calls its
/// socket serves (`server::SCHEDULING_CALLS`): nothing is read or written, no trait object is
/// called. Handles of the three other callers given the same are between them refused none by
/// those lists (#571), and each trait's call reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scheduling_handle_is_refused_every_operation() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let give = |seam: Seam| {
        seam.with_operations(given.clone())
            .with_platform_key_operations(given.clone())
            .with_provider_secret_operations(given.clone())
            .with_backup_operations(given.clone())
            .with_read_index(given.clone())
    };
    let scheduling = give(Seam::scheduling(store.clone()));
    let counts = store.op_counts();
    let role = torngat_pki::ServerRole::Controller;
    let answers = every_operation(&scheduling, &given, role).await;
    for (call, answer) in &answers {
        assert!(
            answer.starts_with("Store(Refused(\"Scheduling may not call "),
            "{call}: {answer}"
        );
    }
    assert_eq!(store.op_counts(), counts, "nothing read or written");
    assert_eq!(given.calls(), 0, "no trait object called");
    // The same lists rule the other handles: none of these is refused by all of them.
    let mut refused: std::collections::BTreeSet<_> =
        answers.iter().map(|(call, _)| *call).collect();
    for (caller, role) in [
        (Caller::Serving, role),
        (Caller::Tenant, torngat_pki::ServerRole::Api),
        (Caller::Platform, torngat_pki::ServerRole::Platform),
    ] {
        let seam = give(Seam::serving(store.clone(), None).of_caller(caller));
        for (call, answer) in every_operation(&seam, &given, role).await {
            if !answer.contains("may not call") {
                refused.remove(call);
            }
        }
    }
    assert!(refused.is_empty(), "no caller may make: {refused:?}");
    assert_eq!(given.calls(), REACHING_A_TRAIT + ASKED_BY_MORE);
    store.shutdown().await.unwrap();
}

/// Waits until the store counted `writes` writes in all.
async fn until_written(store: &Store, writes: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.op_counts().1 < writes {
        assert!(Instant::now() < deadline, "never sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Senior review L3 (fails first): a placement of a pair whose barrier was asked and has not
/// answered is refused and writes nothing; once the barrier answered, it lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_placement_while_its_barrier_is_asked_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let v1 = Fence {
        run: Run::new(),
        view: 1,
    };
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1500))
        .unwrap();
    let writes = store.op_counts().1;
    let barrier = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(v1).await }
    });
    until_written(&store, writes + 1).await;
    assert!(!barrier.is_finished(), "the stall held the barrier");
    assert!(refused(
        seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
            .await
    ));
    assert_eq!(store.op_counts().1, writes + 1, "the barrier only");
    barrier.await.unwrap().unwrap();
    assert_eq!(store.get(&placed("a")).await.unwrap(), None);
    seam.transact_in(&lead, v1, put_txn(&placed("a"), b"2"))
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

/// Security review 3a (fails first): a barrier that answered `Unavailable`, the fence's wait or
/// the store's, lets no placement of its pair in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_after_a_barrier_that_timed_out_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path())
        .await
        .with_timeouts(Duration::from_secs(5), Duration::from_secs(2));
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let v = move |view| Fence { run, view };
    let lead = lead(&seam).await;
    seam.barrier(v(1)).await.unwrap();
    // The fence's wait: a write of view 1 held past it.
    let held = seam.fence_table().unwrap().admit(v(1)).unwrap();
    assert!(matches!(
        seam.barrier(v(2)).await,
        Err(StoreError::Unavailable)
    ));
    drop(held);
    let writes = store.op_counts().1;
    assert!(refused(
        seam.transact_in(&lead, v(2), put_txn(&placed("a"), b"1"))
            .await
    ));
    // The store's: its apply stalled past the write timeout.
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(4))
        .unwrap();
    assert!(matches!(
        seam.barrier(v(3)).await,
        Err(StoreError::Unavailable)
    ));
    assert!(refused(
        seam.transact_in(&lead, v(3), put_txn(&placed("a"), b"1"))
            .await
    ));
    assert_eq!(store.op_counts().1, writes + 1, "the second barrier only");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(store.get(&placed("a")).await.unwrap(), None);
    store.shutdown().await.unwrap();
}

/// Code review 1 (fails first): a barrier replaced by a later pair while it waits for an older
/// view's write answers `Refused` then, and sends nothing; the later one waits for the write and is
/// taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_replaced_while_it_waits_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let v = move |view| Fence { run, view };
    seam.barrier(v(1)).await.unwrap();
    let held = seam.fence_table().unwrap().admit(v(1)).unwrap();
    let writes = store.op_counts().1;
    let second = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(v(2)).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let third = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(v(3)).await }
    });
    // The second answers once replaced, the third waits for the write.
    assert!(refused(second.await.unwrap()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!third.is_finished());
    drop(held);
    third.await.unwrap().unwrap();
    assert_eq!(store.op_counts().1, writes + 1, "the third barrier only");
    store.shutdown().await.unwrap();
}

/// Senior review: a pinned write whose call is dropped while the store has it is counted out of
/// the fence; the next barrier is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_write_dropped_mid_call_is_counted_out() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let v = move |view| Fence { run, view };
    seam.barrier(v(1)).await.unwrap();
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1500))
        .unwrap();
    let writes = store.op_counts().1;
    let write = tokio::spawn({
        let seam = seam.clone();
        async move {
            seam.transact_in(&lead, v(1), put_txn(&placed("a"), b"1"))
                .await
        }
    });
    until_written(&store, writes + 1).await;
    assert_eq!(seam.fence_table().unwrap().in_flight(), 1);
    write.abort();
    assert!(write.await.unwrap_err().is_cancelled());
    assert_eq!(seam.fence_table().unwrap().in_flight(), 0);
    seam.barrier(v(2)).await.unwrap();
    store.shutdown().await.unwrap();
}

/// Senior review, the write timeout (fails first): a barrier answers within one write timeout in
/// all, its wait for an older view's write and the store's barrier together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_answers_within_one_write_timeout() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path())
        .await
        .with_timeouts(Duration::from_secs(5), Duration::from_secs(1));
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let v = move |view| Fence { run, view };
    seam.barrier(v(1)).await.unwrap();
    let held = seam.fence_table().unwrap().admit(v(1)).unwrap();
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(4))
        .unwrap();
    let asked = Instant::now();
    let barrier = tokio::spawn({
        let seam = seam.clone();
        async move {
            let answer = seam.barrier(v(2)).await;
            (answer, asked.elapsed())
        }
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(held);
    let (answer, took) = barrier.await.unwrap();
    assert!(matches!(answer, Err(StoreError::Unavailable)), "{answer:?}");
    assert!(took < Duration::from_millis(1400), "{took:?}");
    store.shutdown().await.unwrap();
}

/// Starts `fence`'s barrier on a clone of `seam` and waits until the store was asked it.
async fn barrier_sent(
    seam: &Seam,
    store: &Store,
    fence: Fence,
) -> tokio::task::JoinHandle<Result<u64, StoreError>> {
    let writes = store.op_counts().1;
    let task = tokio::spawn({
        let seam = seam.clone();
        async move { seam.barrier(fence).await }
    });
    until_written(store, writes + 1).await;
    task
}

/// Code review, round 2 (fails first): a barrier replaced after the store's barrier was sent is
/// refused when the store answers; the later one is taken, and a placement of the earlier view
/// is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barrier_replaced_after_it_was_sent_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let run = Run::new();
    let v = move |view| Fence { run, view };
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1000))
        .unwrap();
    let first = barrier_sent(&seam, &store, v(1)).await;
    let second = barrier_sent(&seam, &store, v(2)).await;
    assert!(refused(first.await.unwrap()));
    second.await.unwrap().unwrap();
    assert!(refused(
        seam.transact_in(&lead, v(1), put_txn(&placed("a"), b"1"))
            .await
    ));
    assert_eq!(store.get(&placed("a")).await.unwrap(), None);
    store.shutdown().await.unwrap();
}

/// Code review, round 2 (fails first): of two barriers of the same pair asked at once, only the
/// later one's answer lets the pair's placements in: the earlier is refused when the store
/// answers it, so it cannot let them in while the later is still pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_barriers_of_one_pair_the_later_lets_its_placements_in() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::scheduling(store.clone());
    let v1 = Fence {
        run: Run::new(),
        view: 1,
    };
    let lead = lead(&seam).await;
    store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(1000))
        .unwrap();
    let first = barrier_sent(&seam, &store, v1).await;
    let second = barrier_sent(&seam, &store, v1).await;
    assert!(refused(first.await.unwrap()));
    second.await.unwrap().unwrap();
    seam.transact_in(&lead, v1, put_txn(&placed("a"), b"1"))
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

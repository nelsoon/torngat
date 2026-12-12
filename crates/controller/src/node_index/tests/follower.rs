//! #144 7d: the node index of a voting member that does not lead (spec-7d 4.3 to 4.6.1). One
//! replica plays it: test hooks make it take itself for a member that does not lead (and its
//! leader confirmations fail), and its read indexes of "the leader" are its own, through a source
//! that counts them and fails, as told, like the leader's answers over the peer transport.

use std::sync::atomic::{AtomicBool, AtomicUsize};

use torngat_members::leader::{Answer, Read};

use super::*;

/// Read indexes of `store`'s own leader (one replica: itself), counted and timed, failing when
/// told: as a member that does not lead takes them from its leader.
pub(crate) struct Reads {
    store: Store,
    /// Read indexes asked for a batch ([`ReadIndexed::apply_read_index`]).
    pub asked: AtomicUsize,
    /// Reads of prefixes behind a read index (a build, an identity read).
    pub reads: AtomicUsize,
    /// When each read index (of either kind) was asked.
    pub times: Mutex<Vec<tokio::time::Instant>>,
    /// Every read index fails (no leader, the leader does not answer).
    pub fail: AtomicBool,
    /// Reads of prefixes fail (but batches answer).
    pub fail_reads: AtomicBool,
}

impl Reads {
    pub(crate) fn new(store: &Store) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            asked: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            times: Mutex::default(),
            fail: AtomicBool::new(false),
            fail_reads: AtomicBool::new(false),
        })
    }

    async fn linearized(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(torngat_store::Linearized, u64), torngat_members::leader::ReadIndexError> {
        self.times.lock().unwrap().push(tokio::time::Instant::now());
        if self.fail.load(SeqCst) {
            return Err("no leader known".into());
        }
        let index = self.store.read_index().await?;
        let at = index.index();
        Ok((self.store.linearized(index, deadline).await?, at))
    }
}

impl torngat_members::leader::ReadIndexed for Reads {
    fn apply_read_index(&self, deadline: tokio::time::Instant) -> Answer<'_, u64> {
        self.asked.fetch_add(1, SeqCst);
        Box::pin(async move { Ok(self.linearized(deadline).await?.1) })
    }

    fn read_prefixes(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Answer<'_, Read> {
        self.reads.fetch_add(1, SeqCst);
        Box::pin(async move {
            if self.fail_reads.load(SeqCst) {
                return Err("a read that fails".into());
            }
            Ok(self
                .linearized(deadline)
                .await?
                .0
                .read_prefixes(&prefixes)?)
        })
    }
}

/// Turns 7d on in `store` (`streams: voters`), or off.
pub(crate) async fn set_streams(store: &Store, on: bool) {
    let key = keys::node_streams().unwrap();
    if on {
        store
            .put(
                key,
                br#"{"version":1,"streams":"voters"}"#.to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
    } else {
        store.delete(key, Precondition::None).await.unwrap();
    }
}

/// The index of a voting member that does not lead, on `store`, with `faults` (its timing
/// included), the setting on: its faults and its source of read indexes.
pub(crate) async fn follower(
    store: &Store,
    faults: Faults,
) -> (Arc<Faults>, Arc<Reads>, NodeIndex) {
    set_streams(store, true).await;
    let faults = Arc::new(faults);
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let reads = Reads::new(store);
    let index = NodeIndex::start_reading(store.clone(), faults.clone(), reads.clone());
    (faults, reads, index)
}

/// Waits until `f` holds, polling, within `within`.
async fn until(what: &str, within: Duration, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + within;
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: not within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Spec 4.3, every combination of the inputs: serve while the index is ready and either
/// confirmed as the leader, or (setting `voters`, a voter, identities read lately) the copy is
/// fresh; wait while built, while the leader's confirmation is only late, or when the follower's
/// condition holds but the copy is behind; end otherwise. With Q158 b, the age of the identity
/// read is an input: stale, the follower's branch is closed.
#[test]
fn the_rule_of_7d_over_every_combination() {
    let mut cases = 0;
    for status in [Status::Building, Status::Ready, Status::Unavailable] {
        for lead in [Lead::Serving, Lead::Waiting, Lead::Lost] {
            for follow in [Follow::Fresh, Follow::Behind, Follow::Lost] {
                for bits in 0..8u8 {
                    let f = Following {
                        voters: bits & 1 != 0,
                        votes: bits & 2 != 0,
                        follow,
                        identities_read: bits & 4 != 0,
                    };
                    let may = f.voters && f.votes && f.identities_read;
                    let ready = status == Status::Ready;
                    let want = if ready && lead == Lead::Serving {
                        Serves::Serve(As::Leader)
                    } else if ready && may && follow == Follow::Fresh {
                        Serves::Serve(As::Follower)
                    } else if status == Status::Building
                        || (ready && lead == Lead::Waiting)
                        || (ready && may && follow == Follow::Behind)
                    {
                        Serves::Wait
                    } else {
                        Serves::End
                    };
                    assert_eq!(decide(status, lead, f), want, "{status:?} {lead:?} {f:?}");
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 216);
    // Spelled out: the follower's three conditions each close its branch alone.
    let fresh = Following {
        voters: true,
        votes: true,
        follow: Follow::Fresh,
        identities_read: true,
    };
    let lost = Lead::Lost;
    assert_eq!(
        decide(Status::Ready, lost, fresh),
        Serves::Serve(As::Follower)
    );
    for closed in [
        Following {
            voters: false,
            ..fresh
        },
        Following {
            votes: false,
            ..fresh
        },
        Following {
            identities_read: false,
            ..fresh
        },
        Following {
            follow: Follow::Lost,
            ..fresh
        },
    ] {
        assert_eq!(
            decide(Status::Ready, lost, closed),
            Serves::End,
            "{closed:?}"
        );
    }
}

/// The identity comparison (Q147 b) as a function: equal sets, a key on one side only, a hash
/// that differs, a value that does not decode on one side or on both.
#[test]
fn identities_are_compared_key_by_key_and_hash_by_hash() {
    let layout = Layout::new().unwrap();
    let id = |name: &str, hash: &str| {
        (
            keys::node_identity(&n(name)).unwrap(),
            Versioned {
                revision: 5,
                value: serde_json::to_vec(&json!({
                    "spki_sha256": hash, "key_storage": "file",
                    "issue_time": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"
                }))
                .unwrap(),
            },
        )
    };
    let bad = |name: &str| {
        (
            keys::node_identity(&n(name)).unwrap(),
            Versioned {
                revision: 5,
                value: b"not an identity".to_vec(),
            },
        )
    };
    let world = World::build(
        &layout,
        vec![id("a", "11"), id("b", "22"), bad("c")],
        HashMap::new(),
        5,
    );
    assert_eq!(
        world.identities.rows.len(),
        3,
        "the fixture decodes as identities"
    );
    assert_eq!(world.identities.bad, 1);
    assert_eq!(
        world.identities_differ(&[id("a", "11"), id("b", "22"), bad("c")]),
        0
    );
    assert_eq!(
        world.identities_differ(&[id("a", "11"), bad("c")]),
        1,
        "b only here"
    );
    assert_eq!(
        world.identities_differ(&[id("a", "11"), id("b", "22"), bad("c"), id("d", "44")]),
        1,
        "d only there"
    );
    assert_eq!(
        world.identities_differ(&[id("a", "11"), id("b", "23"), bad("c")]),
        1
    );
    assert_eq!(
        world.identities_differ(&[id("a", "11"), id("b", "22"), id("c", "33")]),
        1
    );
    assert_eq!(
        world.identities_differ(&[bad("a"), id("b", "22"), bad("c")]),
        1
    );
    assert_eq!(world.identities_differ(&[]), 3);
}

/// Case 18 (Q122 a): many syncs at once on a member that does not lead share read indexes of
/// the leader: far fewer than one each, every one asked after the calls it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_queued_together_share_one_read_index() {
    let (_dir, store) = store().await;
    let (_faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let before = reads.asked.load(SeqCst);
    let all = futures::future::join_all((0..50).map(|_| index.sync())).await;
    assert!(all.iter().all(|ok| *ok));
    let asked = reads.asked.load(SeqCst) - before;
    assert!(
        (1..=5).contains(&asked),
        "{asked} read indexes for 50 syncs"
    );
    store.shutdown().await.unwrap();
}

/// Case 19: a sync on a member that does not lead waits for a read index asked after it, also
/// while its copy is fresh (the recorder's, or the last batch's, is never used).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_copy_does_not_answer_a_comparison() {
    let (_dir, store) = store().await;
    let (_faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    for i in 1..=3 {
        let before = reads.asked.load(SeqCst);
        assert_eq!(index.shared.current.follow(), Follow::Fresh);
        assert!(index.sync().await);
        assert_eq!(reads.asked.load(SeqCst), before + 1, "sync {i}");
    }
    store.shutdown().await.unwrap();
}

/// Case 33 (Q148 b): syncs back to back on a member that does not lead: two read indexes of the
/// leader are never asked less than 100 ms apart (its batches and its identity reads together),
/// and every sync is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_leaves_a_floor_between_read_indexes() {
    let (_dir, store) = store().await;
    let timing = Timing {
        identities_every: Duration::from_millis(150),
        ..Timing::default()
    };
    let (_faults, reads, index) = follower(
        &store,
        Faults {
            timing: Some(timing),
            ..Default::default()
        },
    )
    .await;
    let started = std::time::Instant::now();
    let mut answered = 0;
    while started.elapsed() < Duration::from_secs(2) {
        assert!(index.sync().await);
        answered += 1;
    }
    let times = reads.times.lock().unwrap().clone();
    assert!(times.len() > 10, "{} read indexes", times.len());
    assert!(
        answered <= times.len(),
        "one read index answers each sync here"
    );
    // Asked by the task (its build's included): its own clock's floor, less the moment between
    // the task's mark and the source's.
    for w in times.windows(2) {
        let gap = w[1] - w[0];
        assert!(
            gap >= Duration::from_millis(95),
            "{gap:?} between two read indexes"
        );
    }
    store.shutdown().await.unwrap();
}

/// Case 17: a read index that fails (the leader refuses, does not answer, no leader known)
/// answers no call from the copy: the sync fails, a heartbeat and a stream's caller are refused
/// as not current, and nothing is read from the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_index_answers_no_call_from_the_copy() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap();
    reads.fail.store(true, SeqCst);
    let (reads_before, _) = store.op_counts();
    assert!(!index.sync().await);
    let refused = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert!(
        refused
            .metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    );
    assert!(
        refused
            .metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .is_none()
    );
    assert_eq!(store.op_counts().0, reads_before, "no store read");
    store.shutdown().await.unwrap();
}

/// Cases 14 and 15: a node whose identity is removed, or replaced, before a member that does not
/// lead asks its read index is refused as the leader refuses it, also while the removal is still
/// in the store's buffer when the batch drains; one removed while its stream is open ends it at
/// the wake that applies the removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_node_is_refused_by_a_follower() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let identity = keys::node_identity(&n("n1")).unwrap();
    let held = store.get(&identity).await.unwrap().unwrap().value;
    let (_faults, _reads, index) = follower(
        &store,
        Faults {
            hold_pump: true.into(),
            ..Default::default()
        },
    )
    .await;
    assert!(index.sync().await);
    for i in 0..20 {
        store
            .put(identity.clone(), held.clone(), Precondition::None)
            .await
            .unwrap();
        crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
            .await
            .unwrap();
        store
            .delete(identity.clone(), Precondition::None)
            .await
            .unwrap();
        let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await;
        assert_eq!(
            r.map_err(|s| s.code()),
            Err(tonic::Code::PermissionDenied),
            "revocation {i}"
        );
    }
    // Another key recorded: refused too.
    let other = ca.issue_node(&n("n1")).unwrap();
    store
        .put(
            identity.clone(),
            serde_json::to_vec(&other.identity(torngat_pki::KeyStorage::File).unwrap()).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await;
    assert_eq!(r.map_err(|s| s.code()), Err(tonic::Code::PermissionDenied));
    store.shutdown().await.unwrap();
}

/// Case 15, an open stream: a member that does not lead serves a node's stream; the node's
/// identity removed, the stream ends with `PERMISSION_DENIED` at the wake that applies it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_on_a_follower_ends_when_its_node_is_revoked() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, _reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    assert!(matches!(
        index.view(&n("n1"), &cert),
        View::Ready(As::Follower)
    ));
    store
        .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    let end = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("ends at once")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::PermissionDenied);
    store.shutdown().await.unwrap();
}

/// Case 22 (Q147 b): an open stream on a member that does not lead passes its periodic
/// re-check, which it makes in the index behind a read index of the leader, never in the store
/// (a member that does not lead cannot read it); the stream stays and is sent changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_on_a_follower_passes_its_recheck() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let (tx, mut down) = mpsc::channel(crate::sync_service::SEND_QUEUE);
    let mut synced = torngat_agent::Synced::new();
    let pages: Vec<Result<torngat_proto::v1::SyncUp, tonic::Status>> =
        synced.open().into_iter().map(Ok).collect();
    tokio::spawn(crate::sync_service::run(
        crate::sync_service::SyncCtx {
            recheck: Duration::from_millis(200),
            ..crate::sync_service::SyncCtx::new(index.clone(), store.clone())
        },
        n("n1"),
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    while !synced.state().compared() {
        synced.apply(down.recv().await.unwrap().unwrap()).unwrap();
    }
    let asked = reads.asked.load(SeqCst);
    let (store_reads, _) = store.op_counts();
    let r = tokio::time::timeout(Duration::from_secs(2), down.recv()).await;
    assert!(r.is_err(), "the stream stays: {r:?}");
    assert!(
        reads.asked.load(SeqCst) >= asked + 5,
        "about one read index per re-check"
    );
    // Its own reads behind the read indexes only, never a store `get`: each read index applied
    // by this source is one `linearized`, which the store counts.
    let batches = reads.asked.load(SeqCst) - asked;
    let read_now = store.op_counts().0 - store_reads;
    assert!(
        read_now <= batches as u64 + 1,
        "{read_now} reads for {batches} read indexes"
    );
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(5), down.recv())
        .await
        .expect("a change is sent")
        .unwrap()
        .unwrap();
    synced.apply(m).unwrap();
    store.shutdown().await.unwrap();
}

/// Cases 3 and 13: a member that does not lead whose read indexes stop (cut off from the
/// leader) sends nothing once its copy is behind and ends its streams, as not current, once it
/// is lost; one that knows no leader serves nothing from a fresh copy, and its streams wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_that_is_not_current_sends_nothing() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let timing = quick(Duration::from_millis(500), Duration::from_millis(2000));
    let (faults, reads, index) = follower(
        &store,
        Faults {
            timing: Some(timing),
            ..Default::default()
        },
    )
    .await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    use crate::leader::{Leading, OffLeader};
    assert_eq!(index.off_leader(), OffLeader::Serves);

    // No leader known: a fresh copy serves nothing; the stream waits.
    *faults.leading.lock().unwrap() = Some(Leading::Nobody);
    assert!(index.sync().await, "the copy is fresh");
    assert!(matches!(index.view(&n("n1"), &cert), View::Wait));
    assert_eq!(index.off_leader(), OffLeader::NotCurrent);
    assert!(index.heartbeat(&n("n1"), &cert).await.is_none());
    *faults.leading.lock().unwrap() = None;
    assert!(index.sync().await);
    assert!(matches!(
        index.view(&n("n1"), &cert),
        View::Ready(As::Follower)
    ));

    // Cut off: past 500 ms nothing is sent, past 2 s the stream ends as not current.
    reads.fail.store(true, SeqCst);
    let cut = std::time::Instant::now();
    until("behind", Duration::from_secs(2), || {
        matches!(index.view(&n("n1"), &cert), View::Wait)
    })
    .await;
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .unwrap();
    let s = end.unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable);
    assert!(
        s.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    );
    assert!(
        s.metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .is_none()
    );
    assert!(
        cut.elapsed() >= timing.grace - timing.every,
        "not before the copy is lost: {:?}",
        cut.elapsed()
    );
    store.shutdown().await.unwrap();
}

/// Case 11: a member whose copy is fresh but that does not vote (a learner being promoted, a
/// voter just taken out) serves no stream: the gate refuses as not current, a stream ends so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_member_that_does_not_vote_serves_no_stream() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (faults, _reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    faults.not_voter.store(true, SeqCst);
    assert!(index.sync().await, "fresh");
    assert_eq!(index.shared.current.follow(), Follow::Fresh);
    assert!(matches!(index.view(&n("n1"), &cert), View::Unavailable));
    assert_eq!(index.off_leader(), crate::leader::OffLeader::NotCurrent);
    let mut rx = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    let end = rx.recv().await.unwrap().unwrap_err();
    assert!(
        end.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    );
    store.shutdown().await.unwrap();
}

/// Case 29 (Q147 b): the index of a member that does not lead misses the removal of an identity
/// (a hook drops that one change from its feed) while the node's stream is open there, its
/// certificate still valid: within a period of the identity read, the read differs, the index is
/// rebuilt (once, the difference counted) and the stream ends with `PERMISSION_DENIED`. Without
/// that read, the stream would stay for good (its re-check is made in the same index).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_reads_the_identities_again_and_rebuilds_on_a_difference() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let timing = Timing {
        identities_every: Duration::from_millis(300),
        ..Timing::default()
    };
    let (faults, _reads, index) = follower(
        &store,
        Faults {
            timing: Some(timing),
            ..Default::default()
        },
    )
    .await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    // Some identity reads with nothing to find.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let builds = index.builds();
    assert_eq!(index.identity_differences(), 0);
    let identity = keys::node_identity(&n("n1")).unwrap();
    *faults.drop_once.lock().unwrap() = Some(identity.clone());
    store.delete(identity, Precondition::None).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(4), rx.recv())
        .await
        .expect("ends within a period or two of the identity read")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::PermissionDenied);
    assert_eq!(index.identity_differences(), 1);
    assert_eq!(index.builds(), builds + 1, "rebuilt once");
    store.shutdown().await.unwrap();
}

/// Case 30: identities written and removed all the while the identity reads run are no
/// difference: the comparison is at the read's own index, the changes above it left for after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_written_during_the_read_is_no_difference() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let timing = Timing {
        identities_every: Duration::from_millis(20),
        floor: Duration::from_millis(5),
        ..Timing::default()
    };
    let (faults, _reads, index) = follower(
        &store,
        Faults {
            timing: Some(timing),
            ..Default::default()
        },
    )
    .await;
    assert!(index.sync().await);
    let builds = index.builds();
    let issued = ca.issue_node(&n("n1")).unwrap();
    let value =
        serde_json::to_vec(&issued.identity(torngat_pki::KeyStorage::File).unwrap()).unwrap();
    let started = std::time::Instant::now();
    let mut writes = 0;
    while started.elapsed() < Duration::from_secs(3) {
        for name in ["n1", "n2", "n3"] {
            let key = keys::node_identity(&n(name)).unwrap();
            store
                .put(key.clone(), value.clone(), Precondition::None)
                .await
                .unwrap();
            store.delete(key, Precondition::None).await.unwrap();
            writes += 2;
        }
    }
    assert!(writes > 100, "{writes} writes");
    assert!(
        faults.identity_reads.load(SeqCst) > 20,
        "{} identity reads",
        faults.identity_reads.load(SeqCst)
    );
    assert_eq!(index.identity_differences(), 0);
    assert_eq!(index.builds(), builds, "never rebuilt");
    store.shutdown().await.unwrap();
}

/// Case 31 (Q158 b): identity reads that cannot be made (the leader's batches still answer) are
/// no difference and rebuild nothing; they are tried again; once the last complete one is 10 s
/// old (here 1.5 s) the member serves no stream: its streams end as not current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_read_that_fails_rebuilds_nothing_and_ends_the_streams_after_its_bound() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let timing = Timing {
        every: Duration::from_millis(100),
        identities_every: Duration::from_millis(200),
        identities_for: Duration::from_millis(1500),
        ..Timing::default()
    };
    let (faults, reads, index) = follower(
        &store,
        Faults {
            timing: Some(timing),
            ..Default::default()
        },
    )
    .await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    let builds = index.builds();
    reads.fail_reads.store(true, SeqCst);
    let failing = std::time::Instant::now();
    let tried = faults.identity_reads.load(SeqCst);
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .unwrap();
    let s = end.unwrap_err();
    assert!(
        s.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some(),
        "{s:?}"
    );
    assert!(
        failing.elapsed() >= Duration::from_millis(1100),
        "not before the bound: {:?}",
        failing.elapsed()
    );
    assert!(faults.identity_reads.load(SeqCst) > tried, "tried again");
    assert!(index.sync().await, "batches still answer");
    assert_eq!(index.builds(), builds, "no rebuild");
    assert_eq!(index.identity_differences(), 0);
    assert_eq!(index.off_leader(), crate::leader::OffLeader::NotCurrent);
    // A complete read again: it serves again.
    reads.fail_reads.store(false, SeqCst);
    until("serves again", Duration::from_secs(3), || {
        index.off_leader() == crate::leader::OffLeader::Serves
    })
    .await;
    store.shutdown().await.unwrap();
}

/// Case 32: the identity read is made only by a voting member that does not lead, with the
/// setting on: not by the leader (its streams read the store), not with the setting `leader`, not
/// by a member that does not vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_follower_that_may_serve_reads_the_identities_again() {
    let timing = Timing {
        identities_every: Duration::from_millis(50),
        ..Timing::default()
    };
    let faults = || Faults {
        timing: Some(timing),
        ..Default::default()
    };
    let reads_in = |f: &Faults| f.identity_reads.load(SeqCst);
    // The leader.
    let (_d1, store) = store().await;
    set_streams(&store, true).await;
    let f = Arc::new(faults());
    let index = NodeIndex::start_reading(store.clone(), f.clone(), Reads::new(&store));
    assert!(index.sync().await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(reads_in(&f), 0, "the leader");
    drop(index);
    store.shutdown().await.unwrap();
    // A follower, the setting off.
    let (_d2, store) = super::store().await;
    let (f, _reads, index) = follower(&store, faults()).await;
    set_streams(&store, false).await;
    assert!(index.sync().await);
    let before = reads_in(&f);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(reads_in(&f) <= before + 1, "the setting off");
    // On again: it reads.
    set_streams(&store, true).await;
    until("reads with the setting on", Duration::from_secs(2), || {
        reads_in(&f) > before + 3
    })
    .await;
    // Not a voter.
    f.not_voter.store(true, SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = reads_in(&f);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(reads_in(&f) <= before + 1, "not a voter");
    drop(index);
    store.shutdown().await.unwrap();
}

/// Case 23 (Q123 a): the index of a member that does not lead is built by a read behind a read
/// index of the leader; while that read fails it is unavailable (tried again each second) and
/// serves nothing; then it is built and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_builds_its_index_behind_a_read_index() {
    let (_dir, store) = store().await;
    set_streams(&store, true).await;
    let faults = Arc::new(Faults::default());
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let reads = Reads::new(&store);
    reads.fail.store(true, SeqCst);
    let index = NodeIndex::start_reading(store.clone(), faults, reads.clone());
    until("a build tried", Duration::from_secs(3), || {
        reads.reads.load(SeqCst) >= 1
    })
    .await;
    assert!(!index.sync().await, "not built");
    // Unbuilt, it has not read the setting: the gate refuses as before 7d (pointing at the
    // leader), and serves nothing.
    assert_eq!(index.off_leader(), crate::leader::OffLeader::Off);
    reads.fail.store(false, SeqCst);
    until("built", Duration::from_secs(5), || {
        index.off_leader() == crate::leader::OffLeader::Serves
    })
    .await;
    assert!(index.sync().await);
    assert!(index.set_for(&n("n1")).is_some());
    store.shutdown().await.unwrap();
}

/// Case 2's index half: a member that serves streams as a follower and comes to take itself for
/// the leader keeps them (its copy is still fresh), then serves them as the leader once
/// confirmed; its batches then confirm instead of asking a read index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_that_takes_over_keeps_its_streams() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    assert!(matches!(
        index.view(&n("n1"), &cert),
        View::Ready(As::Follower)
    ));
    // It takes itself for the leader; its first confirmation has not come yet.
    faults.follower.store(false, SeqCst);
    assert!(matches!(
        index.view(&n("n1"), &cert),
        View::Ready(As::Follower)
    ));
    faults.not_leader.store(false, SeqCst);
    assert!(index.sync().await, "confirmed");
    let asked = reads.asked.load(SeqCst);
    assert!(matches!(
        index.view(&n("n1"), &cert),
        View::Ready(As::Leader)
    ));
    assert!(index.sync().await);
    assert_eq!(
        reads.asked.load(SeqCst),
        asked,
        "the leader asks no read index"
    );
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let set = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the stream goes on")
        .unwrap()
        .unwrap();
    assert_eq!(set.instances_json.len(), 1);
    store.shutdown().await.unwrap();
}

/// A source test (spec 4.4): the batch path of the index's task asks a read index of its own
/// (`Current::read_index`), never the copy as it is: no `catch_up(` and no `.follow()` there.
#[test]
fn the_batch_path_asks_a_read_index_and_never_the_copy() {
    let src = include_str!("../../node_index.rs");
    let run = &src[src.find("\nasync fn run(").expect("run")..];
    let run = &run[..run.find("\n}\n").expect("its end")];
    assert!(run.contains("shared.current.read_index()"));
    assert!(!run.contains("catch_up("), "no catch-up in the batch path");
    assert!(
        !run.contains(".follow()"),
        "no look at the copy in the batch path"
    );
    let reads = &src[src
        .find("\nasync fn read_identities(")
        .expect("read_identities")..];
    let reads = &reads[..reads.find("\n}\n").expect("its end")];
    assert!(!reads.contains("catch_up(") && !reads.contains(".follow()"));
}

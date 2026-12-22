//! #144 7d: the node index of a voting member that does not lead (spec-7d 4.3 to 4.6.1). One
//! replica plays it: test hooks make it take itself for a member that does not lead (and its
//! leader confirmations fail), and its read indexes of "the leader" are its own, through a source
//! that counts them and fails, as told, like the leader's answers over the peer transport.

use std::sync::atomic::{AtomicBool, AtomicUsize};

use torngat_members::leader::{Answer, Read};

use super::*;

/// Read indexes of `store`'s own leader (one replica: itself), counted, failing, slowed or held
/// when told: as a member that does not lead takes them from its leader.
#[derive(Default)]
pub(crate) struct Reads {
    store: Option<Store>,
    /// Read indexes asked for a batch ([`ReadIndexed::apply_read_index`]).
    pub asked: AtomicUsize,
    /// Reads of prefixes behind a read index (a build, an identity read).
    pub reads: AtomicUsize,
    /// Every read index fails (no leader, the leader does not answer).
    pub fail: AtomicBool,
    /// Reads of prefixes fail (but batches answer).
    pub fail_reads: AtomicBool,
    /// Each read of prefixes takes this long before it asks (a slow link to the leader).
    pub slow_reads: Mutex<Option<Duration>>,
    /// Each batch's read index takes this long before it asks (an election under way).
    pub slow_batches: Mutex<Option<Duration>>,
    /// The next batch's read index is held, before it is asked, until the test answers the
    /// sender it is sent.
    pub hold: Mutex<Option<oneshot::Sender<oneshot::Sender<()>>>>,
}

impl Reads {
    pub(crate) fn new(store: &Store) -> Arc<Self> {
        Arc::new(Self {
            store: Some(store.clone()),
            ..Self::default()
        })
    }

    async fn linearized(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(torngat_store::Linearized, u64), torngat_members::leader::ReadIndexError> {
        if self.fail.load(SeqCst) {
            return Err("no leader known".into());
        }
        let store = self.store.as_ref().ok_or("no store")?;
        let index = store.read_index().await?;
        let at = index.index();
        Ok((store.linearized(index, deadline).await?, at))
    }
}

/// Sleeps the duration in `slow`, if any.
async fn slowed(slow: &Mutex<Option<Duration>>) {
    let wait = *slow.lock().unwrap();
    if let Some(wait) = wait {
        tokio::time::sleep(wait).await;
    }
}

impl torngat_members::leader::ReadIndexed for Reads {
    fn apply_read_index(&self, deadline: tokio::time::Instant) -> Answer<'_, u64> {
        self.asked.fetch_add(1, SeqCst);
        let hold = self.hold.lock().unwrap().take();
        Box::pin(async move {
            if let Some(hold) = hold {
                let (release, released) = oneshot::channel();
                let _ = hold.send(release);
                let _ = released.await;
            }
            slowed(&self.slow_batches).await;
            Ok(self.linearized(deadline).await?.1)
        })
    }

    fn read_prefixes(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Answer<'_, Read> {
        self.reads.fetch_add(1, SeqCst);
        Box::pin(async move {
            slowed(&self.slow_reads).await;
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

/// The gaps between the read indexes the task asked (`faults.asked`, by its own clock), each at
/// least the floor; how many were asked.
fn assert_floor(faults: &Faults, floor: Duration) -> usize {
    let asked = faults.asked.lock().unwrap().clone();
    for w in asked.windows(2) {
        let gap = w[1] - w[0];
        assert!(gap >= floor, "{gap:?} between two read indexes: {asked:?}");
    }
    asked.len()
}

/// Case 33 (Q148 b): syncs back to back on a member that does not lead: two read indexes of the
/// leader are never asked less than 100 ms apart (its build, its batches and its identity reads
/// together, as its task asks them), and every sync is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_leaves_a_floor_between_read_indexes() {
    let (_dir, store) = store().await;
    let timing = Timing {
        identities_every: Duration::from_millis(150),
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
    let started = std::time::Instant::now();
    let mut answered = 0;
    while started.elapsed() < Duration::from_secs(2) {
        assert!(index.sync().await);
        answered += 1;
    }
    assert!(
        faults.identity_reads.load(SeqCst) > 2,
        "identity reads among them"
    );
    let asked = assert_floor(&faults, timing.floor);
    assert!(asked > 10, "{asked} read indexes");
    assert!(
        answered <= reads.asked.load(SeqCst),
        "one read index answers each sync here"
    );
    store.shutdown().await.unwrap();
}

/// Review round 1: the build that follows an identity read which differed (a rebuild) also keeps
/// the floor after that read's read index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebuild_after_an_identity_read_keeps_the_floor() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let timing = Timing {
        identities_every: Duration::from_millis(200),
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
    let identity = keys::node_identity(&n("n1")).unwrap();
    *faults.drop_once.lock().unwrap() = Some(identity.clone());
    store.delete(identity, Precondition::None).await.unwrap();
    until("rebuilt", Duration::from_secs(5), || {
        index.builds() > builds
    })
    .await;
    assert!(index.sync().await, "built again");
    assert_floor(&faults, timing.floor);
    store.shutdown().await.unwrap();
}

/// Review round 1, starvation: syncs that keep coming (several callers in a loop, each answered
/// at the floor) never hold back the identity read that is due, so a member that does not lead
/// does not stop serving once its last identity read is `identities_for` old.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syncs_that_keep_coming_do_not_starve_the_identity_read() {
    let (_dir, store) = store().await;
    let timing = Timing {
        identities_every: Duration::from_millis(300),
        identities_for: Duration::from_millis(1200),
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
    let before = faults.identity_reads.load(SeqCst);
    // A new sync every 2 ms, none waiting for the one before, and batches that take 30 ms: one
    // is always queued when the task looks.
    *reads.slow_batches.lock().unwrap() = Some(Duration::from_millis(30));
    let stop = Arc::new(AtomicBool::new(false));
    let caller = {
        let (index, stop) = (index.clone(), stop.clone());
        tokio::spawn(async move {
            while !stop.load(SeqCst) {
                let index = index.clone();
                tokio::spawn(async move { index.sync().await });
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    };
    let started = std::time::Instant::now();
    while started.elapsed() < timing.identities_for * 3 {
        assert_eq!(
            index.off_leader(),
            crate::leader::OffLeader::Serves,
            "after {:?}",
            started.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.store(true, SeqCst);
    caller.await.unwrap();
    assert!(
        faults.identity_reads.load(SeqCst) >= before + 5,
        "{} identity reads",
        faults.identity_reads.load(SeqCst) - before
    );
    store.shutdown().await.unwrap();
}

/// Review round 1, slow link (spec 4.6.1): an identity read that the leader does not answer is
/// given up within `IDENTITIES_READ` (1 s), so the batches it holds up wait at most that long
/// (plus the floor) and still answer; it rebuilds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_identity_read_holds_the_batches_less_than_their_bound() {
    let (_dir, store) = store().await;
    let timing = Timing {
        identities_every: Duration::from_millis(200),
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
    let builds = index.builds();
    *reads.slow_reads.lock().unwrap() = Some(Duration::from_secs(10));
    let before = faults.identity_reads.load(SeqCst);
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(4) {
        let asked = std::time::Instant::now();
        assert!(index.sync().await, "a sync answers");
        // 1 s of identity read and the floor, with room for a loaded machine: still under the
        // 3 s the read was given before its own bound.
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "a sync waited {:?}",
            asked.elapsed()
        );
    }
    assert!(faults.identity_reads.load(SeqCst) > before, "tried");
    assert_eq!(index.builds(), builds);
    store.shutdown().await.unwrap();
}

/// Review round 1: a build whose reads keep failing leaves the index unavailable between its
/// attempts, never "being built" (where streams would wait instead of ending): from the first
/// failure on, its status stays `Unavailable` until a read succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_keeps_failing_stays_unavailable() {
    let (_dir, store) = store().await;
    set_streams(&store, true).await;
    let faults = Arc::new(Faults::default());
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let reads = Reads::new(&store);
    reads.fail.store(true, SeqCst);
    let index = NodeIndex::start_reading(store.clone(), faults, reads.clone());
    let status = || index.shared.read().status;
    until("the first read failed", Duration::from_secs(3), || {
        status() == Status::Unavailable
    })
    .await;
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(3) {
        assert_eq!(
            status(),
            Status::Unavailable,
            "after {:?}",
            started.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(reads.reads.load(SeqCst) >= 3, "tried again");
    reads.fail.store(false, SeqCst);
    until("built", Duration::from_secs(5), || {
        status() == Status::Ready
    })
    .await;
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
            serde_json::to_vec(
                &other
                    .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
                    .unwrap(),
            )
            .unwrap(),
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
        index.view(&caller("n1"), &cert),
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
            ..crate::sync_service::SyncCtx::new(
                index.clone(),
                torngat_seam::Seam::serving(store.clone(), None),
            )
        },
        caller("n1"),
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    while !synced.state().compared() {
        synced.apply(down.recv().await.unwrap().unwrap()).unwrap();
    }
    let (store_reads, _) = store.op_counts();
    let (asked, prefix_reads) = (reads.asked.load(SeqCst), reads.reads.load(SeqCst));
    let r = tokio::time::timeout(Duration::from_secs(2), down.recv()).await;
    assert!(r.is_err(), "the stream stays: {r:?}");
    // The store counts a read at each `linearized`: one per read index this source applied, for
    // a batch or for a read of prefixes (an identity read), and nothing else (no `get`, no
    // `list`). The source counts a read index when it is asked and the store when it applies it:
    // the one under way when the window opened (the task asks one at a time) may be in the
    // store's count and not in the source's, hence the one more.
    let read_now = store.op_counts().0 - store_reads;
    let batches = reads.asked.load(SeqCst) - asked;
    let prefix_reads = reads.reads.load(SeqCst) - prefix_reads;
    assert!(batches >= 5, "about one read index per re-check: {batches}");
    assert!(
        read_now <= (batches + prefix_reads) as u64 + 1,
        "{read_now} store reads for {batches} batches and {prefix_reads} reads of prefixes"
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
    assert!(matches!(index.view(&caller("n1"), &cert), View::Wait));
    assert_eq!(index.off_leader(), OffLeader::NotCurrent);
    assert!(index.heartbeat(&n("n1"), &cert).await.is_none());
    *faults.leading.lock().unwrap() = None;
    assert!(index.sync().await);
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Ready(As::Follower)
    ));

    // Cut off: past 500 ms nothing is sent, past 2 s the stream ends as not current.
    reads.fail.store(true, SeqCst);
    let cut = std::time::Instant::now();
    until("behind", Duration::from_secs(2), || {
        matches!(index.view(&caller("n1"), &cert), View::Wait)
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
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Unavailable
    ));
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
    let value = serde_json::to_vec(
        &issued
            .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
            .unwrap(),
    )
    .unwrap();
    // At least 3 s, and on until both floors below are passed (#139: in a fixed 3 s a loaded
    // machine made 60 to 96 writes); the deadline only keeps a hang from running forever.
    let started = std::time::Instant::now();
    let mut writes = 0;
    while started.elapsed() < Duration::from_secs(3)
        || ((writes <= 100 || faults.identity_reads.load(SeqCst) <= 20)
            && started.elapsed() < Duration::from_secs(60))
    {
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
        index.view(&caller("n1"), &cert),
        View::Ready(As::Follower)
    ));
    // It takes itself for the leader; its first confirmation has not come yet.
    faults.follower.store(false, SeqCst);
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Ready(As::Follower)
    ));
    faults.not_leader.store(false, SeqCst);
    assert!(index.sync().await, "confirmed");
    let asked = reads.asked.load(SeqCst);
    assert!(matches!(
        index.view(&caller("n1"), &cert),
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

/// Case 2, review round 4: a stream opened on a replica that has just taken itself for the leader,
/// before its first confirmation (its index still serves as a fresh follower's), is not ended as
/// a leader's stream that would go on as a follower's: it goes on as the leader's once confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_opened_before_the_first_confirmation_goes_on() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    // No confirmation on a tick: the stream's own batch makes the first.
    let timing = Timing {
        every: Duration::from_secs(60),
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
    // Elected: it takes itself for the leader, not confirmed yet.
    faults.follower.store(false, SeqCst);
    faults.not_leader.store(false, SeqCst);
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Ready(As::Follower)
    ));
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Ready(As::Leader)
    ));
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

/// §6: the 5 s check of a stream served by the leader still reads the store
/// (`identity::check_enrolled`, through the serving program's handle since #144 S2-2); only a member
/// that does not lead checks its index instead.
#[test]
fn the_leaders_recheck_still_reads_the_store() {
    let src = include_str!("../../sync_service.rs");
    let at = src.find("_ = recheck.tick() =>").expect("the 5 s branch");
    let end = src[at..]
        .find("return out.finish(e).await;")
        .expect("its end");
    let branch = &src[at..at + end];
    let steps = [
        "if cx.index.believes_leader()",
        "identity::check_enrolled(&cx.seam, me, cert).await",
        "} else",
        "cx.index.recheck(me, cert).await",
    ];
    let mut from = 0;
    for step in steps {
        from += branch[from..]
            .find(step)
            .unwrap_or_else(|| panic!("the 5 s branch lacks {step:?} in its place: {branch}"));
    }
}

/// Case 15: a node revoked while a batch is under way (after its call, before the read index is
/// asked) is refused by the batch: the removal is committed before the index, so the index holds
/// it when it answers. Its open stream ends at the wake that applies the removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_revoked_during_a_batch_is_refused_or_ended() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    // The batch is held while the removal is written: with the production bounds (the heartbeat's
    // 2 s, the read index's 3 s) a slow disk let it give up before it was released (#139).
    let faults = Faults {
        timing: Some(unreachable_bounds()),
        ..Default::default()
    };
    let (_faults, reads, index) = follower(&store, faults).await;
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    let (held, hold) = oneshot::channel();
    *reads.hold.lock().unwrap() = Some(held);
    let check = {
        let (index, store, cert) = (index.clone(), store.clone(), cert.clone());
        tokio::spawn(async move {
            crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await
        })
    };
    // The batch is under way: its read index is not asked yet.
    let release = hold.await.unwrap();
    store
        .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    release.send(()).unwrap();
    let r = check.await.unwrap();
    assert_eq!(r.map_err(|s| s.code()), Err(tonic::Code::PermissionDenied));
    let end = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("ends")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::PermissionDenied);
    store.shutdown().await.unwrap();
}

/// Case 21, review round 1: a heartbeat's path is decided once, by its check. A replica that
/// takes itself for the leader while the check's batch is under way still gets the follower's
/// answer (`As::Follower`), so the handler counts nothing for liveness, though it now believes it
/// leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heartbeat_decides_its_path_once() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    assert_eq!(
        crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
            .await
            .unwrap(),
        (As::Follower, node_uid("n1"))
    );
    let (held, hold) = oneshot::channel();
    *reads.hold.lock().unwrap() = Some(held);
    let check = {
        let (index, store, cert) = (index.clone(), store.clone(), cert.clone());
        tokio::spawn(async move {
            crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await
        })
    };
    let release = hold.await.unwrap();
    // It takes itself for the leader now (not confirmed yet).
    faults.follower.store(false, SeqCst);
    assert!(index.believes_leader());
    release.send(()).unwrap();
    assert_eq!(
        check.await.unwrap().unwrap(),
        (As::Follower, node_uid("n1"))
    );
    store.shutdown().await.unwrap();
}

/// Case 16: an election in the middle of a batch (the read index does not come within its
/// bound): every call of the batch is refused as not current within the heartbeat's bound, none
/// answered from the copy, and nothing is read from the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_election_during_a_batch_refuses_the_batch() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    *reads.slow_batches.lock().unwrap() = Some(Duration::from_secs(30));
    let (store_reads, _) = store.op_counts();
    let node = n("n1");
    let started = std::time::Instant::now();
    let calls = futures::future::join_all(
        (0..10).map(|_| crate::service::heartbeat_check(&index, &store, &node, &cert)),
    )
    .await;
    for r in calls {
        let s = r.unwrap_err();
        assert!(
            s.metadata()
                .get(torngat_proto::leader::NOT_CURRENT)
                .is_some(),
            "{s:?}"
        );
    }
    assert!(
        started.elapsed() < HEARTBEAT_SYNC + Duration::from_secs(1),
        "within the bound: {:?}",
        started.elapsed()
    );
    assert_eq!(store.op_counts().0, store_reads, "no store read");
    store.shutdown().await.unwrap();
}

/// Case 10: a removed controller still running gets no read index (the peer gate refuses it:
/// `a_removed_member_is_refused_on_new_and_resumed_sessions`, `crates/peer`) and is no voter of
/// the membership: it is never current, serves nothing, and refuses as not current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_controller_is_never_current() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (faults, reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    faults.not_voter.store(true, SeqCst);
    reads.fail.store(true, SeqCst);
    assert!(!index.sync().await);
    assert_eq!(index.off_leader(), crate::leader::OffLeader::NotCurrent);
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Unavailable
    ));
    let s = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap_err();
    assert!(
        s.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    );
    let mut rx = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    let end = rx.recv().await.unwrap().unwrap_err();
    assert!(
        end.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    );
    store.shutdown().await.unwrap();
}

/// Case 20, review round 2: a fresh follower that takes over, is confirmed as the leader and is
/// deposed soon after (within the 3 s its follower half would still count) ends its streams as a
/// deposed leader does, naming the leader: the leader's confirmation cleared its follower half,
/// so it does not go on serving them as a follower.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_deposed_soon_after_it_took_over_ends_its_streams() {
    use crate::leader::{Known, Leading};
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (faults, _reads, index) = follower(&store, Faults::default()).await;
    // Fresh as a follower: its build and this batch each recorded a read index of the leader.
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    // It takes over and is confirmed.
    faults.follower.store(false, SeqCst);
    faults.not_leader.store(false, SeqCst);
    assert!(index.sync().await, "confirmed");
    assert!(matches!(
        index.view(&caller("n1"), &cert),
        View::Ready(As::Leader)
    ));
    // Deposed at once, well within 3 s of its last read index as a follower.
    *faults.leading.lock().unwrap() = Some(Leading::Other(Known {
        id: 2,
        node: Some(n("m2")),
        control: Some("192.0.2.2:7443".parse().unwrap()),
        api: None,
        join: None,
    }));
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let end = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("ends at the next confirmation")
        .unwrap()
        .unwrap_err();
    assert_eq!(
        end.metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .map(|v| v.to_str().unwrap()),
        Some("1"),
        "{end:?}"
    );
    assert!(
        end.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_none()
    );
    store.shutdown().await.unwrap();
}

/// Case 20, review round 3 (S1): a leader deposed whose confirmations only come late (it waits)
/// and whose identity read, due long since, makes its follower half fresh before its stream looks
/// again: the stream it served as the leader does not go on as a follower's, it ends naming the
/// leader (its node takes its stream again, and its heartbeats count for liveness at the leader).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leaders_stream_does_not_go_on_as_a_followers() {
    use crate::leader::{Known, Leading};
    let (_dir, store) = store().await;
    set_streams(&store, true).await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults {
        timing: Some(Timing {
            identities_every: Duration::from_millis(200),
            ..Timing::default()
        }),
        ..Default::default()
    });
    let index = NodeIndex::start_reading(store.clone(), faults.clone(), Reads::new(&store));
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
        index.view(&caller("n1"), &cert),
        View::Ready(As::Leader)
    ));
    // The identity read is due long since when it is deposed.
    tokio::time::sleep(Duration::from_millis(400)).await;
    *faults.leading.lock().unwrap() = Some(Leading::Other(Known {
        id: 2,
        node: Some(n("m2")),
        control: Some("192.0.2.2:7443".parse().unwrap()),
        api: None,
        join: None,
    }));
    faults.late.store(true, SeqCst);
    faults.follower.store(true, SeqCst);
    until("fresh as a follower", Duration::from_secs(5), || {
        matches!(index.view(&caller("n1"), &cert), View::Ready(As::Follower))
    })
    .await;
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .unwrap()
        .unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert_eq!(
        end.metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .map(|v| v.to_str().unwrap()),
        Some("1"),
        "{end:?}"
    );
    assert!(
        end.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_none()
    );
    store.shutdown().await.unwrap();
}

/// Review round 3 (N1): with the setting `leader`, a member that does not lead and is reached
/// anyway (the gate let the call through as the leader's, then it lost the lead) refuses a
/// heartbeat and a stream as before 7d: `UNAVAILABLE`, never marked not current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_setting_off_nothing_is_refused_as_not_current() {
    let (_dir, store) = store().await;
    set_streams(&store, false).await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults::default());
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let index = NodeIndex::start_reading(store.clone(), faults.clone(), Reads::new(&store));
    assert!(index.sync().await, "built");
    assert_eq!(index.off_leader(), crate::leader::OffLeader::Off);
    let not_current = |s: &tonic::Status| {
        s.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
    };
    let refused = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert!(!not_current(&refused), "{refused:?}");
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("ends")
        .unwrap()
        .unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert!(!not_current(&end), "{end:?}");
    store.shutdown().await.unwrap();
}

/// Whether `s` is the refusal of a member that does not lead and is not current for the call
/// (`UNAVAILABLE`, `torngat-not-current`, never the not-leader marker).
fn is_not_current(s: &tonic::Status) -> bool {
    s.code() == tonic::Code::Unavailable
        && s.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_some()
        && s.metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .is_none()
}

/// Member record `id`, of node `name`, of `kind` and in `state`.
async fn put_member(
    store: &Store,
    id: u64,
    name: &str,
    kind: torngat_api::node::MemberKind,
    state: torngat_api::node::MemberState,
) {
    let record = torngat_members::Record {
        node: n(name),
        kind,
        state,
        address: Some(std::net::SocketAddr::from(([192, 0, 2, 9], 7445))),
        spki_sha256: "cd".repeat(32),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    };
    store
        .put(
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&record).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// Case 44 (#144 7d-2, Q175 a): a member that does not lead serves no stream, and answers no
/// heartbeat, of a node that has a current member record, of either kind: it would name itself
/// as the leader a joining member must follow (#391). The call is refused as not current, and a
/// stream open when the record appears ends so; the node takes its stream from the leader. A
/// removed record is no member: the node is served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_serves_no_stream_to_a_member() {
    use torngat_api::node::{MemberKind, MemberState};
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
    // A standby being added: its open stream ends as not current.
    put_member(&store, 7, "n1", MemberKind::NonVoting, MemberState::Adding).await;
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await.expect("an end") {
                Ok(_) => {}
                Err(e) => return e,
            }
        }
    })
    .await
    .expect("ends once the record is in the index");
    assert!(is_not_current(&end), "{end:?}");
    // Its heartbeat and a new stream are refused so too, for each kind and current state.
    for (kind, state) in [
        (MemberKind::NonVoting, MemberState::Learner),
        (MemberKind::Controller, MemberState::Adding),
        (MemberKind::Controller, MemberState::Ready),
        (MemberKind::Controller, MemberState::Voter),
        (MemberKind::Controller, MemberState::Removing),
    ] {
        put_member(&store, 7, "n1", kind, state).await;
        let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await;
        assert!(
            r.as_ref().is_err_and(is_not_current),
            "{kind:?} {state:?}: {r:?}"
        );
        let mut rx = stream(
            &index,
            &store,
            "n1",
            cert.clone(),
            crate::service::STREAM_SYNC,
        );
        let first = rx.recv().await.unwrap();
        assert!(
            first.as_ref().is_err_and(is_not_current),
            "{kind:?} {state:?}: {first:?}"
        );
    }
    // Removed: no member any more, served again.
    put_member(
        &store,
        7,
        "n1",
        MemberKind::Controller,
        MemberState::Removed,
    )
    .await;
    crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

/// Q175 a under the lock a message is taken under (round 1, S1): a member record that reaches
/// the index while a follower's stream drains its queue ends that stream as not current at the
/// next message taken: nothing queued is sent once the record is in the index (on a cluster, the
/// member instruction that names this replica as the member's leader is queued then; here an
/// instance placed on the node just before the record stands for it). The same queue taken as
/// the leader's stream holds that message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_record_written_while_a_stream_drains_sends_nothing_more() {
    use crate::node_index::{As, Take};
    use torngat_api::node::{MemberKind, MemberState};
    use torngat_proto::v1::sync_down::Msg;
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, _reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let kinds: Vec<i32> = torngat_proto::sync::KNOWN_KINDS
        .iter()
        .map(|k| *k as i32)
        .collect();
    // Two streams of the node, one after the other, each compared, then the record.
    for served in [As::Leader, As::Follower] {
        let (tx, _rx) = mpsc::channel(crate::sync_service::SEND_QUEUE);
        let opened = index
            .open_stream(&caller("n1"), &cert, (&[], &kinds), &[], tx.downgrade())
            .unwrap();
        let plan =
            crate::sync_plan::plan(&opened.wanted, &[], &opened.declared, opened.compared).unwrap();
        let _answer = index
            .answer(&n("n1"), opened.stream, &[], plan, false, opened.compared)
            .unwrap();
        while let Take::Msg(_) = index.take(&n("n1"), opened.stream) {}
        // Queued while the stream drains: a change for the node, then the record.
        let name = if served == As::Leader {
            "i-leader"
        } else {
            "i-follower"
        };
        store
            .put(
                ikey(name),
                instance(name, Some("n1"), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
        put_member(&store, 7, "n1", MemberKind::NonVoting, MemberState::Adding).await;
        assert!(index.sync().await);
        match index.take_served(&n("n1"), opened.stream, served) {
            Take::Msg(d) if served == As::Leader => {
                assert!(matches!(d.msg, Some(Msg::Put(_))), "{d:?}");
            }
            Take::End(e) if served == As::Follower => assert!(is_not_current(&e), "{e:?}"),
            t => panic!("{served:?}: {t:?}"),
        }
        // Back to no member for the next stream.
        put_member(&store, 7, "n1", MemberKind::NonVoting, MemberState::Removed).await;
        assert!(index.sync().await);
    }
    store.shutdown().await.unwrap();
}

/// Round 2 (security should 2): the follow loop takes each message as the stream was served
/// (`take_served` with the served kind at its call site in `sync_service::follow`). A follower's
/// stream blocked on its full transport when its node becomes a member sends nothing more of
/// its queue than the transport held and the one message in flight; it ends as not current.
/// Taken as the leader's (the call site reverted to `take`), the whole queue would go out first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followers_stream_blocked_when_its_node_becomes_a_member_sends_nothing_more() {
    use crate::sync_service::SEND_QUEUE;
    use torngat_api::node::{MemberKind, MemberState};
    use torngat_proto::v1::sync_down::Msg;
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, _reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    let (tx, mut down) = mpsc::channel(SEND_QUEUE);
    let mut synced = torngat_agent::Synced::new();
    let pages: Vec<Result<torngat_proto::v1::SyncUp, tonic::Status>> =
        synced.open().into_iter().map(Ok).collect();
    tokio::spawn(crate::sync_service::run(
        crate::sync_service::SyncCtx {
            first_sync: crate::service::STREAM_SYNC,
            // The transport stays full while the record is written.
            send_wait: Duration::from_secs(60),
            ..crate::sync_service::SyncCtx::new(
                index.clone(),
                torngat_seam::Seam::serving(store.clone(), None),
            )
        },
        caller("n1"),
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    // Its comparison.
    loop {
        let d = down.recv().await.unwrap().unwrap();
        if matches!(d.msg, Some(Msg::Compared(_))) {
            break;
        }
    }
    // More changes than the transport holds: the loop blocks on it.
    let queued = 3 * SEND_QUEUE;
    for i in 0..queued {
        let name = format!("q{i}");
        store
            .put(
                ikey(&name),
                instance(&name, Some("n1"), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
    }
    assert!(index.sync().await);
    tokio::time::timeout(Duration::from_secs(10), async {
        while down.len() < SEND_QUEUE {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the transport full");
    put_member(&store, 7, "n1", MemberKind::NonVoting, MemberState::Adding).await;
    assert!(index.sync().await);
    let mut puts = 0;
    let end = loop {
        match down.recv().await.expect("an end") {
            Ok(d) if matches!(d.msg, Some(Msg::Put(_))) => puts += 1,
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert!(is_not_current(&end), "{end:?}");
    assert!(
        puts <= SEND_QUEUE + 1,
        "{puts} of {queued} sent after the record"
    );
    store.shutdown().await.unwrap();
}

/// Round 2 (security should 1): a member record that does not decode could be any node's, so a
/// controller that does not lead takes every node for a member while one is stored: it refuses
/// each node's stream and heartbeat as not current (`members.bad > 0`); the node takes its stream
/// from the leader. Once the record decodes again, the node is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undecodable_member_record_makes_every_node_a_member_for_a_follower() {
    use torngat_api::node::{MemberKind, MemberState};
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let (_faults, _reads, index) = follower(&store, Faults::default()).await;
    assert!(index.sync().await);
    crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap();
    store
        .put(
            torngat_members::record_key(9).unwrap(),
            b"not a member record".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(index.sync().await);
    let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &cert).await;
    assert!(r.as_ref().is_err_and(is_not_current), "{r:?}");
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    let first = rx.recv().await.unwrap();
    assert!(first.as_ref().is_err_and(is_not_current), "{first:?}");
    // Repaired (a record of another node that decodes): served again.
    put_member(
        &store,
        9,
        "n2",
        MemberKind::Controller,
        MemberState::Removed,
    )
    .await;
    assert!(index.sync().await);
    crate::service::heartbeat_check(&index, &store, &n("n1"), &cert)
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

/// Case 20: a leader deposed while the setting is `voters` ends the streams it served as the
/// leader with the refusal of a controller that does not lead (naming the leader), as before 7d:
/// never as not current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposed_leader_ends_its_streams() {
    use crate::leader::{Known, Leading};
    let (_dir, store) = store().await;
    set_streams(&store, true).await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_reading(store.clone(), faults.clone(), Reads::new(&store));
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
        index.view(&caller("n1"), &cert),
        View::Ready(As::Leader)
    ));
    *faults.leading.lock().unwrap() = Some(Leading::Other(Known {
        id: 2,
        node: Some(n("m2")),
        control: Some("192.0.2.2:7443".parse().unwrap()),
        api: None,
        join: None,
    }));
    faults.follower.store(true, SeqCst);
    faults.not_leader.store(true, SeqCst);
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .unwrap()
        .unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert_eq!(
        end.metadata()
            .get(torngat_proto::leader::NOT_LEADER)
            .map(|v| v.to_str().unwrap()),
        Some("1")
    );
    assert!(
        end.metadata()
            .get(torngat_proto::leader::NOT_CURRENT)
            .is_none()
    );
    store.shutdown().await.unwrap();
}

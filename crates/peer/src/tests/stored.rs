//! The roster of a running member, read from the member records of its own replica
//! ([`crate::StoredRoster`]), behind the gate.

use std::sync::atomic::AtomicBool;
use std::time::Instant;

use torngat_api::node::{MemberKind, MemberState};
use torngat_members::recovery::{OldVoter, OldVoterState, Recovery, RecoveryState, RefusedBy};
use torngat_members::{NewMember, Record};
use torngat_store::Precondition;
use torngat_store::testnet::TestNet;

use super::sockets::get;
use super::*;
use crate::StoredRoster;
use crate::auth::{Call, Refusal};
use crate::listen::PeerListener;
use crate::members::{Records, Roster};

fn at(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap()
}

fn address(k: u8) -> SocketAddr {
    SocketAddr::new(ip(k), 7445)
}

fn new(cred: &Cred, kind: MemberKind, k: u8) -> NewMember {
    NewMember {
        node: cred.node.clone(),
        kind,
        address: Some(address(k)),
        spki_sha256: cred.spki(),
    }
}

/// Waits (up to 10 s) until `roster` shows what `want` accepts.
async fn shows(roster: &StoredRoster, what: &str, want: impl Fn(&[Member]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if roster.members().is_some_and(|m| want(&m)) {
            return;
        }
        assert!(Instant::now() < deadline, "the roster never showed {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn certs(c: &Cluster, cred: &Cred) -> Vec<CertificateDer<'static>> {
    chain(&c.ca, &cred.issued)
}

/// One replica (id 1, the only voter) with the first member's record.
async fn solo_store(net: &TestNet, dir: &TempDir, first: &Cred) -> Store {
    let s = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        net.factory(1),
    )
    .await
    .unwrap();
    net.register(1, s.raft().clone());
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    torngat_members::init_first(&s, new(first, MemberKind::Controller, 1), at(0))
        .await
        .unwrap();
    torngat_members::pin(&s, 1, &first.spki()).await.unwrap();
    s
}

/// The gate with the stored roster: the first member (a controller voter) may make every call; a
/// node without a record, with a record left out (no address, unreadable) or whose pinned key is
/// another is refused; a member in its records is taken only once in Raft's membership, a non-voting one
/// for a read index alone, a member being removed still, and a removed one never again. A record
/// changed in the store changes what the gate decides once it is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_takes_its_members_from_the_stored_records() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2, n3, n4) = (
        Cred::new(&c.ca, "c1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "n3", now),
        Cred::new(&c.ca, "n4", now),
    );
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let roster = StoredRoster::start(store.clone());
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock());
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let first = roster.members().unwrap().by_id(1).unwrap().clone();
    assert_eq!(
        first,
        Member {
            id: 1,
            node: c1.node.clone(),
            address: address(1),
            spki_sha256: c1.spki(),
            kind: Kind::Controller,
            removed: false,
            learns: false,
            removing: false,
        }
    );
    for call in [Call::Append, Call::Vote, Call::ReadIndex] {
        assert_eq!(gate.admit(Some(&certs(&c, &c1)), call).unwrap().id, 1);
    }

    // No record.
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex),
        Err(Refusal::NotMember)
    );
    // A record, not yet in Raft's membership.
    let id2 = torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    assert_eq!(id2, 2);
    torngat_members::pin(&store, id2, &n2.spki()).await.unwrap();
    shows(&roster, "member 2", |m| {
        m.by_id(2).is_some_and(|m| m.spki_sha256 == n2.spki())
    })
    .await;
    assert_eq!(
        roster.members().unwrap().by_id(2).unwrap().kind,
        Kind::Standby
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex),
        Err(Refusal::NotInMembership)
    );
    // In Raft's membership as a learner: a read index only, as a non-voting member.
    store
        .raft()
        .add_learner(2, Node::default(), false)
        .await
        .unwrap();
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex)
            .unwrap()
            .id,
        2
    );
    for call in [Call::Append, Call::Vote, Call::Snapshot] {
        assert_eq!(
            gate.admit(Some(&certs(&c, &n2)), call),
            Err(Refusal::NotAllowed)
        );
    }
    // Being removed: still a member until removed.
    torngat_members::set_state(
        &store,
        2,
        &[MemberState::Adding],
        MemberState::Removing,
        at(2),
    )
    .await
    .unwrap();
    torngat_members::set_state(
        &store,
        2,
        &[MemberState::Removing],
        MemberState::Removed,
        at(3),
    )
    .await
    .unwrap();
    shows(&roster, "member 2 removed", |m| {
        m.by_id(2).is_some_and(|m| m.removed)
    })
    .await;
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex),
        Err(Refusal::Removed)
    );

    // Another key pinned than the certificate's.
    let id3 = torngat_members::create(&store, &new(&n3, MemberKind::NonVoting, 3), at(4))
        .await
        .unwrap();
    torngat_members::pin(&store, id3, &n4.spki()).await.unwrap();
    shows(&roster, "member 3", |m| {
        m.by_id(id3).is_some_and(|m| m.spki_sha256 == n4.spki())
    })
    .await;
    assert_eq!(
        gate.admit(Some(&certs(&c, &n3)), Call::ReadIndex),
        Err(Refusal::KeyChanged)
    );

    // A record without an address, and one that does not decode, are left out: not members.
    let mut no_address = new(&n4, MemberKind::NonVoting, 4);
    no_address.address = None;
    let id4 = torngat_members::create(&store, &no_address, at(5))
        .await
        .unwrap();
    store
        .put(
            torngat_members::record_key(id4 + 1).unwrap(),
            b"{}".to_vec(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    // A later record (written directly: the unreadable one stops creation), so that the roster
    // has read past both.
    let marker = Cred::new(&c.ca, "marker", now);
    let marker_record = Record {
        node: marker.node.clone(),
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        address: Some(address(9)),
        spki_sha256: marker.spki(),
        since: at(6),
        keys_sent: None,
    };
    store
        .put(
            torngat_members::record_key(id4 + 2).unwrap(),
            torngat_members::encode(&marker_record).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    shows(&roster, "the marker", |m| m.by_id(id4 + 2).is_some()).await;
    let members = roster.members().unwrap();
    assert!(members.by_id(id4).is_none() && members.by_id(id4 + 1).is_none());
    // What it left out, of the same view: a record that could not be read (or had no address).
    let (_, left_out) = roster.members_with_left_out().unwrap();
    assert_eq!(*left_out, crate::LeftOut { unreadable: true });
    assert_eq!(
        gate.admit(Some(&certs(&c, &n4)), Call::ReadIndex),
        Err(Refusal::NotMember)
    );

    // A change of kind, as a later change would make it, is what the gate decides from once
    // applied: member 1 made non-voting may no longer append.
    let v = store
        .get(&torngat_members::record_key(1).unwrap())
        .await
        .unwrap()
        .unwrap();
    let mut r = torngat_members::decode(&v.value).unwrap();
    r.kind = MemberKind::NonVoting;
    store
        .put(
            torngat_members::record_key(1).unwrap(),
            torngat_members::encode(&r).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
    shows(&roster, "member 1 non-voting", |m| {
        m.by_id(1).is_some_and(|m| m.kind == Kind::Standby)
    })
    .await;
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotAllowed)
    );
    gate.admit(Some(&certs(&c, &c1)), Call::ReadIndex).unwrap();

    // Once the store has closed, the roster tells nothing: every call is refused.
    store.shutdown().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while roster.members().is_some() {
        assert!(Instant::now() < deadline, "the roster outlived its store");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A replica's roster shows what that replica applied, never what only the leader has: a removal
/// written while a follower is cut off is not seen there until it catches up; the leader's roster
/// shows it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_sees_a_change_only_once_it_applied_it() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let s = Store::open(
            d.path(),
            id,
            torngat_store::default_config(),
            net.factory(id),
        )
        .await
        .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0]
        .initialize((1..=3).map(|id| (id, Node::default())).collect())
        .await
        .unwrap();
    // The leader once it has committed a write of its own term: a leader just elected may lose
    // the election's aftermath to another one and answer its first write `NotLeader { leader:
    // None }` on a loaded machine (#139).
    let settled = torngat_store::Key::new("test", ["settled"]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let leader = loop {
        if let Some(l) = stores.iter().find(|s| s.raft().is_leader())
            && l.put(settled.clone(), b"1".to_vec(), Precondition::None)
                .await
                .is_ok()
        {
            break l.clone();
        }
        assert!(Instant::now() < deadline, "no leader commits a write");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    torngat_members::init_first(&leader, new(&c1, MemberKind::Controller, 1), at(0))
        .await
        .unwrap();
    let id = torngat_members::create(&leader, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    torngat_members::pin(&leader, id, &n2.spki()).await.unwrap();
    let rosters: Vec<_> = stores
        .iter()
        .map(|s| StoredRoster::start(s.clone()))
        .collect();
    for r in &rosters {
        shows(r, "member 2", |m| m.by_id(id).is_some_and(|m| !m.removed)).await;
    }
    let (fi, follower) = stores
        .iter()
        .enumerate()
        .find(|(_, s)| s.id() != leader.id())
        .unwrap();
    net.isolate(follower.id());
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&leader, id, &[from], to, at(2))
            .await
            .unwrap();
    }
    let li = stores.iter().position(|s| s.id() == leader.id()).unwrap();
    shows(&rosters[li], "the removal on the leader", |m| {
        m.by_id(id).is_some_and(|m| m.removed)
    })
    .await;
    // The follower has not applied it: its roster still shows the member as it was.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!rosters[fi].members().unwrap().by_id(id).unwrap().removed);
    net.heal();
    shows(&rosters[fi], "the removal on the follower", |m| {
        m.by_id(id).is_some_and(|m| m.removed)
    })
    .await;
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// A read that fails is tried again after a short wait, with no change in the records to wake it:
/// everything is refused meanwhile, and the records are back once a read succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_is_tried_again_without_a_change() {
    let c = Cluster::new();
    let c1 = Cred::new(&c.ca, "c1", OffsetDateTime::now_utc());
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let real = StoredRoster::local_read(store.clone());
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let read: crate::stored::Read = Arc::new(move || {
        if counted.fetch_add(1, Ordering::SeqCst) < 3 {
            Err("a read that fails".into())
        } else {
            real()
        }
    });
    let watch = store.watch(torngat_members::records_prefix().unwrap());
    let roster = StoredRoster::start_reading(Some(watch), read);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(roster.members().is_none(), "refused while reads fail");
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    assert!(calls.load(Ordering::SeqCst) >= 4);
    store.shutdown().await.unwrap();
}

/// Once the task that keeps the roster has ended, by a panic too, the roster refuses everything:
/// its last copy is not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roster_whose_task_ended_refuses_everything() {
    let roster = Arc::new(StoredRoster::default());
    roster.set(Some(Vec::new()));
    assert!(roster.members().is_some());
    let guard = crate::stored::RefuseOnEnd(roster.clone());
    let task = tokio::spawn(async move {
        let _guard = guard;
        panic!("the task that keeps the roster fails");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert!(roster.members().is_none());
}
/// A caller whose record this replica has applied, but which its roster's copy does not show yet
/// (the task that keeps it has not read since), is taken: on a miss, once this replica knows
/// voters, the gate reads the records again and decides again from them. The read is bounded: a
/// caller with no record calling in a loop makes at most one read per `MIN_REFRESH`, and misses at
/// once share one read. The bootstrap rule is not touched (this replica knows voters).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_miss_reads_the_records_again_once() {
    use crate::Who;
    use crate::stored::MIN_REFRESH;
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2, n9) = (
        Cred::new(&c.ca, "c1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "n9", now),
    );
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    // A roster read once, at its start, whose task is never woken again (its watch is on a
    // prefix nothing writes): every later read is a refresh, counted.
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let read: crate::stored::Read = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        real()
    });
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster = StoredRoster::start_reading(Some(quiet), read);
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    // Member 2 made, and a learner, after that read.
    let id2 = torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    torngat_members::pin(&store, id2, &n2.spki()).await.unwrap();
    store
        .raft()
        .add_learner(id2, Node::default(), false)
        .await
        .unwrap();
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock());
    let n2_certs = certs(&c, &n2);
    // The copy alone does not know it.
    assert_eq!(
        gate.admit(Some(&n2_certs), Call::ReadIndex),
        Err(Refusal::NotMember)
    );
    tokio::time::sleep(MIN_REFRESH).await;
    let before = reads.load(Ordering::SeqCst);
    let mut who = Who::Unknown;
    let caller = gate
        .admit_refreshing(Some(&n2_certs), Call::ReadIndex, &mut who)
        .await
        .unwrap();
    assert_eq!(caller.id, 2);
    assert_eq!(reads.load(Ordering::SeqCst), before + 1, "one read");
    // Now in the copy: no read.
    gate.admit_refreshing(Some(&n2_certs), Call::ReadIndex, &mut who)
        .await
        .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), before + 1);

    // A certificate of no member, in a loop: at most one read per MIN_REFRESH.
    let n9_certs = certs(&c, &n9);
    let from = reads.load(Ordering::SeqCst);
    let started = Instant::now();
    for _ in 0..200 {
        let r = gate
            .admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
            .await;
        assert_eq!(r, Err(Refusal::NotMember));
    }
    let bound = started.elapsed().as_millis() / MIN_REFRESH.as_millis() + 1;
    let made = reads.load(Ordering::SeqCst) - from;
    assert!(made as u128 <= bound, "{made} reads, at most {bound}");

    // Misses at once wait for one read: on a roster whose reads start at most once an hour, so
    // that only the first miss can start one, however slow the machine.
    let once = counted_roster(&store, Duration::from_secs(3600), None);
    shows(&once.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate = Authority::new(store.clone(), c.uid, once.roster.clone()).with_clock(c.skew.clock());
    let from = once.reads.load(Ordering::SeqCst);
    let misses = (0..20).map(|_| async {
        let mut who = Who::Unknown;
        gate.admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
            .await
    });
    for r in futures::future::join_all(misses).await {
        assert_eq!(r, Err(Refusal::NotMember));
    }
    assert_eq!(
        once.reads.load(Ordering::SeqCst),
        from + 1,
        "one read for all"
    );
    store.shutdown().await.unwrap();
}

/// A roster read by a counted read (slowed down while `slow` is set), whose task is never woken
/// again (its watch is on a prefix nothing writes), and whose refreshes start a read at most once
/// per `every`.
struct Counted {
    roster: Arc<StoredRoster>,
    reads: Arc<AtomicUsize>,
}

fn counted_roster(store: &Store, every: Duration, slow: Option<Arc<AtomicBool>>) -> Counted {
    counted_roster_with(store, every, slow, None)
}

/// [`counted_roster`], its refreshes first waiting for `caught_up` (at most its bound).
fn counted_roster_with(
    store: &Store,
    every: Duration,
    slow: Option<Arc<AtomicBool>>,
    caught_up: Option<(crate::stored::CaughtUp, Duration)>,
) -> Counted {
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let read: crate::stored::Read = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        if slow.as_ref().is_some_and(|s| s.load(Ordering::SeqCst)) {
            std::thread::sleep(Duration::from_millis(500));
        }
        real()
    });
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    Counted {
        roster: StoredRoster::start_reading_with(Some(quiet), read, every, caught_up),
        reads,
    }
}

/// Waits (up to 10 s) until `reads` is at least `n`.
async fn reads_reach(reads: &AtomicUsize, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while reads.load(Ordering::SeqCst) < n {
        assert!(Instant::now() < deadline, "no read started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A miss whose caller gives up during the read (its call reset: its future dropped) still counts
/// as the read started: the next miss, within the interval, starts none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_started_counts_also_when_its_caller_gives_up() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let slow = Arc::new(AtomicBool::new(false));
    let r = counted_roster(&store, Duration::from_secs(3600), Some(slow.clone()));
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, r.roster.clone()).with_clock(c.skew.clock()));
    let n9_certs = certs(&c, &n9);
    slow.store(true, Ordering::SeqCst);
    let from = r.reads.load(Ordering::SeqCst);
    let (g, certs9) = (gate.clone(), n9_certs.clone());
    let first = tokio::spawn(async move {
        let mut who = crate::Who::Unknown;
        g.admit_refreshing(Some(&certs9), Call::ReadIndex, &mut who)
            .await
    });
    reads_reach(&r.reads, from + 1).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let mut who = crate::Who::Unknown;
    let second = gate
        .admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
        .await;
    assert_eq!(second, Err(Refusal::NotMember));
    assert_eq!(r.reads.load(Ordering::SeqCst), from + 1, "no second read");
    store.shutdown().await.unwrap();
}

/// Once the task that keeps the roster has ended, a refresh stores nothing, also one whose read
/// was in progress then, and starts no read: every call through the gate and every source
/// address before TLS is refused, a member's too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_roster_stays_refusing_after_a_refresh() {
    let c = Cluster::new();
    let c1 = Cred::new(&c.ca, "c1", OffsetDateTime::now_utc());
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let slow = Arc::new(AtomicBool::new(false));
    let r = counted_roster(&store, Duration::ZERO, Some(slow.clone()));
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate = Authority::new(store.clone(), c.uid, r.roster.clone()).with_clock(c.skew.clock());
    // A refresh in progress (its read slowed down) when the task ends.
    slow.store(true, Ordering::SeqCst);
    let from = r.reads.load(Ordering::SeqCst);
    let roster = r.roster.clone();
    let in_flight = tokio::spawn(async move { roster.refresh().await });
    reads_reach(&r.reads, from + 1).await;
    let guard = crate::stored::RefuseOnEnd(r.roster.clone());
    let task = tokio::spawn(async move {
        let _guard = guard;
        panic!("the task that keeps the roster fails");
    });
    assert!(task.await.unwrap_err().is_panic());
    in_flight.await.unwrap();
    assert!(
        r.roster.members().is_none(),
        "the read in flight stored nothing"
    );
    // Misses now: refused, and no read started.
    slow.store(false, Ordering::SeqCst);
    let reads = r.reads.load(Ordering::SeqCst);
    let mut who = crate::Who::Unknown;
    for _ in 0..3 {
        let got = gate
            .admit_refreshing(Some(&certs(&c, &c1)), Call::ReadIndex, &mut who)
            .await;
        assert_eq!(got, Err(Refusal::Unavailable));
        assert!(!gate.admits_source(ip(1)));
    }
    assert_eq!(r.reads.load(Ordering::SeqCst), reads, "no read");
    assert!(r.roster.members().is_none());
    store.shutdown().await.unwrap();
}

/// A wait for the membership to be applied that never ends.
fn never() -> crate::stored::CaughtUp {
    Arc::new(|| Box::pin(std::future::pending()))
}

/// A wait for the membership to be applied that ends once `done` is set.
fn until_set(done: Arc<AtomicBool>) -> crate::stored::CaughtUp {
    Arc::new(move || {
        let done = done.clone();
        Box::pin(async move {
            while !done.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    })
}

/// A refresh waits for the store to apply its membership before it reads: a wait that ends lets
/// the read see the records applied by then; a wait that never ends is cut at its bound, and the
/// read is made then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_reads_once_the_membership_is_applied_or_at_its_bound() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;

    // A wait that ends when told: no read before, the read after sees member 2.
    let done = Arc::new(AtomicBool::new(false));
    let r = counted_roster_with(
        &store,
        Duration::ZERO,
        None,
        Some((until_set(done.clone()), Duration::from_secs(3600))),
    );
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    let from = r.reads.load(Ordering::SeqCst);
    let roster = r.roster.clone();
    let refresh = tokio::spawn(async move { roster.refresh().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        r.reads.load(Ordering::SeqCst),
        from,
        "no read while it waits"
    );
    done.store(true, Ordering::SeqCst);
    refresh.await.unwrap();
    assert_eq!(r.reads.load(Ordering::SeqCst), from + 1);
    assert!(r.roster.members().unwrap().by_id(2).is_some());

    // A wait that never ends: cut at its bound, then the read.
    let bound = Duration::from_millis(300);
    let r = counted_roster_with(&store, Duration::ZERO, None, Some((never(), bound)));
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let from = r.reads.load(Ordering::SeqCst);
    let started = Instant::now();
    r.roster.refresh().await;
    assert!(started.elapsed() >= bound, "{:?}", started.elapsed());
    assert_eq!(r.reads.load(Ordering::SeqCst), from + 1);
    store.shutdown().await.unwrap();
}

/// The source filter decides at once, from the copy, while a refresh waits (for ever, here) for
/// the membership to be applied: a member's address is taken, a stranger's refused, and the
/// strangers start no read meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_source_filter_never_waits_for_a_refresh() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let r = counted_roster_with(
        &store,
        Duration::ZERO,
        None,
        Some((never(), Duration::from_secs(3600))),
    );
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, r.roster.clone()).with_clock(c.skew.clock()));
    let from = r.reads.load(Ordering::SeqCst);
    // A miss whose refresh waits for ever, holding the refresh.
    let (g, n9_certs) = (gate.clone(), certs(&c, &n9));
    let waiting = tokio::spawn(async move {
        let mut who = crate::Who::Unknown;
        g.admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    for _ in 0..1000 {
        assert!(!gate.admits_source(ip(9)), "a stranger");
        assert!(gate.admits_source(ip(1)), "a member");
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(r.reads.load(Ordering::SeqCst), from, "no read meanwhile");
    assert!(!waiting.is_finished());
    waiting.abort();
    store.shutdown().await.unwrap();
}

/// A read still running after its caller gave up keeps any other from starting, also once the
/// interval has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_still_running_keeps_another_from_starting() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let slow = Arc::new(AtomicBool::new(false));
    let every = Duration::from_millis(50);
    let r = counted_roster(&store, every, Some(slow.clone()));
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, r.roster.clone()).with_clock(c.skew.clock()));
    let n9_certs = certs(&c, &n9);
    slow.store(true, Ordering::SeqCst);
    let from = r.reads.load(Ordering::SeqCst);
    let (g, first_certs) = (gate.clone(), n9_certs.clone());
    let first = tokio::spawn(async move {
        let mut who = crate::Who::Unknown;
        g.admit_refreshing(Some(&first_certs), Call::ReadIndex, &mut who)
            .await
    });
    reads_reach(&r.reads, from + 1).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    // Past the interval, the first read (500 ms) still running.
    tokio::time::sleep(every * 2).await;
    let mut who = crate::Who::Unknown;
    let second = gate
        .admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
        .await;
    assert_eq!(second, Err(Refusal::NotMember));
    assert_eq!(r.reads.load(Ordering::SeqCst), from + 1, "no second read");
    store.shutdown().await.unwrap();
}

/// A wait for the membership that panics the first time it is asked (it is awaited inside the
/// refresh: the refresh's task panics with it), then returns at once.
fn panics_once() -> crate::stored::CaughtUp {
    let first = Arc::new(AtomicBool::new(true));
    Arc::new(move || {
        let panics = first.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            assert!(!panics, "a refresh that panics (expected by this test)");
        })
    })
}

/// #205 C2a: the source filter's background refresh frees its flag however it ends: after one
/// that panicked, the next miss starts a refresh (and its read). Before, the flag stayed set and
/// no miss of the source filter ever refreshed again. (A read that panics does not panic the
/// refresh: `spawn_blocking` gives it back as an error; the wait for the membership is awaited in
/// the refresh itself.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_background_refresh_that_panics_frees_its_flag() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let c1 = Cred::new(&c.ca, "c1", now);
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let r = counted_roster_with(
        &store,
        Duration::ZERO,
        None,
        Some((panics_once(), Duration::from_secs(3600))),
    );
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, r.roster.clone()).with_clock(c.skew.clock()));
    let from = r.reads.load(Ordering::SeqCst);
    // The first miss: its refresh panics before it reads. The flag is set when the miss returns, so
    // it is free only once that refresh ended.
    assert!(!gate.admits_source(ip(9)));
    let deadline = Instant::now() + Duration::from_secs(60);
    while r.roster.soon_running() {
        assert!(Instant::now() < deadline, "the flag was never freed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(r.reads.load(Ordering::SeqCst), from, "no read: it panicked");
    // The next miss starts a refresh, which reads.
    assert!(!gate.admits_source(ip(9)));
    reads_reach(&r.reads, from + 1).await;
    store.shutdown().await.unwrap();
}

/// #205 C2c: a read of the records that never returns does not hold later misses: the refresh
/// that started it waits for it at most `REFRESH_READ_WAIT` (2 s) and ends, keeping the copy;
/// a second miss then returns within its bound, decided from the copy, and starts no read while
/// the first runs. Before, the first refresh held its lock for as long as its read ran, and the
/// second miss waited for it: for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_never_returns_does_not_hold_later_misses() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let blocked = Arc::new(AtomicBool::new(false));
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Arc::new(std::sync::Mutex::new(wait));
    let read: crate::stored::Read = {
        let (reads, blocked) = (reads.clone(), blocked.clone());
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            if blocked.load(Ordering::SeqCst) {
                let _ = wait.lock().unwrap().recv();
            }
            real()
        })
    };
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster = StoredRoster::start_reading_with(Some(quiet), read, Duration::ZERO, None);
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock()));
    let n9_certs = certs(&c, &n9);
    blocked.store(true, Ordering::SeqCst);
    let from = reads.load(Ordering::SeqCst);
    let miss = |g: Arc<Authority>, certs: Vec<CertificateDer<'static>>| async move {
        let mut who = crate::Who::Unknown;
        g.admit_refreshing(Some(&certs), Call::ReadIndex, &mut who)
            .await
    };
    let first = tokio::spawn(miss(gate.clone(), n9_certs.clone()));
    reads_reach(&reads, from + 1).await;
    let started = Instant::now();
    let second = tokio::time::timeout(
        crate::stored::REFRESH_READ_WAIT * 3,
        miss(gate.clone(), n9_certs.clone()),
    )
    .await;
    assert_eq!(second, Ok(Err(Refusal::NotMember)), "decided from the copy");
    assert!(
        started.elapsed() <= crate::stored::REFRESH_READ_WAIT + Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(first.await.unwrap(), Err(Refusal::NotMember));
    assert_eq!(
        reads.load(Ordering::SeqCst),
        from + 1,
        "no read while one runs"
    );
    // The member still decided from the copy meanwhile.
    let mut who = crate::Who::Unknown;
    assert!(
        gate.admit_refreshing(Some(&certs(&c, &c1)), Call::ReadIndex, &mut who)
            .await
            .is_ok()
    );
    release.send(()).unwrap();
    store.shutdown().await.unwrap();
}

/// #205 C2c, round 1: while a read that never returns runs, later misses are not held by the
/// wait for the membership either. The store never reports its membership applied (each refresh
/// would wait its whole bound, here 2 s, before it reads); the first miss waits that, starts the
/// read, which never returns, and ends at its bound. Three misses then, at once, each return at
/// once, decided from the copy, and no read starts. Before, each waited the whole bound in turn
/// on the lock (6 s for the third), with no overall bound as more came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_still_running_holds_no_later_miss_for_its_wait() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let blocked = Arc::new(AtomicBool::new(false));
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Arc::new(std::sync::Mutex::new(wait));
    let read: crate::stored::Read = {
        let (reads, blocked) = (reads.clone(), blocked.clone());
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            if blocked.load(Ordering::SeqCst) {
                let _ = wait.lock().unwrap().recv();
            }
            real()
        })
    };
    let never: crate::stored::CaughtUp = Arc::new(|| Box::pin(futures::future::pending()));
    let bound = crate::stored::CATCH_UP;
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster =
        StoredRoster::start_reading_with(Some(quiet), read, Duration::ZERO, Some((never, bound)));
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock()));
    let n9_certs = certs(&c, &n9);
    blocked.store(true, Ordering::SeqCst);
    let from = reads.load(Ordering::SeqCst);
    let miss = |g: Arc<Authority>, certs: Vec<CertificateDer<'static>>| async move {
        let mut who = crate::Who::Unknown;
        g.admit_refreshing(Some(&certs), Call::ReadIndex, &mut who)
            .await
    };
    assert_eq!(
        miss(gate.clone(), n9_certs.clone()).await,
        Err(Refusal::NotMember)
    );
    assert_eq!(reads.load(Ordering::SeqCst), from + 1, "the read started");
    let started = Instant::now();
    let later: Vec<_> = (0..3)
        .map(|_| tokio::spawn(miss(gate.clone(), n9_certs.clone())))
        .collect();
    for m in later {
        assert_eq!(
            m.await.unwrap(),
            Err(Refusal::NotMember),
            "decided from the copy"
        );
    }
    assert!(
        started.elapsed() < bound,
        "the later misses waited {:?}",
        started.elapsed()
    );
    assert_eq!(
        reads.load(Ordering::SeqCst),
        from + 1,
        "no read while one runs"
    );
    release.send(()).unwrap();
    store.shutdown().await.unwrap();
}

/// #205 C2c, round 2: misses at once are answered by one refresh, however many. The store never
/// reports its membership applied (each refresh waits its whole bound before it reads) and its
/// reads return. Four misses at once: the first refresh waits its bound and reads; the others,
/// which waited on the lock for it, then return at once, decided from the copy it left. Before,
/// a refresh's time was its start, so each later miss found it more than `MIN_REFRESH` old and
/// waited the whole bound again in turn (four bounds for the last) and read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn misses_at_once_are_answered_by_one_refresh() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let read: crate::stored::Read = {
        let reads = reads.clone();
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            real()
        })
    };
    let never: crate::stored::CaughtUp = Arc::new(|| Box::pin(futures::future::pending()));
    let bound = Duration::from_secs(1);
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster = StoredRoster::start_reading_with(
        Some(quiet),
        read,
        crate::stored::MIN_REFRESH,
        Some((never, bound)),
    );
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock()));
    let n9_certs = certs(&c, &n9);
    let from = reads.load(Ordering::SeqCst);
    let started = Instant::now();
    let misses: Vec<_> = (0..4)
        .map(|_| {
            let (g, certs) = (gate.clone(), n9_certs.clone());
            tokio::spawn(async move {
                let mut who = crate::Who::Unknown;
                g.admit_refreshing(Some(&certs), Call::ReadIndex, &mut who)
                    .await
            })
        })
        .collect();
    for m in misses {
        assert_eq!(
            m.await.unwrap(),
            Err(Refusal::NotMember),
            "decided from the copy"
        );
    }
    assert!(
        started.elapsed() < bound * 2,
        "the last miss waited {:?}",
        started.elapsed()
    );
    assert_eq!(reads.load(Ordering::SeqCst), from + 1, "one read for all");
    store.shutdown().await.unwrap();
}

/// #205 C2c, round 3: a miss that asks after a refresh's read began is not answered by that read,
/// which may not hold a record applied before the miss asked: it starts a refresh of its own and
/// is taken. The first read takes its rows at once, then is held 300 ms (more than
/// `MIN_REFRESH`); member 2 is made meanwhile, and its miss asks then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_miss_after_a_read_began_reads_again() {
    use crate::Who;
    use crate::stored::MIN_REFRESH;
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2, n9) = (
        Cred::new(&c.ca, "c1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "n9", now),
    );
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let real = StoredRoster::local_read(store.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(AtomicBool::new(false));
    let read: crate::stored::Read = {
        let (reads, held) = (reads.clone(), held.clone());
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            let rows = real();
            if held.swap(false, Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(300));
            }
            rows
        })
    };
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster = StoredRoster::start_reading(Some(quiet), read);
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate =
        Arc::new(Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock()));
    tokio::time::sleep(MIN_REFRESH).await;
    held.store(true, Ordering::SeqCst);
    let from = reads.load(Ordering::SeqCst);
    let first = {
        let (g, certs) = (gate.clone(), certs(&c, &n9));
        tokio::spawn(async move {
            let mut who = Who::Unknown;
            g.admit_refreshing(Some(&certs), Call::ReadIndex, &mut who)
                .await
        })
    };
    reads_reach(&reads, from + 1).await;
    let id2 = torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    torngat_members::pin(&store, id2, &n2.spki()).await.unwrap();
    store
        .raft()
        .add_learner(id2, Node::default(), false)
        .await
        .unwrap();
    let mut who = Who::Unknown;
    let caller = gate
        .admit_refreshing(Some(&certs(&c, &n2)), Call::ReadIndex, &mut who)
        .await
        .map(|c| c.id);
    assert_eq!(caller, Ok(2), "taken after a read of its own");
    assert_eq!(first.await.unwrap(), Err(Refusal::NotMember));
    assert_eq!(reads.load(Ordering::SeqCst), from + 2);
    store.shutdown().await.unwrap();
}

/// #205 C2c, the sweep: the listener's connection check reads the records again once when a
/// connection's certificate names no record ([`crate::auth::Authority::keeps`]), with the same
/// bounded refresh as a miss. With a store that never reports its membership applied, the refresh
/// waits its bound (here 400 ms) and reads; the check then judges every connection, and one whose
/// certificate expired is closed (`Keeps::No`, expired) within the bound and the read's, not held
/// while the store does not catch up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_whose_refresh_never_catches_up_still_closes_an_expired_connection() {
    use crate::auth::Keeps;
    use crate::stored::{MIN_REFRESH, REFRESH_READ_WAIT};
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n9) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n9", now));
    let expired = Cred::new(&c.ca, "m3", now - time::Duration::days(400));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let read = StoredRoster::local_read(store.clone());
    let never: crate::stored::CaughtUp = Arc::new(|| Box::pin(futures::future::pending()));
    let bound = Duration::from_millis(400);
    let quiet = store.watch(torngat_store::Prefix::new("compute", ["nothing"]).unwrap());
    let roster =
        StoredRoster::start_reading_with(Some(quiet), read, MIN_REFRESH, Some((never, bound)));
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    let gate = Authority::new(store.clone(), c.uid, roster.clone());
    let (n9_certs, expired_certs) = (certs(&c, &n9), certs(&c, &expired));
    let started = Instant::now();
    let judged = tokio::time::timeout(
        bound + REFRESH_READ_WAIT,
        gate.keeps(&[&n9_certs, &expired_certs]),
    )
    .await
    .expect("the sweep's judgement waited past its refresh's bounds");
    assert!(
        started.elapsed() >= bound,
        "the refresh waited for the store"
    );
    assert!(
        matches!(judged[1], Keeps::No(Refusal::Expired, _)),
        "{:?}",
        judged[1]
    );
    assert!(
        matches!(judged[0], Keeps::No(Refusal::NotMember, _)),
        "{:?}",
        judged[0]
    );
    store.shutdown().await.unwrap();
}

/// The bootstrap latch is one per replica: a listener made again for a replica whose latch has
/// closed takes no bootstrap leader, even while the replica knows no voter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bootstrap_latch_is_one_per_replica() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let dir = TempDir::new().unwrap();
    let wired = crate::Wired::open(
        dir.path(),
        2,
        c.uid,
        c.ca.cert_der(),
        n2.cert(&c.ca),
        torngat_store::default_config(),
    )
    .await
    .unwrap();
    // An empty replica: its roster reads no record.
    shows(&wired.roster, "an empty copy", |m| m.is_empty()).await;
    let leader = Member {
        id: 1,
        node: c1.node.clone(),
        address: address(1),
        spki_sha256: c1.spki(),
        kind: Kind::Controller,
        removed: false,
        learns: false,
        removing: false,
    };
    let bootstrap = || crate::Bootstrap {
        leader: leader.clone(),
    };
    let first = wired.authority(Some(bootstrap()));
    assert_eq!(
        first.admit(Some(&certs(&c, &c1)), Call::Append).unwrap().id,
        1
    );
    // Its owner ends it (as when it sees this replica's addition applied): also for a listener
    // made before.
    wired.end_bootstrap();
    assert_eq!(
        first.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    // The latch is closed (as when this replica has applied its own addition).
    assert!(wired.latch().ends(true));
    let again = wired.authority(Some(bootstrap()));
    assert_eq!(
        again.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    wired.store.shutdown().await.unwrap();
}

/// A replica of member 2 with no record of anyone, its store initialized with `voters` and, when
/// `applied`, waited for until it has applied its own addition; and the leader named for it (c1).
async fn named_leader_replica(
    c: &Cluster,
    dir: &TempDir,
    n2: &Cred,
    c1: &Cred,
    voters: &[NodeId],
    applied: bool,
) -> (crate::Wired, Bootstrap) {
    let wired = crate::Wired::open(
        dir.path(),
        2,
        c.uid,
        c.ca.cert_der(),
        n2.cert(&c.ca),
        torngat_store::default_config(),
    )
    .await
    .unwrap();
    if !voters.is_empty() {
        init_voters(&wired.store, voters).await;
    }
    if applied {
        wired
            .store
            .raft()
            .wait(Some(Duration::from_secs(20)))
            .metrics(crate::wired::applied_own_addition, "own addition applied")
            .await
            .unwrap();
    }
    shows(&wired.roster, "no record", |m| m.is_empty()).await;
    let leader = Member {
        id: 1,
        node: c1.node.clone(),
        address: address(1),
        spki_sha256: c1.spki(),
        kind: Kind::Controller,
        removed: false,
        learns: false,
        removing: false,
    };
    (wired, Bootstrap { leader })
}

/// #404 (Q381 a, Q382 a, Q389 b). Member 2 joins as a learner, named to leader c1; the lead has
/// moved to another controller voter, c3, which adds it and sends its first data. Before c1 names
/// c3, c3 is refused before TLS (no member's address) and by the gate as no member (the replica's
/// records are empty); given a record of c3 by another roster (the reading in the issue), as not
/// allowed. While the replica knows no voter, once c1 has named c3 (its `FOLLOWS` taken), c3's
/// address reaches the handshake and c3 may make an append or a snapshot under id 3; c1 is still
/// taken, and c3's name with another key is refused as no member. Once the replica knows voters
/// that do not include c3 (an earlier membership than the one c3 leads), c1's word takes nothing:
/// c3 is refused as before, as no member, or with its record as not in the membership.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_replica_takes_only_the_leader_its_named_leader_names() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2, c3) = (
        Cred::new(&c.ca, "c1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "c3", now),
    );
    let other_key = Cred::new(&c.ca, "c3", now);
    let new_leader = Member {
        id: 3,
        node: c3.node.clone(),
        address: address(3),
        spki_sha256: c3.spki(),
        kind: Kind::Controller,
        removed: false,
        learns: false,
        removing: false,
    };
    let named_c3 = crate::leader::Said::Follows(crate::leader::Named {
        id: 3,
        at: crate::recovered::Recorded {
            node: c3.node.clone(),
            address: address(3),
            spki_sha256: c3.spki(),
        },
    });
    for voters in [&[][..], &[1, 2][..]] {
        let dir = TempDir::new().unwrap();
        let (wired, b) = named_leader_replica(&c, &dir, &n2, &c1, voters, false).await;
        let knows = !voters.is_empty();
        assert_eq!(crate::knows_voters(&wired.store).await.unwrap(), knows);
        let gate = wired.authority(Some(b.clone()));
        assert!(gate.admits_source(ip(1)));
        assert!(!gate.admits_source(ip(3)), "knows voters: {knows}");
        let recorded = Authority::new(
            wired.store.clone(),
            c.uid,
            StaticRoster::new(vec![new_leader.clone()]),
        )
        .with_bootstrap(b.clone());
        let with_record = if knows {
            Refusal::NotInMembership
        } else {
            Refusal::NotAllowed
        };
        // Before c1 names c3: as before.
        for call in [Call::Append, Call::Snapshot] {
            assert_eq!(gate.admit(Some(&certs(&c, &c1)), call).unwrap().id, 1);
            assert_eq!(
                gate.admit(Some(&certs(&c, &c3)), call),
                Err(Refusal::NotMember),
                "knows voters: {knows}, {call:?}"
            );
        }
        // c1 names c3.
        wired.take_named(&b.leader, named_c3.clone()).await;
        assert_eq!(gate.admits_source(ip(3)), !knows, "knows voters: {knows}");
        for call in [Call::Append, Call::Snapshot] {
            assert_eq!(gate.admit(Some(&certs(&c, &c1)), call).unwrap().id, 1);
            let got = gate.admit(Some(&certs(&c, &c3)), call);
            if knows {
                assert_eq!(got, Err(Refusal::NotMember), "{call:?}");
            } else {
                assert_eq!(got.map(|caller| caller.id), Ok(3), "{call:?}");
            }
            assert_eq!(
                gate.admit(Some(&certs(&c, &other_key)), call),
                Err(Refusal::NotMember),
                "knows voters: {knows}, {call:?}"
            );
            assert_eq!(
                recorded.admit(Some(&certs(&c, &c3)), call),
                Err(with_record.clone()),
                "knows voters: {knows}, {call:?}"
            );
        }
        wired.store.shutdown().await.unwrap();
    }
}

/// Q125 a. A replica that knows a voter but has not applied its own addition (its first data
/// stopped before the leader's record: here a membership of two voters that it alone cannot
/// commit) still takes the leader it was named, by its pinned key, for an append or a snapshot,
/// and for nothing else; no other caller is taken by that rule, nor the leader's name with another
/// key; with its record here, pinned, it is taken by the records (a read index too); with its
/// record here not pinned yet, or pinned while it is not a voter here yet (Q128 a), by the rule
/// (an append or a snapshot, by the key it was named with). Before any
/// voter is known, the named leader is the only caller taken. Once the replica has applied its
/// addition (here: its own only voter), the bootstrap rule has ended: the same leader, with no
/// record here, is refused, by the gate and before TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_named_leader_is_taken_until_the_replica_applied_its_own_addition() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2, n3) = (
        Cred::new(&c.ca, "c1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "n3", now),
    );
    let other_key = Cred::new(&c.ca, "c1", now);

    // No voter known yet: the named leader alone, by its node.
    let dir = TempDir::new().unwrap();
    let (wired, b) = named_leader_replica(&c, &dir, &n2, &c1, &[], false).await;
    let gate = wired.authority(Some(b));
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append).unwrap().id,
        1
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &n3)), Call::Append),
        Err(Refusal::NotMember)
    );
    wired.store.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let (wired, b) = named_leader_replica(&c, &dir, &n2, &c1, &[1, 2], false).await;
    assert!(crate::knows_voters(&wired.store).await.unwrap());
    let gate = wired.authority(Some(b.clone()));
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append).unwrap().id,
        1
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Snapshot)
            .unwrap()
            .id,
        1
    );
    for call in [
        Call::Vote,
        Call::ReadIndex,
        Call::RenewPeer,
        Call::ControllerKeys,
    ] {
        assert_eq!(
            gate.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::NotAllowed),
            "{call:?}"
        );
    }
    assert_eq!(
        gate.admit(Some(&certs(&c, &n3)), Call::Append),
        Err(Refusal::NotMember)
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &other_key)), Call::Append),
        Err(Refusal::KeyChanged)
    );
    assert!(gate.admits_source(ip(1)));
    assert!(!gate.admits_source(ip(3)));
    // A gate whose only record is `record`, the leader named as `b`.
    let with_record = |record: Member| {
        Authority::new(
            wired.store.clone(),
            c.uid,
            crate::members::StaticRoster::new(vec![record]),
        )
        .with_bootstrap(b.clone())
    };
    // Its record here, pinned: taken by the records, not by the rule.
    let recorded = with_record(b.leader.clone());
    assert_eq!(
        recorded
            .admit(Some(&certs(&c, &c1)), Call::ReadIndex)
            .unwrap()
            .id,
        1
    );
    // Its record here without a pin yet (the pin is a later entry): the rule, by the key it was
    // named with; an append or a snapshot only, and another key refused as another key.
    let unpinned = with_record(Member {
        spki_sha256: String::new(),
        ..b.leader.clone()
    });
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            unpinned.admit(Some(&certs(&c, &c1)), call).unwrap().id,
            1,
            "{call:?}"
        );
    }
    for call in [Call::Vote, Call::ReadIndex, Call::RenewPeer] {
        assert_eq!(
            unpinned.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::NotAllowed),
            "{call:?}"
        );
    }
    assert_eq!(
        unpinned.admit(Some(&certs(&c, &other_key)), Call::Append),
        Err(Refusal::KeyChanged)
    );
    // Q153 a. A voter in this replica's effective membership whose applied record is still a
    // standby's (a standby made a controller: the promotion appended before the change of kind is
    // applied here), pinned with the named key: the records refuse its appends for its kind, so
    // the rule takes it (an append or a snapshot only). Pinned with another key: by the records.
    let as_standby = |spki_sha256: String| {
        with_record(Member {
            kind: Kind::Standby,
            learns: true,
            spki_sha256,
            ..b.leader.clone()
        })
    };
    let standby_record = as_standby(c1.spki());
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            standby_record
                .admit(Some(&certs(&c, &c1)), call)
                .unwrap()
                .id,
            1,
            "{call:?}"
        );
    }
    for call in [Call::Vote, Call::PreVote, Call::ReadIndex] {
        assert_eq!(
            standby_record.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::NotAllowed),
            "{call:?}"
        );
    }
    assert_eq!(
        as_standby(other_key.spki()).admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::KeyChanged)
    );
    // Q159 (B1). Its own record a controller's without an address, pinned with the named key, a
    // voter here: what a standby saw of a first controller made without `--peer-address`, its
    // first batch ending between the pin and the address. The roster counts the record as one it
    // cannot read: the rule stops, the records do not hold it, the leader is refused. Nothing
    // here closes that; `init` and `restore` refusing a controller without an address do
    // (`init_without_a_peer_address_is_refused`, `a_restore_without_a_peer_address_is_refused`).
    let unaddressed = torngat_members::Record {
        node: c1.node.clone(),
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: None,
        spki_sha256: c1.spki(),
        since: at(0),
        keys_sent: None,
    };
    let v = |value| torngat_store::Versioned { revision: 1, value };
    let (records, left_out) = crate::stored::members(vec![
        (
            torngat_members::record_key(1).unwrap(),
            v(torngat_members::encode(&unaddressed).unwrap()),
        ),
        (
            torngat_members::peerkeys::pin_key(1).unwrap(),
            v(torngat_members::peerkeys::encode_pin(&c1.spki()).unwrap()),
        ),
    ]);
    assert!(records.is_empty() && left_out.unreadable);
    let gate = Authority::new(
        wired.store.clone(),
        c.uid,
        crate::members::StaticRoster::with_left_out(records, left_out),
    )
    .with_bootstrap(b.clone());
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            gate.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::NotMember),
            "{call:?}"
        );
    }
    wired.store.shutdown().await.unwrap();

    // Q128 a. Its record here pinned, but not a voter in this replica's membership (promoted in
    // a later entry than its record and pin: here the membership names voters 2 and 3, which
    // this replica alone cannot commit), its record on its way in (`adding`, `learner` or
    // `ready`): the rule, as for a record not pinned.
    let dir = TempDir::new().unwrap();
    let (wired, b) = named_leader_replica(&c, &dir, &n2, &c1, &[2, 3], false).await;
    let gate_of = |records: Vec<Member>, left_out: crate::LeftOut| {
        Authority::new(
            wired.store.clone(),
            c.uid,
            crate::members::StaticRoster::with_left_out(records, left_out),
        )
        .with_bootstrap(b.clone())
    };
    let coming = Member {
        learns: true,
        removing: false,
        ..b.leader.clone()
    };
    let not_voter = gate_of(vec![coming.clone()], Default::default());
    // `adding` (on its way in, not yet a learner) as well.
    assert_eq!(
        gate_of(
            vec![Member {
                learns: false,
                ..coming.clone()
            }],
            Default::default()
        )
        .admit(Some(&certs(&c, &c1)), Call::Append)
        .unwrap()
        .id,
        1
    );
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            not_voter.admit(Some(&certs(&c, &c1)), call).unwrap().id,
            1,
            "{call:?}"
        );
    }
    for call in [Call::Vote, Call::ReadIndex, Call::RenewPeer] {
        assert_eq!(
            not_voter.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::NotAllowed),
            "{call:?}"
        );
    }
    assert_eq!(
        not_voter.admit(Some(&certs(&c, &other_key)), Call::Append),
        Err(Refusal::KeyChanged)
    );
    // Q141 a. Judged by its own id: its own record pinned with the named key, not a voter here,
    // is taken whatever its kind and its state but `removed` or `removing`: one not yet a
    // learner's (no `learns`), a standby's (a standby made a controller under the same id: NB1
    // case 1).
    for record in [
        b.leader.clone(),
        Member {
            kind: Kind::Standby,
            ..coming.clone()
        },
    ] {
        assert_eq!(
            gate_of(vec![record.clone()], Default::default())
                .admit(Some(&certs(&c, &c1)), Call::Append)
                .unwrap()
                .id,
            1,
            "{record:?}"
        );
    }
    // Its own record `removing` (on its way out), pinned or not, or `removed` and not pinned:
    // never taken by the rule; by the records, refused.
    for (record, refusal) in [
        (
            Member {
                removing: true,
                ..coming.clone()
            },
            Refusal::NotInMembership,
        ),
        (
            Member {
                removing: true,
                spki_sha256: String::new(),
                ..coming.clone()
            },
            Refusal::KeyChanged,
        ),
        (
            Member {
                removed: true,
                spki_sha256: String::new(),
                ..coming.clone()
            },
            Refusal::KeyChanged,
        ),
    ] {
        assert_eq!(
            gate_of(vec![record.clone()], Default::default())
                .admit(Some(&certs(&c, &c1)), Call::Append),
            Err(refusal),
            "{record:?}"
        );
    }
    // A record of the named id that is another node's (no store writes one): not its own record,
    // and the rule does not take it.
    assert_eq!(
        gate_of(
            vec![Member {
                node: n3.node.clone(),
                ..coming.clone()
            }],
            Default::default()
        )
        .admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    // A record of its node under a higher id (a later membership: ids only go up), not pinned
    // yet: not its record, and the rule does not take it.
    assert_eq!(
        gate_of(
            vec![Member {
                id: 7,
                spki_sha256: String::new(),
                ..coming.clone()
            }],
            Default::default()
        )
        .admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::KeyChanged)
    );
    // Two current records of its node, its own and a later one (which holds cannot be told): a
    // later membership, not taken.
    assert_eq!(
        gate_of(
            vec![
                coming.clone(),
                Member {
                    id: 6,
                    ..coming.clone()
                },
            ],
            Default::default()
        )
        .admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    // A record that cannot be read, or has no address: not taken.
    assert_eq!(
        gate_of(vec![], crate::LeftOut { unreadable: true })
            .admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    // Its node renewed since it was named: the old record removed (pinned with the named key),
    // a new one (member 4, not in this replica's membership) pinned with another key. The named
    // key is superseded and refused as removed; the new key is not taken by the rule, only by
    // the records (where member 4 is not in the membership).
    let old = Member {
        removed: true,
        ..b.leader.clone()
    };
    let renewed = Member {
        id: 4,
        spki_sha256: other_key.spki(),
        ..b.leader.clone()
    };
    let gate = gate_of(vec![old.clone(), renewed.clone()], Default::default());
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            gate.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::Removed),
            "{call:?}"
        );
        assert_eq!(
            gate.admit(Some(&certs(&c, &other_key)), call),
            Err(Refusal::NotInMembership),
            "{call:?}"
        );
    }
    // The new record not pinned yet: never the superseded key.
    let gate = gate_of(
        vec![
            old.clone(),
            Member {
                spki_sha256: String::new(),
                ..renewed
            },
        ],
        Default::default(),
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::Removed)
    );
    // Its own record not pinned yet, and another record of its node, removed, pinned with the
    // named key: the rule never takes a key pinned for a removed record.
    let gate = gate_of(
        vec![
            Member {
                id: 5,
                ..old.clone()
            },
            Member {
                spki_sha256: String::new(),
                ..coming.clone()
            },
        ],
        Default::default(),
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::Removed)
    );
    // NB1 case 2: its node a member before under a lower id (5, removed, its old key pinned), the
    // leader named under a new id (9) with a new key, and no record of id 9 here yet: taken by the
    // rule with its new key, its old key refused as removed; even the named key is refused as
    // removed when it is pinned for a removed record of its node.
    let earlier = Member {
        id: 5,
        ..old.clone()
    };
    let named_as = |id, spki_sha256: String| Bootstrap {
        leader: Member {
            id,
            spki_sha256,
            ..b.leader.clone()
        },
    };
    let gate_named = |named: Bootstrap| {
        Authority::new(
            wired.store.clone(),
            c.uid,
            crate::members::StaticRoster::new(vec![earlier.clone()]),
        )
        .with_bootstrap(named)
    };
    let rejoined = gate_named(named_as(9, other_key.spki()));
    for call in [Call::Append, Call::Snapshot] {
        assert_eq!(
            rejoined
                .admit(Some(&certs(&c, &other_key)), call)
                .unwrap()
                .id,
            9,
            "{call:?}"
        );
        assert_eq!(
            rejoined.admit(Some(&certs(&c, &c1)), call),
            Err(Refusal::Removed),
            "{call:?}"
        );
    }
    assert_eq!(
        rejoined.admit(Some(&certs(&c, &other_key)), Call::ReadIndex),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        gate_named(named_as(9, c1.spki())).admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::Removed)
    );
    // Its only record here removed: refused as removed, before the rule.
    let gate = gate_of(vec![old], Default::default());
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::Removed)
    );
    wired.store.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let (wired, b) = named_leader_replica(&c, &dir, &n2, &c1, &[2], true).await;
    let gate = wired.authority(Some(b));
    assert_eq!(
        gate.admit(Some(&certs(&c, &c1)), Call::Append),
        Err(Refusal::NotMember)
    );
    assert!(!gate.admits_source(ip(1)));
    wired.store.shutdown().await.unwrap();
}

/// A refresh that is waiting for the membership to be applied when the task that keeps the roster
/// ends starts no read afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_waiting_when_the_task_ends_starts_no_read() {
    let c = Cluster::new();
    let c1 = Cred::new(&c.ca, "c1", OffsetDateTime::now_utc());
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let done = Arc::new(AtomicBool::new(false));
    let r = counted_roster_with(
        &store,
        Duration::ZERO,
        None,
        Some((until_set(done.clone()), Duration::from_secs(3600))),
    );
    shows(&r.roster, "the first member", |m| m.by_id(1).is_some()).await;
    let from = r.reads.load(Ordering::SeqCst);
    let roster = r.roster.clone();
    let refresh = tokio::spawn(async move { roster.refresh().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(crate::stored::RefuseOnEnd(r.roster.clone()));
    done.store(true, Ordering::SeqCst);
    refresh.await.unwrap();
    assert_eq!(r.reads.load(Ordering::SeqCst), from, "no read");
    assert!(r.roster.members().is_none());
    store.shutdown().await.unwrap();
}

/// A member opened on the wired transport sends in the lowest protocol number it accepts from
/// Raft's first request, set before the store starts: member 1 at own number 2 (a later release),
/// restarted as the one voter with a learner whose own number is 1 (which refuses 2). Raft
/// replicates to the learner as soon as it leads; the learner takes every request and refuses none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wired_member_sends_in_its_lowest_number_from_its_first_request() {
    let mut c = Cluster::new();
    c.add(1, Kind::Controller).await;
    let learner = c.add(2, Kind::Standby).await;
    // Member 1's replica: the one voter, with the learner's record and the learner in Raft's
    // membership; then closed.
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let store = solo_store(&net, &dir, &c.creds[&1]).await;
    let to_learner = NewMember {
        node: c.creds[&2].node.clone(),
        kind: MemberKind::NonVoting,
        address: Some(learner.address),
        spki_sha256: c.creds[&2].spki(),
    };
    assert_eq!(
        torngat_members::create(&store, &to_learner, at(1))
            .await
            .unwrap(),
        2
    );
    torngat_members::pin(&store, 2, &c.creds[&2].spki())
        .await
        .unwrap();
    store
        .raft()
        .add_learner(2, Node::default(), false)
        .await
        .unwrap();
    store.shutdown().await.unwrap();

    // The learner, of the previous release, takes its first data from member 1, whose own record
    // is at `127.0.0.1` ([`solo_store`]).
    c.take_localhost();
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    assert_eq!(c.protocol(2).own(), 1);
    let protocol = Protocol::new(2).unwrap();
    let wired = crate::Wired::open_with(
        dir.path(),
        1,
        c.uid,
        c.ca.cert_der(),
        c.creds[&1].cert(&c.ca),
        torngat_store::default_config(),
        protocol.clone(),
    )
    .await
    .unwrap();
    assert_eq!(protocol.active(), 1);
    leader_of(&[&wired.store], None).await;
    let r = wired
        .store
        .put(key("after"), vec![], Precondition::None)
        .await
        .unwrap();
    applied(c.store(2), r).await;
    let stats = c.stats(2);
    assert!(get(&stats.admitted_calls) > 0);
    assert_eq!(
        (get(&stats.refused_calls), get(&stats.refused_in_handlers)),
        (0, 0),
        "no request in number 2"
    );
    wired.store.shutdown().await.unwrap();
    c.stop_all().await;
}

/// #144 S1-3, N1: a member whose record has no pinned peer key is refused as one with another key,
/// whatever certificate it presents (its record's own key included); once its key is pinned, the
/// gate takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_certificate_without_a_pin_is_refused() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let roster = StoredRoster::start(store.clone());
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock());
    let id = torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    store
        .raft()
        .add_learner(id, Node::default(), false)
        .await
        .unwrap();
    shows(&roster, "member 2", |m| m.by_id(id).is_some()).await;
    assert_eq!(roster.members().unwrap().by_id(id).unwrap().spki_sha256, "");
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex),
        Err(Refusal::KeyChanged)
    );
    torngat_members::pin(&store, id, &n2.spki()).await.unwrap();
    shows(&roster, "member 2 pinned", |m| {
        m.by_id(id).is_some_and(|m| m.spki_sha256 == n2.spki())
    })
    .await;
    assert_eq!(
        gate.admit(Some(&certs(&c, &n2)), Call::ReadIndex)
            .unwrap()
            .id,
        id
    );
    store.shutdown().await.unwrap();
}

/// #144 S1-3, N2: the gate takes a member only with a peer certificate for its pinned key, never
/// for the key its record names (its node key): a peer certificate of the CA for the node key is
/// refused, the one for the member key taken. The dialer's record of the member carries the pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_peer_gate_refuses_the_node_key() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let c1 = Cred::new(&c.ca, "c1", now);
    // `n2`'s node key (its record's) and its member key, both with a peer certificate of the CA.
    let (node_key, member_key) = (Cred::new(&c.ca, "n2", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let roster = StoredRoster::start(store.clone());
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock());
    let id = torngat_members::create(&store, &new(&node_key, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    torngat_members::pin(&store, id, &member_key.spki())
        .await
        .unwrap();
    store
        .raft()
        .add_learner(id, Node::default(), false)
        .await
        .unwrap();
    shows(&roster, "member 2 pinned", |m| {
        m.by_id(id)
            .is_some_and(|m| m.spki_sha256 == member_key.spki())
    })
    .await;
    assert_eq!(
        gate.admit(Some(&certs(&c, &node_key)), Call::ReadIndex),
        Err(Refusal::KeyChanged)
    );
    assert_eq!(
        gate.admit(Some(&certs(&c, &member_key)), Call::ReadIndex)
            .unwrap()
            .id,
        id
    );
    store.shutdown().await.unwrap();
}

/// A recovery record of member 1 whose old voters 2 and 3 are in `states`, in `state`.
fn recovery(states: [OldVoterState; 2], state: RecoveryState) -> Vec<u8> {
    let old = |id: NodeId, state| OldVoter {
        id,
        node: name(&format!("c{id}")),
        address: Some(address(id as u8)),
        spki_sha256: "ab".repeat(32),
        state,
    };
    torngat_members::recovery::encode_recovery(&Recovery {
        generation: 1,
        time: at(0),
        id: 1,
        forced: torngat_store::LogPosition {
            term: 2,
            leader: 1,
            index: 9,
        },
        vote_before: torngat_store::StoredVote {
            term: 1,
            node: 1,
            committed: true,
        },
        old_voters: vec![old(2, states[0]), old(3, states[1])],
        state,
        refused_by: (state == RecoveryState::Void).then(|| RefusedBy {
            id: 2,
            node: name("c2"),
            address: None,
        }),
    })
    .unwrap()
}

/// Q10-2-a4: a voter takes a former member's address only while its replica can tell that no
/// recovery waits for an old voter: with no recovery record, or one `active` whose old voters have
/// all `left`; not with one waiting, a `void` record, a record that does not decode, nor before
/// the roster's first read. In the "no" cases its listener closes that address before TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_former_address_is_taken_while_a_recovery_waits_for_an_old_voter() {
    use {OldVoterState as S, RecoveryState as R};
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    // No read yet.
    assert!(StoredRoster::default().with_formers().is_none());
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let roster = StoredRoster::start(store.clone());
    // A removed member at 127.0.0.2.
    let removed = Record {
        node: n2.node.clone(),
        kind: MemberKind::NonVoting,
        state: MemberState::Removed,
        address: Some(address(2)),
        spki_sha256: n2.spki(),
        since: at(1),
        keys_sent: None,
    };
    store
        .put(
            torngat_members::record_key(2).unwrap(),
            torngat_members::encode(&removed).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    shows(&roster, "member 2 removed", |m| {
        m.by_id(2).is_some_and(|m| m.removed)
    })
    .await;
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_formers();
    let listener = PeerListener::new(Arc::new(gate), c.ca.cert_der(), c1.cert(&c.ca));
    let stats = listener.stats();
    let tcp = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
        .await
        .unwrap();
    let at_ = tcp.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serve = tokio::spawn(async move {
        let _ = listener
            .serve(tcp, async {
                let _ = stopped.await;
            })
            .await;
    });
    let key = torngat_members::recovery::recovery_key().unwrap();
    let cases: [(&str, Option<Vec<u8>>, bool); 6] = [
        ("no recovery record", None, true),
        (
            "one old voter waiting",
            Some(recovery([S::Left, S::Waiting], R::Active)),
            false,
        ),
        (
            "every old voter left",
            Some(recovery([S::Left, S::Left], R::Active)),
            true,
        ),
        (
            "a void record",
            Some(recovery([S::Left, S::Waiting], R::Void)),
            false,
        ),
        (
            "all left again",
            Some(recovery([S::Left, S::Left], R::Active)),
            true,
        ),
        (
            "a record that does not decode",
            Some(b"{not a record".to_vec()),
            false,
        ),
    ];
    for (what, value, takes) in cases {
        if let Some(v) = value {
            store.put(key.clone(), v, Precondition::None).await.unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while roster.with_formers().is_some() != takes {
            assert!(Instant::now() < deadline, "{what}: never {takes}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(roster.members().is_some(), "{what}: the records still read");
        let refused = get(&stats.refused_source);
        let mut s = super::sockets::connect_from(2, at_).await;
        if takes {
            assert!(
                !super::sockets::closed(&mut s, Duration::from_millis(300)).await,
                "{what}: closed"
            );
            assert_eq!(get(&stats.refused_source), refused, "{what}");
        } else {
            assert!(
                super::sockets::closed(&mut s, Duration::from_secs(5)).await,
                "{what}: not closed"
            );
            assert_eq!(get(&stats.refused_source), refused + 1, "{what}");
        }
    }
    let _ = stop.send(());
    let _ = serve.await;
    store.shutdown().await.unwrap();
}

/// Role removal, RR-1: a store that holds cleared marks (one of a removed member, one that does
/// not decode) when its roster starts, and gets more while it runs (one of a current member, and
/// a removal record outside `platform/raft`), keeps its members: the roster reads them as before,
/// the gate admits the first member, and former addresses are still taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleared_marks_change_nothing_of_the_roster() {
    use torngat_members::cleared::{self, How, Mark};
    use torngat_members::removal::{self, Removal};
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let removed = Record {
        node: n2.node.clone(),
        kind: MemberKind::NonVoting,
        state: MemberState::Removed,
        address: Some(address(2)),
        spki_sha256: n2.spki(),
        since: at(1),
        keys_sent: None,
    };
    store
        .put(
            torngat_members::record_key(2).unwrap(),
            torngat_members::encode(&removed).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let mark = |how| Mark::new(how, at(2));
    cleared::mark(&store, 2, &mark(How::Reported))
        .await
        .unwrap();
    store
        .put(
            cleared::mark_key(3).unwrap(),
            b"not a mark".to_vec(),
            Precondition::Absent,
        )
        .await
        .unwrap();

    let roster = StoredRoster::start(store.clone());
    let gate = Authority::new(store.clone(), c.uid, roster.clone()).with_clock(c.skew.clock());
    shows(&roster, "member 1, and member 2 removed", |m| {
        m.by_id(1).is_some() && m.by_id(2).is_some_and(|m| m.removed)
    })
    .await;
    let first = roster.members().unwrap().by_id(1).unwrap().clone();
    assert_eq!(first.spki_sha256, c1.spki());
    assert!(roster.with_formers().is_some(), "former addresses taken");
    for call in [Call::Append, Call::Vote, Call::ReadIndex] {
        assert_eq!(gate.admit(Some(&certs(&c, &c1)), call).unwrap().id, 1);
    }

    // While it runs: a mark of the current member and a removal record, then a pin the roster is
    // seen to read (it is applied after them).
    // Written as it is (a mark is never written for a current record through `cleared::mark`):
    // what a reader must still take apart from the records.
    store
        .put(
            cleared::mark_key(1).unwrap(),
            cleared::encode_mark(&mark(How::Forced)).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    removal::change(&store, &c1.node, torngat_api::node::Role::Compute, |_| {
        Some(Removal::open(1, at(3)))
    })
    .await
    .unwrap();
    torngat_members::pin(&store, 2, &n2.spki()).await.unwrap();
    shows(&roster, "member 2's pin", |m| {
        m.by_id(2).is_some_and(|m| m.spki_sha256 == n2.spki())
    })
    .await;
    let members = roster.members().unwrap();
    assert_eq!(members.by_id(1), Some(&first));
    assert!(members.by_id(2).is_some_and(|m| m.removed));
    assert!(roster.with_formers().is_some(), "former addresses taken");
    for call in [Call::Append, Call::Vote, Call::ReadIndex] {
        assert_eq!(gate.admit(Some(&certs(&c, &c1)), call).unwrap().id, 1);
    }
    store.shutdown().await.unwrap();
}

/// #144 8c (Q69 b): the roster says of each member whether its record learns (`learner` or
/// `ready`), from this replica's records: not while `adding`, nor once `voter`, `removing` or
/// `removed`.
#[tokio::test]
async fn the_roster_says_which_members_learn() {
    let c = Cluster::new();
    let now = OffsetDateTime::now_utc();
    let (c1, n2) = (Cred::new(&c.ca, "c1", now), Cred::new(&c.ca, "n2", now));
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let store = solo_store(&net, &dir, &c1).await;
    let roster = StoredRoster::start(store.clone());
    shows(&roster, "the first member", |m| m.by_id(1).is_some()).await;
    assert!(
        !roster.members().unwrap().by_id(1).unwrap().learns,
        "a voter"
    );
    let id = torngat_members::create(&store, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
    shows(&roster, "member 2 adding", |m| m.by_id(id).is_some()).await;
    assert!(
        !roster.members().unwrap().by_id(id).unwrap().learns,
        "adding"
    );
    let steps = [
        (MemberState::Adding, MemberState::Learner, true),
        (MemberState::Learner, MemberState::Ready, true),
        (MemberState::Ready, MemberState::Removing, false),
        (MemberState::Removing, MemberState::Removed, false),
    ];
    for (k, (from, to, learns)) in steps.into_iter().enumerate() {
        torngat_members::set_state(&store, id, &[from], to, at(2 + k as i64))
            .await
            .unwrap();
        shows(&roster, &format!("member 2 {to:?}"), |m| {
            m.by_id(id)
                .is_some_and(|m| m.learns == learns && m.removed == (to == MemberState::Removed))
        })
        .await;
    }
    store.shutdown().await.unwrap();
}

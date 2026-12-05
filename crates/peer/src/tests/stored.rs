//! The roster of a running member, read from the member records of its own replica
//! ([`crate::StoredRoster`]), behind the gate.

use std::time::Instant;

use torngat_api::node::{MemberKind, MemberState};
use torngat_members::{NewMember, Record};
use torngat_store::Precondition;
use torngat_store::testnet::TestNet;

use super::*;
use crate::StoredRoster;
use crate::auth::{Call, Refusal};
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
    s
}

/// The gate with the stored roster: the first member (a controller voter) may make every call; a
/// node without a record, with a record left out (no address, unreadable) or with another key is
/// refused; a member in its records is taken only once in Raft's membership, a non-voting one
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
    shows(&roster, "member 2", |m| m.by_id(2).is_some()).await;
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

    // A record for another key than the certificate's.
    let mut other = new(&n3, MemberKind::NonVoting, 3);
    other.spki_sha256 = n4.spki();
    let id3 = torngat_members::create(&store, &other, at(4))
        .await
        .unwrap();
    shows(&roster, "member 3", |m| m.by_id(id3).is_some()).await;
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
    let leader = loop {
        if let Some(l) = stores.iter().find(|s| s.raft().is_leader()) {
            break l.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    torngat_members::init_first(&leader, new(&c1, MemberKind::Controller, 1), at(0))
        .await
        .unwrap();
    let id = torngat_members::create(&leader, &new(&n2, MemberKind::NonVoting, 2), at(1))
        .await
        .unwrap();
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

    // Misses at once share one read.
    tokio::time::sleep(MIN_REFRESH).await;
    let from = reads.load(Ordering::SeqCst);
    let misses = (0..20).map(|_| async {
        let mut who = Who::Unknown;
        gate.admit_refreshing(Some(&n9_certs), Call::ReadIndex, &mut who)
            .await
    });
    for r in futures::future::join_all(misses).await {
        assert_eq!(r, Err(Refusal::NotMember));
    }
    assert_eq!(reads.load(Ordering::SeqCst), from + 1, "one read for all");
    store.shutdown().await.unwrap();
}

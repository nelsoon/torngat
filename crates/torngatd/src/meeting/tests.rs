#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The meeting rule (#234, PR 10c): the decision, the leave guard, and the forced controller
//! meeting the voters its recovery replaced, over real peer listeners on loopback.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberLeader, MemberState};
use torngat_members::recovery::{OldVoter as Old, OldVoterState, Recovery, RecoveryState};
use torngat_pki::Ca;
use torngat_store::{ClusterUid, Node, Precondition, Store};

use super::*;
use crate::member::{Issuer, MemberConfig};
use crate::{NodeConfig, Role};

const Q: Timing = Timing::QUICK;

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

// ---------- the decision ----------

/// The old voter's answer (spec §6.2 c), row by row: a follower of a working leader follows; a
/// leader confirmed now refuses only when it led for longer than the age plus the margin, and
/// leaves otherwise; without a working leader for the margin or more it leaves, for less it waits.
#[test]
fn the_old_voter_decides_alone() {
    let s = Duration::from_secs;
    let m = s(60);
    assert_eq!(decide(Now::Follows(4), s(5), m), Answer::Follows(Some(4)));
    assert_eq!(decide(Now::Leads(s(66)), s(5), m), Answer::Refused);
    assert_eq!(decide(Now::Leads(s(65)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::Leads(s(1)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::NoLeader(s(60)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::NoLeader(s(600)), s(5), m), Answer::Left);
}

/// Row 29: an old voter in an election (no working leader for less than the margin) answers
/// `wait`, and changes nothing: it is asked again.
#[test]
fn an_old_voter_in_an_election_is_asked_again() {
    let m = Duration::from_secs(60);
    for d in [
        Duration::ZERO,
        Duration::from_secs(2),
        Duration::from_millis(59_999),
    ] {
        assert_eq!(
            decide(Now::NoLeader(d), Duration::from_secs(3600), m),
            Answer::Wait
        );
    }
}

/// Row 37: a clock step on the forced controller moves the age it states, so the boundary, but a
/// confirmed leader answers either `refused` or `left`, never both and nothing else: the forced
/// controller stops only on a `refused`, and a voter that refused changed nothing. Never two
/// clusters, never both sides stopped.
#[test]
fn a_clock_step_changes_who_wins_never_both() {
    let m = Duration::from_secs(60);
    let led = Duration::from_secs(600);
    let mut seen = BTreeSet::new();
    for age_s in [0u64, 1, 300, 539, 540, 541, 3600, u64::MAX / 2_000] {
        let age = Duration::from_secs(age_s);
        let a = decide(Now::Leads(led), age, m);
        assert!(matches!(a, Answer::Refused | Answer::Left), "{a:?}");
        assert_eq!(a == Answer::Refused, led > age + m, "age {age_s}");
        seen.insert(format!("{a:?}"));
    }
    // A step either way moves the boundary only: both answers are reachable.
    assert_eq!(seen.len(), 2);
    // An age the caller could overflow with.
    assert_eq!(decide(Now::Leads(led), Duration::MAX, m), Answer::Left);
}

fn sample() -> Recovery {
    let old = |id, state| Old {
        id,
        node: name(&format!("c{id}")),
        address: Some(SocketAddr::from(([192, 0, 2, id as u8], 7445))),
        spki_sha256: "ab".repeat(32),
        state,
    };
    Recovery {
        generation: 1,
        time: OffsetDateTime::UNIX_EPOCH,
        id: 1,
        forced: torngat_store::LogPosition {
            term: 4,
            leader: 1,
            index: 20,
        },
        vote_before: torngat_store::StoredVote {
            term: 3,
            node: 1,
            committed: true,
        },
        old_voters: vec![
            old(2, OldVoterState::Waiting),
            old(3, OldVoterState::Waiting),
        ],
        state: RecoveryState::Active,
        refused_by: None,
    }
}

/// Row 30: one `refused` in a round makes the record void, naming that voter, whatever the others
/// said; a voter that left in the same round (a follower cut off from its leader) is marked so
/// (it is a plain node the old side takes out and adds again). A round of no refusal never voids.
#[test]
fn one_refusal_stops_the_forced_controller() {
    let mut r = sample();
    assert!(settle(&mut r, &[(3, Answer::Left), (2, Answer::Refused)]));
    assert_eq!(r.state, RecoveryState::Void);
    assert_eq!(r.refused_by.as_ref().map(|b| b.id), Some(2));
    assert_eq!(r.old_voters[1].state, OldVoterState::Left);
    assert_eq!(r.old_voters[0].state, OldVoterState::Waiting);
    let p = Pointed::of(&r).unwrap();
    assert_eq!(
        (p.id, p.control),
        (2, Some(SocketAddr::from(([192, 0, 2, 2], 7443))))
    );

    let mut r = sample();
    assert!(!settle(
        &mut r,
        &[(2, Answer::Follows(Some(3))), (3, Answer::Wait)]
    ));
    assert_eq!(r, sample());
    assert!(settle(&mut r, &[(2, Answer::Left)]));
    assert!(!settle(&mut r, &[(2, Answer::Left)]), "left once");
    assert_eq!(r.state, RecoveryState::Active);
    // A refusal from no old voter of the record changes nothing.
    let mut r = sample();
    assert!(!settle(&mut r, &[(9, Answer::Refused)]));
    assert_eq!(r.state, RecoveryState::Active);
}

// ---------- members on loopback ----------

fn ip(k: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, k))
}

/// A free port on `ip`, picked once.
async fn address(ip: IpAddr) -> SocketAddr {
    let tcp = tokio::net::TcpListener::bind(SocketAddr::new(ip, 0))
        .await
        .unwrap();
    tcp.local_addr().unwrap()
}

/// One controller member: its state directory (`node.json`, a list naming the other controllers,
/// `store/`), its key and address, and while it runs, its store on the peer transport, its
/// listener (answering the meeting rule's call as `torngatd run` does) and its leave guard.
struct Member {
    id: NodeId,
    node: Name,
    addr: SocketAddr,
    key: torngat_agent::NodeKey,
    spki: String,
    data: tempfile::TempDir,
    run: Option<Run>,
}

struct Run {
    wired: Arc<Wired>,
    guard: Guard,
    stop: tokio::sync::oneshot::Sender<()>,
    serve: tokio::task::JoinHandle<()>,
    left: tokio::sync::watch::Receiver<bool>,
}

impl Member {
    async fn new(ca: &Ca, uid: ClusterUid, id: NodeId) -> Self {
        let node = name(&format!("c{id}"));
        let key = torngat_pki::ca::node_key().unwrap();
        let key = torngat_agent::NodeKey::File(key.serialize_pem().into_bytes());
        let issued = ca
            .sign_peer(&node, &key.spki().unwrap(), OffsetDateTime::now_utc())
            .unwrap();
        let spki = torngat_pki::spki_sha256(&issued.cert_der).unwrap();
        let addr = address(ip(20 + id as u8)).await;
        let data = tempfile::tempdir().unwrap();
        let store = member::store_dir(data.path());
        crate::private_dir(&store).unwrap();
        uid.create(&store).unwrap();
        let cfg = NodeConfig {
            role: Role::Controller,
            name: node.clone(),
            controller: None,
            key: crate::node_key::KeyConfig::File,
            member: Some(MemberConfig {
                address: Some(addr),
                ..MemberConfig::controller(id, uid)
            }),
            cleared_member: None,
        };
        crate::replace_private(
            &data.path().join("node.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
        )
        .unwrap();
        member::tests::list(data.path(), &[("c1", 1, 1), ("c2", 2, 2), ("c3", 3, 3)]);
        Self {
            id,
            node,
            addr,
            key,
            spki,
            data,
            run: None,
        }
    }

    fn section(&self) -> MemberConfig {
        crate::node_config(self.data.path())
            .unwrap()
            .member
            .unwrap()
    }

    fn leader(&self) -> MemberLeader {
        MemberLeader {
            id: self.id,
            node: self.node.clone(),
            address: self.addr,
            spki_sha256: self.spki.clone(),
        }
    }

    fn record(&self) -> torngat_members::Record {
        torngat_members::Record {
            node: self.node.clone(),
            kind: MemberKind::Controller,
            state: MemberState::Voter,
            address: Some(self.addr),
            spki_sha256: self.spki.clone(),
            since: OffsetDateTime::UNIX_EPOCH,
            keys_sent: None,
        }
    }

    /// Starts its store and its listener (taking first data from `bootstrap` while it knows no
    /// voter), its guard following its replica, as `run_controller` does.
    async fn start(&mut self, ca: &Arc<Ca>, uid: ClusterUid, bootstrap: Option<&MemberLeader>) {
        let issuer = Issuer::Ca(ca.clone(), self.node.clone());
        let (cert, _) = member::peer_cert(&issuer, &self.key).await.unwrap();
        let wired = Arc::new(
            Wired::open(
                &member::store_dir(self.data.path()),
                self.id,
                uid,
                ca.cert_der(),
                cert,
                torngat_store::default_config(),
            )
            .await
            .unwrap(),
        );
        let guard = Guard::new(Instant::now(), Q);
        let watch = guard.follow(wired.clone());
        let (left_tx, left) = tokio::sync::watch::channel(false);
        let meeting = OldVoter::new(watch, self.data.path().to_path_buf(), Q, left_tx).meeting();
        let listener = wired
            .listener(bootstrap.map(member::bootstrap))
            .with_meeting(meeting);
        let deadline = Instant::now() + Duration::from_secs(10);
        let tcp = loop {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(t) => break t,
                Err(e) => {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            let _ = listener
                .serve(tcp, async {
                    let _ = stopped.await;
                })
                .await;
        });
        self.run = Some(Run {
            wired,
            guard,
            stop,
            serve,
            left,
        });
    }

    fn wired(&self) -> &Arc<Wired> {
        &self.run.as_ref().unwrap().wired
    }

    fn store(&self) -> &Store {
        &self.wired().store
    }

    /// Whether it answered `left` (its `node.json` written as a plain node's).
    fn has_left(&self) -> bool {
        self.run.as_ref().is_some_and(|r| *r.left.borrow())
    }

    async fn stop(&mut self) {
        if let Some(r) = self.run.take() {
            let _ = r.stop.send(());
            let _ = r.serve.await;
            r.wired.store.shutdown().await.unwrap();
        }
    }

    /// Its `node.json`: a plain node's with no membership once it left.
    fn is_plain(&self) -> bool {
        let cfg = crate::node_config(self.data.path()).unwrap();
        cfg.role == Role::Agent && cfg.member.is_none()
    }
}

/// Waits (up to 30 s) for a leader all of `stores` agree on, other than `not`.
async fn leader_of(stores: &[&Store], not: Option<NodeId>) -> NodeId {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let seen: Vec<Option<NodeId>> = stores.iter().map(|s| s.known_leader()).collect();
        if let Some(Some(l)) = seen.first()
            && seen.iter().all(|s| *s == Some(*l))
            && Some(*l) != not
            && stores.iter().any(|s| s.id() == *l && s.believes_leader())
        {
            return *l;
        }
        assert!(Instant::now() < deadline, "no leader: {seen:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Writes `k` on whichever of `stores` leads, again while none can.
async fn put(stores: &[&Store], k: &str) -> u64 {
    let key = torngat_store::Key::new("compute", ["meeting", k]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for s in stores {
            if let Ok(r) = s
                .put(key.clone(), k.as_bytes().to_vec(), Precondition::None)
                .await
            {
                return r;
            }
        }
        assert!(Instant::now() < deadline, "no write");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn applied(store: &Store, index: u64) {
    store
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

/// A cluster of three controller voters `c1`, `c2`, `c3` (members 1 to 3, each with its record,
/// its address and its key), formed as `torngatd` forms one, all running.
struct Three {
    ca: Arc<Ca>,
    uid: ClusterUid,
    m: Vec<Member>,
}

impl Three {
    async fn form() -> Self {
        let ca = Arc::new(Ca::generate().unwrap());
        let uid = ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap());
        let mut m = Vec::new();
        for id in 1..=3 {
            m.push(Member::new(&ca, uid, id).await);
        }
        m[0].start(&ca, uid, None).await;
        let s = m[0].store().clone();
        s.initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        leader_of(&[&s], None).await;
        let first = torngat_members::NewMember {
            node: m[0].node.clone(),
            kind: MemberKind::Controller,
            address: Some(m[0].addr),
            spki_sha256: m[0].spki.clone(),
        };
        torngat_members::init_first(&s, first, OffsetDateTime::now_utc())
            .await
            .unwrap();
        for o in &m[1..] {
            s.put(
                torngat_members::record_key(o.id).unwrap(),
                torngat_members::encode(&o.record()).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        }
        let leader = m[0].leader();
        for o in &mut m[1..] {
            o.start(&ca, uid, Some(&leader)).await;
        }
        for id in [2, 3] {
            s.raft()
                .add_learner(id, Node::default(), true)
                .await
                .unwrap();
        }
        s.change_voters_if([1, 2, 3].into(), s.membership().id)
            .await
            .unwrap();
        let last = put(&[&s], "formed").await;
        for o in &m {
            applied(o.store(), last).await;
        }
        Self { ca, uid, m }
    }

    fn stores(&self, ids: &[NodeId]) -> Vec<&Store> {
        ids.iter()
            .map(|i| self.m[*i as usize - 1].store())
            .collect()
    }

    /// `torngatd recover-store` on the stopped `c1`, as far as the meeting rule sees it: its store
    /// forced to run alone, the recovery record written (its old voters `c2` and `c3`, waiting,
    /// at their recorded addresses and keys), every other membership ended. Then `c1` started
    /// again on the peer transport.
    async fn recover_c1(&mut self) {
        self.m[0].stop().await;
        let dir = member::store_dir(self.m[0].data.path());
        // As the command does: one start with no network, so that Raft repairs at a start.
        let alone = |d: std::path::PathBuf| async move {
            Store::open(
                &d,
                1,
                torngat_store::default_config(),
                torngat_store::nonet::NoNetwork,
            )
            .await
            .unwrap()
        };
        alone(dir.clone()).await.shutdown().await.unwrap();
        let summary = torngat_store::summary(&dir).await.unwrap();
        let (vote, last) = (summary.vote.unwrap(), summary.last_log.unwrap());
        let forced = torngat_store::force_single_voter(&dir, 1, last, vote)
            .await
            .unwrap();
        let s = alone(dir.clone()).await;
        leader_of(&[&s], None).await;
        let old_voters = self.m[1..]
            .iter()
            .map(|o| Old {
                id: o.id,
                node: o.node.clone(),
                address: Some(o.addr),
                spki_sha256: o.spki.clone(),
                state: OldVoterState::Waiting,
            })
            .collect();
        torngat_members::recovery::write_recovery(
            &s,
            Recovery {
                generation: 1,
                time: OffsetDateTime::now_utc(),
                id: 1,
                forced: forced.entry,
                vote_before: vote,
                old_voters,
                state: RecoveryState::Active,
                refused_by: None,
            },
        )
        .await
        .unwrap();
        torngat_members::recovery::recover(&s, 1, &BTreeSet::new(), OffsetDateTime::now_utc())
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let (ca, uid) = (self.ca.clone(), self.uid);
        self.m[0].start(&ca, uid, None).await;
        leader_of(&[self.m[0].store()], None).await;
    }

    async fn start(&mut self, id: NodeId) {
        let (ca, uid) = (self.ca.clone(), self.uid);
        self.m[id as usize - 1].start(&ca, uid, None).await;
    }

    /// Rounds of the forced controller `c1` until its recovery record says `until`, stopping each
    /// old voter once it answered `left` (as its restart as a plain node does); within 30 s.
    async fn rounds_until(&mut self, until: impl Fn(&Recovery) -> bool) -> Recovery {
        let deadline = Instant::now() + Duration::from_secs(30);
        let section = self.m[0].section();
        loop {
            let round = round(self.m[0].wired(), &section, Q).await.unwrap();
            for o in &mut self.m[1..] {
                if o.has_left() {
                    o.stop().await;
                }
            }
            let r = torngat_members::recovery::read_recovery(self.m[0].store())
                .await
                .unwrap()
                .unwrap()
                .0;
            if until(&r) {
                return r;
            }
            assert!(
                !matches!(round, Round::Void(..)),
                "the forced controller stood down: {r:?}"
            );
            assert!(Instant::now() < deadline, "not reached: {r:?}");
            tokio::time::sleep(Q.round).await;
        }
    }

    async fn stop(mut self) {
        for m in &mut self.m {
            m.stop().await;
        }
    }
}

fn all_left(r: &Recovery) -> bool {
    r.old_voters.iter().all(|v| v.state == OldVoterState::Left)
}

/// Row 25 (the bug of spec §3.1, which 10b leaves open): two old voters that come back together
/// after a recovery elect a leader of their own (a majority of the old membership) and, with 10b
/// alone, never hear of the recovered controller. With the meeting rule, the forced controller
/// calls them: their leader has led for less than the recovery's age, so it leaves (its
/// `node.json` written as a plain node's before it answers); the other, then without a working
/// leader for a while, leaves too. One cluster: the recovered controller's, which goes on alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_voters_back_together_follow_the_recovered_controller() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    t.start(2).await;
    t.start(3).await;
    let old = leader_of(&t.stores(&[2, 3]), None).await;
    assert!(old == 2 || old == 3, "the old voters lead themselves");
    let r = t.rounds_until(all_left).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(
        t.m[1].is_plain() && t.m[2].is_plain(),
        "both old voters left"
    );
    assert!(t.m[0].store().believes_leader());
    assert_eq!(
        round(t.m[0].wired(), &t.m[0].section(), Q).await.unwrap(),
        Round::On
    );
    t.stop().await;
}

/// Row 24: one old voter back alone has no leader; after the margin it answers `left`, its
/// `node.json` a plain node's: it is wiped at its next start, and joins under a new id once given
/// the role again (the join of a node, as after a restore: `after_a_recovery_a_kept_standby_
/// rejoins_by_itself`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_voter_back_alone_leaves() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    t.start(2).await;
    let r = t
        .rounds_until(|r| r.old_voters[0].state == OldVoterState::Left)
        .await;
    assert_eq!(r.old_voters[1].state, OldVoterState::Waiting, "c3 is off");
    assert!(t.m[1].is_plain());
    assert!(!t.m[2].is_plain());
    t.stop().await;
}

/// Rows 26 and 27: a recovery made on `c1` cut off from a working majority (`c1` its leader or
/// not) whose leader has led since before it. At the heal the leader refuses; the forced
/// controller makes its record void, writes `recover.json` phase `void` naming that leader, and
/// its run ends; the majority's membership, roles and data are unchanged.
async fn a_working_majority_refuses(c1_led: bool) {
    let mut t = Three::form().await;
    if !c1_led {
        t.m[0]
            .store()
            .transfer_leader(2, Duration::from_secs(20))
            .await
            .unwrap();
        leader_of(&t.stores(&[1, 2, 3]), Some(1)).await;
    }
    // The cut: c1 alone from here on.
    t.m[0].stop().await;
    let old = leader_of(&t.stores(&[2, 3]), None).await;
    // It leads for longer than the margin before the recovery is made.
    tokio::time::sleep(Q.no_leader * 2).await;
    t.recover_c1().await;
    let section = t.m[0].section();
    let (first, _) = tokio::sync::oneshot::channel();
    let ended = tokio::time::timeout(
        Duration::from_secs(30),
        lineage(
            t.m[0].wired().clone(),
            t.m[0].data.path().to_path_buf(),
            section,
            Q,
            first,
        ),
    )
    .await
    .expect("the forced controller stands down")
    .unwrap();
    assert!(ended.contains("stood down"), "{ended}");
    let r = torngat_members::recovery::read_recovery(t.m[0].store())
        .await
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(r.state, RecoveryState::Void);
    assert_eq!(r.refused_by.as_ref().map(|b| b.id), Some(old));
    let cfg = crate::node_config(t.m[0].data.path()).unwrap();
    let pointed = crate::recover::at_run(t.m[0].data.path(), &cfg)
        .unwrap()
        .unwrap();
    let old_addr = t.m[old as usize - 1].addr;
    assert_eq!(pointed.id, old);
    assert_eq!(
        pointed.control,
        Some(torngat_members::control_address(
            old_addr,
            torngat_members::CONTROL_PORT
        ))
    );
    // The majority: still controllers, still the old membership, still writing.
    assert!(!t.m[1].is_plain() && !t.m[2].is_plain());
    assert!(!t.m[1].has_left() && !t.m[2].has_left());
    let voters = t.m[old as usize - 1].store().membership().voters;
    assert_eq!(voters, BTreeSet::from([1, 2, 3]));
    let after = put(&t.stores(&[2, 3]), "after").await;
    assert!(after > 0);
    t.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_majority_that_was_working_refuses_and_the_forced_controller_stops() {
    a_working_majority_refuses(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_majority_that_replaced_the_cut_off_leader_refuses() {
    a_working_majority_refuses(true).await;
}

/// Row 28: the same split, but the majority changed its leader after the recovery: its new
/// leader cannot show that it was working when the recovery was made, so it leaves, then the
/// other: one cluster, the recovered controller's (requirement 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_majority_whose_leader_is_newer_than_the_recovery_leaves() {
    let mut t = Three::form().await;
    t.m[0].stop().await;
    let old = leader_of(&t.stores(&[2, 3]), None).await;
    tokio::time::sleep(Q.no_leader * 2).await;
    t.recover_c1().await;
    let other = if old == 2 { 3 } else { 2 };
    t.m[old as usize - 1]
        .store()
        .transfer_leader(other, Duration::from_secs(20))
        .await
        .unwrap();
    leader_of(&t.stores(&[2, 3]), Some(old)).await;
    let r = t.rounds_until(all_left).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(t.m[1].is_plain() && t.m[2].is_plain());
    t.stop().await;
}

// ---------- the leave guard ----------

/// A single voter, member 1 of a store with its record, on the peer transport, its guard
/// following its replica; and its leader known, a read made behind it.
async fn alone(voters: &[NodeId]) -> (Member, Guard) {
    let ca = Arc::new(Ca::generate().unwrap());
    let uid = ClusterUid::from_bytes([7; 16]);
    let mut m = Member::new(&ca, uid, 1).await;
    m.start(&ca, uid, None).await;
    let s = m.store().clone();
    s.initialize(voters.iter().map(|v| (*v, Node::default())).collect())
        .await
        .unwrap();
    let guard = m.run.as_ref().unwrap().guard.clone();
    (m, guard)
}

/// Row 21: a voter whose replica has a working leader and still holds it as a voter refuses an
/// instruction that ends its membership (a leave, a join of a later id): tried again soon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_with_a_working_leader_refuses_a_leave_its_replica_does_not_confirm() {
    let (m, guard) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    torngat_members::init_first(
        &s,
        torngat_members::NewMember {
            node: m.node.clone(),
            kind: MemberKind::Controller,
            address: Some(m.addr),
            spki_sha256: m.spki.clone(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    // Long after the margin, still refused: its leader works.
    while Instant::now() < deadline.min(Instant::now() + Q.no_leader * 3) {
        let e = guard.allows(1, true).unwrap_err();
        assert!(e.to_string().contains("working leader"), "{e}");
        tokio::time::sleep(Q.sample).await;
    }
    let i = |action| torngat_api::node::MemberInstruction {
        id: if action == torngat_api::node::MemberAction::Join {
            9
        } else {
            1
        },
        cluster_uid: m.section().cluster,
        kind: MemberKind::Controller,
        action,
        address: None,
        leader: None,
        run_controller: false,
    };
    for action in [
        torngat_api::node::MemberAction::Leave,
        torngat_api::node::MemberAction::Join,
    ] {
        let e = member::act_as_controller(m.data.path(), &i(action), &guard).unwrap_err();
        assert!(e.is::<Held>(), "{e}");
        assert!(!m.is_plain(), "nothing written");
    }
    let mut m = m;
    m.stop().await;
}

/// Row 22: a voter whose replica confirms the end of its membership (its record `removing` or
/// `removed`, removed the usual way) leaves at once: at the guard's next read behind the leader
/// (every [`Timing::sample`]), with a working leader all along (so never by the minute without
/// one), as before the guard. Held while its record is a voter's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_whose_replica_confirms_its_removal_leaves_at_once() {
    let (mut m, guard) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    let put = |state| {
        let r = torngat_members::Record {
            state,
            ..m.record()
        };
        let s = s.clone();
        async move {
            s.put(
                torngat_members::record_key(1).unwrap(),
                torngat_members::encode(&r).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        }
    };
    put(MemberState::Voter).await;
    tokio::time::sleep(Q.sample * 3).await;
    assert!(guard.allows(1, true).is_err(), "a voter's record");
    for state in [MemberState::Removing, MemberState::Removed] {
        put(MemberState::Voter).await;
        tokio::time::sleep(Q.sample * 3).await;
        put(state).await;
        let since = Instant::now();
        while guard.allows(1, true).is_err() {
            assert!(since.elapsed() < Q.sample * 5, "{state:?}: not allowed");
            tokio::time::sleep(Q.sample / 10).await;
        }
    }
    m.stop().await;
}

/// Row 23: a voter removed while it was stopped has a replica that never learns it (the leader
/// refuses it as removed): no working leader, so it leaves once the margin has passed since its
/// start, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_without_a_leader_for_a_minute_leaves() {
    // Two voters, the other never started: no leader, ever.
    let (mut m, guard) = alone(&[1, 2]).await;
    let started = Instant::now();
    guard.allows(1, true).unwrap_err();
    let deadline = started + Duration::from_secs(10);
    while guard.allows(1, true).is_err() {
        assert!(Instant::now() < deadline, "never allowed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(started.elapsed() >= Q.no_leader - Duration::from_millis(100));
    m.stop().await;
}

/// A guard with no replica (a member whose store cannot start) counts from the process start.
#[tokio::test]
async fn a_member_without_a_replica_counts_from_its_start() {
    let g = Guard::new(Instant::now(), Q);
    assert!(g.allows(1, false).is_err());
    tokio::time::sleep(Q.no_leader).await;
    g.allows(1, false).unwrap();
}

// ---------- the controller that stood down ----------

/// Row 31: a void recovery record makes any controller of the forced lineage stand down (its
/// round says so whatever its id); `torngatd run` on one finds `recover.json` phase `void` and
/// runs only what points to the old leader (no store, no API: `run_void`); `recover-store`
/// refuses on it, the other commands that open the store refuse as for any recovery state, and
/// `torngatd member reset` clears it, dialing the old leader, and removes the state file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_void_controller_serves_nothing_and_points_to_the_old_leader() {
    let (mut m, _) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    let mut void = sample();
    assert!(settle(&mut void, &[(2, Answer::Refused)]));
    s.put(
        torngat_members::recovery::recovery_key().unwrap(),
        torngat_members::recovery::encode_recovery(&void).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    // Member 5 of the forced lineage (not the recovered controller): it stands down too.
    let other = MemberConfig {
        id: 5,
        ..m.section()
    };
    let Round::Void(_, p) = round(m.wired(), &other, Q).await.unwrap() else {
        panic!("not void");
    };
    m.stop().await;
    let d = m.data.path();
    let section = m.section();
    crate::recover::write_void(d, &section, void.forced, &p).unwrap();
    let cfg = crate::node_config(d).unwrap();
    assert_eq!(crate::recover::at_run(d, &cfg).unwrap(), Some(p.clone()));
    assert!(crate::recover::refuse_if_cut(d).is_err());
    let control = p.control.unwrap().to_string();
    let reset = crate::reset::reset(d, None, || Ok(zeroize::Zeroizing::new("yes".into()))).unwrap();
    assert_eq!(reset.dials.as_deref(), Some(control.as_str()));
    assert!(!d.join(crate::recover::STATE_FILE).exists());
    assert!(m.is_plain());
}

/// A node that stood down and whose membership ended since (its `node.json` a plain node's) runs
/// as a plain node: the void state is removed at its start.
#[test]
fn a_void_state_goes_once_the_membership_has_ended() {
    let d = tempfile::tempdir().unwrap();
    let cfg = NodeConfig {
        role: Role::Agent,
        name: name("c1"),
        controller: Some("192.0.2.9:7443".into()),
        key: crate::node_key::KeyConfig::File,
        member: None,
        cleared_member: None,
    };
    let m = MemberConfig::controller(1, ClusterUid::from_bytes([7; 16]));
    let p = Pointed {
        id: 2,
        node: name("c2"),
        control: None,
    };
    crate::recover::write_void(d.path(), &m, sample().forced, &p).unwrap();
    assert_eq!(crate::recover::at_run(d.path(), &cfg).unwrap(), None);
    assert!(!d.path().join(crate::recover::STATE_FILE).exists());
}

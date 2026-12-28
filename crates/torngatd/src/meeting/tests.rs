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

fn follows(id: NodeId) -> Answer {
    Answer::Follows(Some(Followed { id, at: None }))
}

fn none() -> Vec<(NodeId, Recorded, Answer)> {
    Vec::new()
}

/// The old voter's answer (spec §6.2 c), row by row: a follower of a working leader follows; a
/// leader confirmed now refuses only when it led for longer than the age plus the margin, and
/// leaves otherwise; without a working leader for the margin or more it leaves, for less it waits.
#[test]
fn the_old_voter_decides_alone() {
    let s = Duration::from_secs;
    let m = s(60);
    assert_eq!(decide(Now::Follows(4), s(5), m), follows(4));
    assert_eq!(decide(Now::Leads(s(66)), s(5), m), Answer::Refused);
    assert_eq!(decide(Now::Leads(s(65)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::Leads(s(1)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::NoLeader(s(60)), s(5), m), Answer::Left);
    assert_eq!(decide(Now::NoLeader(s(600)), s(5), m), Answer::Left);
}

/// Role removal, RR-1: cleared marks under `platform/raft` (one that does not decode, one of a
/// current member) and a removal record beside them change nothing of the records the meeting
/// reads (`records_of`, behind a read of the whole prefix).
#[test]
fn cleared_marks_change_nothing_of_the_records_the_meeting_reads() {
    use torngat_members::cleared::{How, Mark, encode_mark, mark_key};
    use torngat_members::removal::{Removal, encode_removal, removal_key};
    let row = |key, value| (key, torngat_store::Versioned { revision: 3, value });
    let record = |node: &str, state| torngat_members::Record {
        node: Name::new(node).unwrap(),
        kind: MemberKind::Controller,
        state,
        address: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7445)),
        spki_sha256: "ab".repeat(32),
        since: OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    };
    let without = vec![
        row(
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(4).unwrap(),
        ),
        row(
            torngat_members::record_key(1).unwrap(),
            torngat_members::encode(&record("c1", MemberState::Voter)).unwrap(),
        ),
        row(
            torngat_members::record_key(2).unwrap(),
            torngat_members::encode(&record("c2", MemberState::Removed)).unwrap(),
        ),
        row(
            torngat_members::pin_key(1).unwrap(),
            format!(r#"{{"version":1,"spki_sha256":"{}"}}"#, "cd".repeat(32)).into_bytes(),
        ),
    ];
    let mark = Mark::new(How::Forced, OffsetDateTime::UNIX_EPOCH);
    let with: Vec<_> = without
        .iter()
        .cloned()
        .chain([
            row(mark_key(2).unwrap(), encode_mark(&mark).unwrap()),
            row(mark_key(1).unwrap(), encode_mark(&mark).unwrap()),
            row(mark_key(3).unwrap(), b"not a mark".to_vec()),
            row(
                removal_key(&Name::new("c2").unwrap(), torngat_api::node::Role::Compute).unwrap(),
                encode_removal(&Removal::open(1, OffsetDateTime::UNIX_EPOCH)).unwrap(),
            ),
        ])
        .collect();
    let read = records_of(with);
    assert_eq!(read, records_of(without));
    assert_eq!(read.keys().copied().collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(read[&1].spki_sha256, "cd".repeat(32));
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
    assert!(settle(
        &mut r,
        &[(3, Answer::Left), (2, Answer::Refused)],
        &none()
    ));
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
        &[(2, follows(3)), (3, Answer::Wait)],
        &none()
    ));
    assert_eq!(r, sample());
    assert!(settle(&mut r, &[(2, Answer::Left)], &none()));
    assert!(!settle(&mut r, &[(2, Answer::Left)], &none()), "left once");
    assert_eq!(r.state, RecoveryState::Active);
    // A refusal from no old voter of the record changes nothing.
    let mut r = sample();
    assert!(!settle(&mut r, &[(9, Answer::Refused)], &none()));
    assert_eq!(r.state, RecoveryState::Active);
}

// ---------- members on loopback ----------

fn ip(k: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, k))
}

/// A free port on `ip`, kept for this test program until it ends, as `tests/common::free` keeps
/// one: a socket bound there with `SO_REUSEADDR` that does not listen. A port picked and let go
/// could be given to another test's member (every test's members take 127.0.0.2x), above all
/// while this one is stopped, and its next bind failed `AddrInUse` (#139). The member's listener
/// (tokio's `TcpListener::bind`, `SO_REUSEADDR` too) still binds it.
fn address(ip: IpAddr) -> SocketAddr {
    static KEPT: std::sync::Mutex<Vec<tokio::net::TcpSocket>> = std::sync::Mutex::new(Vec::new());
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(SocketAddr::new(ip, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    KEPT.lock().unwrap().push(socket);
    address
}

/// One controller member: its state directory (`node.json`, a list naming the other controllers,
/// `store/`), its key and address, and while it runs, its store on the peer transport, its
/// listener (answering the meeting rule's call as `torngatd run` does) and its leave guard.
struct Member {
    id: NodeId,
    node: Name,
    addr: SocketAddr,
    key: crate::member_key::MemberKey,
    spki: String,
    data: tempfile::TempDir,
    run: Option<Run>,
    /// Started with no bootstrap leader, its listener is a voter's as `run_controller` makes it
    /// (`Wired::controller_listener`: it also takes a former member's address, Q10-2 a′).
    formers: bool,
    /// Its store's Raft configuration.
    config: openraft::Config,
    /// Its listener's answers to `Cluster.Leader` ([`Gated`]).
    answers: Arc<Gated>,
    /// The rule's durations of its guard and its listener ([`Q`] unless a test sets others).
    timing: Timing,
}

/// Tests: a member's answers to `Cluster.Leader` held while closed (open by default), and when the
/// first call came. The answer is made once released, as the listener makes it.
struct Gated {
    open: tokio::sync::watch::Sender<bool>,
    first: std::sync::OnceLock<Instant>,
}

impl Default for Gated {
    fn default() -> Self {
        Self {
            open: tokio::sync::watch::Sender::new(true),
            first: std::sync::OnceLock::new(),
        }
    }
}

/// `naming` answering only while `held` is open ([`Gated`]).
fn gated(naming: torngat_peer::leader::Naming, held: Arc<Gated>) -> torngat_peer::leader::Naming {
    Arc::new(move || {
        // Made once released: `naming`'s future reads nothing until polled.
        let (answer, held) = (naming(), held.clone());
        Box::pin(async move {
            held.first.get_or_init(Instant::now);
            // Cannot fail: `held` owns the sender while this waits.
            let _ = held.open.subscribe().wait_for(|open| *open).await;
            answer.await
        })
    })
}

struct Run {
    wired: Arc<Wired>,
    guard: Guard,
    stats: Arc<torngat_peer::listen::Stats>,
    stop: tokio::sync::oneshot::Sender<()>,
    serve: tokio::task::JoinHandle<()>,
    left: tokio::sync::watch::Receiver<bool>,
}

impl Member {
    async fn new(uid: ClusterUid, id: NodeId) -> Self {
        let node = name(&format!("c{id}"));
        let key = crate::member_key::MemberKey::generate();
        let spki = key.spki_sha256();
        let addr = address(ip(20 + id as u8));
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
            formers: false,
            config: torngat_store::default_config(),
            answers: Arc::default(),
            timing: Q,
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

    /// Opens its store on the peer transport, as `run_controller` does (no listener).
    async fn open(&self, ca: &Arc<Ca>, uid: ClusterUid) -> Arc<Wired> {
        let issuer = Issuer::Ca(ca.clone(), self.node.clone());
        let (cert, _) = member::peer_cert(&issuer, &self.key).await.unwrap();
        Arc::new(
            Wired::open(
                &member::store_dir(self.data.path()),
                self.id,
                uid,
                ca.cert_der(),
                cert,
                self.config.clone(),
            )
            .await
            .unwrap(),
        )
    }

    /// Starts its store and its listener (taking first data from `bootstrap` until it has applied
    /// its own addition), its guard following its replica, as `run_controller` does.
    async fn start(&mut self, ca: &Arc<Ca>, uid: ClusterUid, bootstrap: Option<&MemberLeader>) {
        let wired = self.open(ca, uid).await;
        let guard = Guard::new(Instant::now(), self.timing);
        let watch = guard.follow(wired.clone());
        let (left_tx, left) = tokio::sync::watch::channel(false);
        // Which leader it follows, as `run_controller`'s listener answers it (#141).
        let naming = gated(naming(watch.clone()), self.answers.clone());
        let meeting =
            OldVoter::new(watch, self.data.path().to_path_buf(), self.timing, left_tx).meeting();
        let listener = match bootstrap {
            None if self.formers => wired.controller_listener(),
            b => wired.listener(b.map(member::bootstrap)),
        }
        .with_meeting(meeting)
        .with_leader(naming);
        let stats = listener.stats();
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
            stats,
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
    /// The Raft configuration of the members added from now on ([`Three::join`]); the default
    /// when `None`.
    config: Option<openraft::Config>,
}

impl Three {
    async fn form() -> Self {
        Self::form_with(false).await
    }

    /// [`Three::form`], each listener a voter's as `run_controller` makes it when `formers`.
    async fn form_with(formers: bool) -> Self {
        let ca = Arc::new(Ca::generate().unwrap());
        let uid = ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap());
        let mut m = Vec::new();
        for id in 1..=3 {
            let mut one = Member::new(uid, id).await;
            one.formers = formers;
            m.push(one);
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
        torngat_members::pin(&s, m[0].id, &m[0].spki).await.unwrap();
        for o in &m[1..] {
            torngat_members::pin(&s, o.id, &o.spki).await.unwrap();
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
        if formers {
            // Voters now: started again as `run_controller` runs a controller that votes, with
            // a voter's listener, one at a time.
            for i in 1..3 {
                m[i].stop().await;
                m[i].start(&ca, uid, None).await;
                let stores: Vec<&Store> = m.iter().map(|o| o.store()).collect();
                let last = put(&stores, &format!("restarted-{}", i + 1)).await;
                applied(m[i].store(), last).await;
            }
        }
        Self {
            ca,
            uid,
            m,
            config: None,
        }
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
        let old_voters = self.m[1..3]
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

    /// The recovery record, read on whichever of `on` leads.
    async fn record(&self, on: &[NodeId]) -> Recovery {
        let l = leader_of(&self.stores(on), None).await;
        torngat_members::recovery::read_recovery(self.m[l as usize - 1].store())
            .await
            .unwrap()
            .unwrap()
            .0
    }

    /// A new controller `c<id>` (the next id) made a voter by the leader of `side`, as the
    /// reconciler does: its record, its start from that leader, a learner, then a voter.
    async fn join(&mut self, id: NodeId, side: &[NodeId]) {
        self.join_learner(id, side).await;
        self.promote(id, side).await;
    }

    /// The first half of [`Three::join`]: `c<id>`'s record and pin, its start from the leader of
    /// `side`, and its addition as a learner, applied on it.
    async fn join_learner(&mut self, id: NodeId, side: &[NodeId]) {
        assert_eq!(self.m.len() + 1, id as usize);
        let (ca, uid) = (self.ca.clone(), self.uid);
        let mut one = Member::new(uid, id).await;
        if let Some(config) = &self.config {
            one.config = config.clone();
        }
        self.m.push(one);
        // A side whose leader was just cut off may still elect one: each step on its leader of
        // the moment, again while none takes it.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut started = false;
        loop {
            let l = leader_of(&self.stores(side), None).await;
            let s = self.m[l as usize - 1].store().clone();
            let record = torngat_members::encode(&self.m[id as usize - 1].record()).unwrap();
            let key = torngat_members::record_key(id).unwrap();
            let spki = &self.m[id as usize - 1].spki;
            if s.put(key, record, Precondition::None).await.is_ok()
                && torngat_members::pin(&s, id, spki).await.is_ok()
            {
                if !started {
                    let boot = self.m[l as usize - 1].leader();
                    self.m[id as usize - 1].start(&ca, uid, Some(&boot)).await;
                    started = true;
                }
                let added = tokio::time::timeout(
                    Duration::from_secs(10),
                    s.raft().add_learner(id, Node::default(), true),
                )
                .await;
                if matches!(added, Ok(Ok(_))) {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "{id} not made a learner");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let last = put(&self.stores(side), &format!("learner-{id}")).await;
        applied(self.m[id as usize - 1].store(), last).await;
    }

    /// The second half of [`Three::join`]: the learner `c<id>` made a voter by the leader of
    /// `side`, applied on it.
    async fn promote(&self, id: NodeId, side: &[NodeId]) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let l = leader_of(&self.stores(side), None).await;
            let s = self.m[l as usize - 1].store().clone();
            let mut voters = s.membership().voters;
            voters.insert(id);
            if s.change_voters_if(voters, s.membership().id).await.is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "{id} not made a voter");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let last = put(&self.stores(side), &format!("joined-{id}")).await;
        applied(self.m[id as usize - 1].store(), last).await;
    }

    /// Hands the leadership of `side` to `to`, and waits for all of `side` to see it.
    async fn hand(&self, side: &[NodeId], to: NodeId) {
        let l = leader_of(&self.stores(side), None).await;
        self.m[l as usize - 1]
            .store()
            .transfer_leader(to, Duration::from_secs(20))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while leader_of(&self.stores(side), None).await != to {
            assert!(Instant::now() < deadline, "{to} does not lead");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Rounds of the forced controller `c1` until its recovery record says `until`, stopping each
    /// old voter once it answered `left` (as its restart as a plain node does); within 30 s.
    async fn rounds_until(&mut self, until: impl Fn(&Recovery) -> bool) -> Recovery {
        self.rounds_on(&[1], until).await
    }

    /// [`Three::rounds_until`], a round on each member of `lineage` (the forced lineage) each time.
    async fn rounds_on(
        &mut self,
        lineage: &[NodeId],
        until: impl Fn(&Recovery) -> bool,
    ) -> Recovery {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut round_ = Round::On;
            for id in lineage {
                let m = &self.m[*id as usize - 1];
                let r = round(
                    m.wired(),
                    &m.section(),
                    Q,
                    Duration::ZERO,
                    &mut Noted::default(),
                )
                .await
                .unwrap();
                if r != Round::On {
                    round_ = r;
                }
            }
            let round = round_;
            for o in &mut self.m[1..] {
                if o.has_left() {
                    o.stop().await;
                }
            }
            let r = self.record(lineage).await;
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
        round(
            t.m[0].wired(),
            &t.m[0].section(),
            Q,
            Duration::ZERO,
            &mut Noted::default()
        )
        .await
        .unwrap(),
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
    let mut m = Member::new(uid, 1).await;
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
    torngat_members::pin(&s, m.id, &m.spki).await.unwrap();
    // Long after the margin, still refused: its leader works.
    let end = Instant::now() + Q.no_leader * 3;
    while Instant::now() < end {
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

/// Row 23, changed by the owner's decision Q6 a (#144 S1-6b; before: it left once the margin had
/// passed since its start): a voter whose replica has no working leader (here never: the other
/// voter never starts) never leaves on that alone, however long; it waits for evidence, or for
/// `torngatd member reset`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_without_a_leader_never_leaves_on_that_alone() {
    // Two voters, the other never started: no leader, ever.
    let (mut m, guard) = alone(&[1, 2]).await;
    let end = Instant::now() + Q.no_leader * 3;
    while Instant::now() < end {
        let e = guard.allows(1, true).unwrap_err();
        assert!(e.to_string().contains("member reset"), "{e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    m.stop().await;
}

/// Changed by Q6 a (#144 S1-6b; before: it counted from the process start and allowed the leave
/// after the margin): a guard with no replica (a member whose store cannot start) has no evidence
/// and allows nothing, a voter's end or a standby's, however long.
#[tokio::test]
async fn a_member_without_a_replica_never_leaves_on_time_alone() {
    let g = Guard::new(Instant::now(), Q);
    assert!(g.allows(1, false).is_err());
    tokio::time::sleep(Q.no_leader * 2).await;
    for votes in [false, true] {
        let e = g.allows(1, votes).unwrap_err();
        assert!(e.to_string().contains("not running"), "{e}");
    }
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
    assert!(settle(&mut void, &[(2, Answer::Refused)], &none()));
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
    let Round::Void(_, p) = round(m.wired(), &other, Q, Duration::ZERO, &mut Noted::default())
        .await
        .unwrap()
    else {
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

// ---------- 10c round 1 ----------

/// Owner's decision B1 (10c round 1): the recovered cluster grew (`c4`, `c5`) and its leadership
/// moved to `c4`. Old voters still wait to be called, so the lineage's leader hands leadership back
/// to the recovered controller `c1`, which calls them: the two old voters that come back together
/// both leave. Without the hand-back, `c1` never leads again and nobody calls them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_goes_back_to_the_recovered_controller_to_call_the_old_voters() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    t.join(4, &[1]).await;
    t.join(5, &[1, 4]).await;
    t.hand(&[1, 4, 5], 4).await;
    t.start(2).await;
    t.start(3).await;
    leader_of(&t.stores(&[2, 3]), None).await;
    let r = t.rounds_on(&[1, 4, 5], all_left).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(
        t.m[1].is_plain() && t.m[2].is_plain(),
        "both old voters left"
    );
    assert_eq!(leader_of(&t.stores(&[1, 4, 5]), None).await, 1);
    t.stop().await;
}

/// Owner's decision 2 (10c round 1): the old side's leader `c4` is not an old voter of the
/// recovery record (as a member made on that side after the split would be; here `c4` joined
/// before the cut, and the record names `c2` and `c3` only), and it has led since before the
/// recovery. The
/// old voters answer that they follow `c4`, with its record as theirs hold it; `c1` calls `c4` in
/// the same round, `c4` refuses, and the record is made void naming `c4` at its address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_the_copy_does_not_hold_is_called_and_its_refusal_counts() {
    let mut t = Three::form().await;
    t.join(4, &[1]).await;
    t.m[0].stop().await;
    t.hand(&[2, 3, 4], 4).await;
    tokio::time::sleep(Q.no_leader * 2).await;
    t.recover_c1().await;
    let section = t.m[0].section();
    let deadline = Instant::now() + Duration::from_secs(30);
    let p = loop {
        let r = round(
            t.m[0].wired(),
            &section,
            Q,
            Duration::ZERO,
            &mut Noted::default(),
        )
        .await
        .unwrap();
        if let Round::Void(_, p) = r {
            break p;
        }
        assert!(Instant::now() < deadline, "never void");
        tokio::time::sleep(Q.round).await;
    };
    assert_eq!((p.id, p.node.as_str()), (4, "c4"));
    assert_eq!(
        p.control,
        Some(torngat_members::control_address(
            t.m[3].addr,
            torngat_members::CONTROL_PORT
        ))
    );
    let r = t.record(&[1]).await;
    assert_eq!(
        r.refused_by.map(|b| (b.id, b.address)),
        Some((4, Some(t.m[3].addr)))
    );
    for o in &t.m[1..4] {
        assert!(!o.is_plain() && !o.has_left(), "{} left", o.node);
    }
    t.stop().await;
}

/// Owner's decision 3 (10c round 1): the old side removed `c1` during the split. Its listeners
/// close `c1`'s connections before TLS: told as such, and `c1` does not stand down for it (nor
/// does anyone leave); it logs an error each slow round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_side_that_removed_the_recovered_controller_does_not_stop_it() {
    let mut t = Three::form().await;
    t.m[0].stop().await;
    // A write committed first: a new leader changes no membership before its own first entry is.
    put(&t.stores(&[2, 3]), "elected").await;
    t.remove(1, &[2, 3]).await;
    t.recover_c1().await;
    // It calls nobody before its records were read for the first time since its start.
    within("c1's records are read", || t.m[0].holds(1)).await;
    let to = Old {
        id: 2,
        node: t.m[1].node.clone(),
        address: Some(t.m[1].addr),
        spki_sha256: t.m[1].spki.clone(),
        state: OldVoterState::Waiting,
    };
    let f = torngat_peer::recovered::tell(
        &t.m[0].wired().dialer,
        &torngat_peer::recovered::Recorded {
            node: to.node.clone(),
            address: t.m[1].addr,
            spki_sha256: to.spki_sha256.clone(),
        }
        .member(2),
        1,
        torngat_store::LogPosition {
            term: 1,
            leader: 1,
            index: 1,
        },
        Duration::ZERO,
        Q.call,
    )
    .await
    .unwrap_err();
    assert_eq!(f.failure, Failure::ClosedBeforeTls, "{f}");
    let section = t.m[0].section();
    let mut noted = Noted::default();
    for _ in 0..5 {
        let r = round(t.m[0].wired(), &section, Q, Duration::ZERO, &mut noted)
            .await
            .unwrap();
        assert_eq!(r, Round::On);
        tokio::time::sleep(Q.round).await;
    }
    let r = t.record(&[1]).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(
        r.old_voters
            .iter()
            .all(|v| v.state == OldVoterState::Waiting)
    );
    assert!(!t.m[1].is_plain() && !t.m[2].is_plain());
    t.stop().await;
}

/// Row 29 over the wire: an old voter that has just started has had no working leader for less
/// than the margin: it answers `wait`, nothing changes, and it is asked again until it leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_voter_just_started_waits_and_is_asked_again() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    t.start(2).await;
    let section = t.m[0].section();
    let r = round(
        t.m[0].wired(),
        &section,
        Q,
        Duration::ZERO,
        &mut Noted::default(),
    )
    .await
    .unwrap();
    assert_eq!(r, Round::On);
    let r = t.record(&[1]).await;
    assert_eq!(r.old_voters[0].state, OldVoterState::Waiting, "it waits");
    assert!(!t.m[1].is_plain() && !t.m[1].has_left());
    let r = t
        .rounds_until(|r| r.old_voters[0].state == OldVoterState::Left)
        .await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(t.m[1].is_plain());
    t.stop().await;
}

/// A crash point: an old voter wrote its leave (`node.json` a plain node's) and stopped before its
/// answer reached the recovered controller. Started again it is a plain node with no listener: the
/// recovered controller asks again, gets no answer, and changes nothing (the voter stays
/// `waiting`, nothing is void).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_voter_that_left_before_its_answer_changes_nothing() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    member::leave_as_controller(t.m[1].data.path(), None).unwrap();
    assert!(t.m[1].is_plain());
    let section = t.m[0].section();
    for _ in 0..3 {
        let r = round(
            t.m[0].wired(),
            &section,
            Q,
            Duration::ZERO,
            &mut Noted::default(),
        )
        .await
        .unwrap();
        assert_eq!(r, Round::On);
    }
    let r = t.record(&[1]).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(
        r.old_voters
            .iter()
            .all(|v| v.state == OldVoterState::Waiting)
    );
    t.stop().await;
}

/// The other crash point: the record was made void and the controller stopped before it wrote
/// `recover.json`. Started again, its first round finds the record void: it writes the state and
/// ends before telling the first round done (its services never start: `after_first_round`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_void_record_found_at_the_start_stands_the_controller_down_first() {
    let (mut m, _) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    let mut void = sample();
    assert!(settle(&mut void, &[(2, Answer::Refused)], &none()));
    s.put(
        torngat_members::recovery::recovery_key().unwrap(),
        torngat_members::recovery::encode_recovery(&void).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    let (first, first_done) = tokio::sync::oneshot::channel();
    let ended = lineage(
        m.wired().clone(),
        m.data.path().to_path_buf(),
        m.section(),
        Q,
        first,
    )
    .await
    .unwrap();
    assert!(ended.contains("stood down"), "{ended}");
    assert!(first_done.await.is_err(), "the first round was told done");
    let cfg = crate::node_config(m.data.path()).unwrap();
    let p = crate::recover::at_run(m.data.path(), &cfg)
        .unwrap()
        .unwrap();
    assert_eq!(p.id, 2);
    m.stop().await;
}

/// Code review N3: on a controller that is not the only voter of its replica (any controller but
/// the forced one just after its recovery), the first round is told done at once, even with no
/// leader: its start is not held back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_round_holds_back_only_the_forced_controller() {
    let (mut m, _) = alone(&[1, 2]).await;
    let (first, first_done) = tokio::sync::oneshot::channel();
    let run = tokio::spawn(lineage(
        m.wired().clone(),
        m.data.path().to_path_buf(),
        m.section(),
        Timing {
            first_round: Duration::from_secs(20),
            ..Q
        },
        first,
    ));
    tokio::time::timeout(Duration::from_secs(1), first_done)
        .await
        .expect("held back")
        .unwrap();
    run.abort();
    m.stop().await;
}

/// Row 37, the age stated: by the wall clock, but never less than the process's own run time on
/// the monotonic clock; a wall clock that went back (the recovery in the future) is said so.
#[test]
fn the_age_stated_is_never_less_than_the_run_time() {
    let made = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
    let s = Duration::from_secs;
    let at = |d: i64| made + time::Duration::seconds(d);
    assert_eq!(recovery_age(at(600), made, s(30)), (s(600), false));
    assert_eq!(recovery_age(at(10), made, s(30)), (s(30), false));
    assert_eq!(recovery_age(at(-3600), made, s(30)), (s(30), true));
    assert_eq!(
        recovery_age(at(0), made, Duration::ZERO),
        (Duration::ZERO, false)
    );
    // A wall clock set back by an hour after the recovery: the old leader that has led for ten
    // minutes is still not taken as older than the recovery the forced controller has run since.
    let (age, behind) = recovery_age(at(-3600), made, s(900));
    assert!(behind);
    assert_eq!(decide(Now::Leads(s(600)), age, s(60)), Answer::Left);
}

/// Code review N5: a call task that panics leaves the others' answers, in their order.
#[tokio::test]
async fn one_failed_call_task_leaves_the_others() {
    let mut set = tokio::task::JoinSet::new();
    set.spawn(async { (2usize, "c") });
    set.spawn(async {
        if true {
            panic!("a call task");
        }
        (1usize, "b")
    });
    set.spawn(async { (0usize, "a") });
    assert_eq!(in_order(set).await, vec!["a", "c"]);
}

/// Big review N4, changed by Q6 a (#144 S1-6b; before: a guard whose process started a margin
/// ago, made by `Guard::open`, checked that "no working leader" counted from the replica's
/// start): a guard whose process started long ago, following a replica that has no leader, holds
/// the leave, at once and after the margin. Renamed in S1-6b fix round 1 (was
/// `a_replica_started_again_counts_from_its_own_start`: nothing is counted any more).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_started_long_after_its_process_holds_the_leave_without_a_leader() {
    let (mut m, _) = alone(&[1, 2]).await;
    let long_ago = Instant::now()
        .checked_sub(Q.no_leader * 10)
        .unwrap_or_else(Instant::now);
    let guard = Guard::new(long_ago, Q);
    guard.follow(m.wired().clone());
    assert!(guard.allows(1, true).is_err());
    tokio::time::sleep(Q.no_leader * 2).await;
    assert!(guard.allows(1, true).is_err());
    m.stop().await;
}

/// The guard's "out of the committed membership" (rows 21 to 23): a controller is out when it is
/// not a voter, a standby only when it is neither a voter nor a learner; a member the replica
/// holds as a voter is not out. Changed by S1-6b fix round 1 (B1; before: out was enough, here
/// `allows(3, true)` while 3 was a learner): out counts only for a member this replica once saw
/// in the committed membership in the same sense (a voter for a controller, a voter or a learner
/// for a standby), which only its removal undoes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_the_membership_is_a_voter_for_a_controller_and_a_learner_for_a_standby() {
    let (mut m, guard) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    // A membership change waits for an entry of the lead committed: on a loaded machine the
    // leader's first one was not yet (`UncommittedLeaderLog`, #139). A write committed is one.
    put(&[&s], "settled").await;
    s.raft()
        .add_learner(3, Node::default(), false)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !s.membership().learners.contains(&3) {
        assert!(Instant::now() < deadline, "no learner");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The working leader is confirmed throughout: only the membership decides.
    assert!(guard.allows(3, true).is_err(), "never seen as a voter");
    assert!(guard.allows(3, false).is_err(), "a learner standby");
    assert!(guard.allows(1, true).is_err(), "a voter");
    assert!(guard.allows(1, false).is_err(), "a voter");
    s.raft()
        .change_membership(
            openraft::ChangeMembers::RemoveNodes(BTreeSet::from([3])),
            false,
        )
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while guard.allows(3, false).is_err() {
        assert!(
            Instant::now() < deadline,
            "a learner taken out: no evidence"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(guard.allows(3, true).is_err(), "never seen as a voter");
    m.stop().await;
}

/// S1-6b fix round 1 (B1): a member that its replica never saw in a committed membership (a
/// learner replaying its log from the start sees early memberships without it) has no evidence
/// from being out of it, however long; nor from a refusal as removed of another member's key
/// (the replica's refusal is of its own member only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_never_seen_in_the_membership_has_no_evidence_from_being_out() {
    let (mut m, guard) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    let end = Instant::now() + Q.sample * 5;
    while Instant::now() < end {
        for votes in [false, true] {
            assert!(guard.allows(9, votes).is_err(), "never seen ({votes})");
        }
        tokio::time::sleep(Q.sample / 2).await;
    }
    let watch = guard.replica.lock().unwrap().clone().unwrap();
    watch
        .refused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(guard.allows(9, false).is_err(), "another member's refusal");
    assert!(matches!(
        guard.evidence(1, true),
        Ok(crate::kept::Evidence::Refused)
    ));
    m.stop().await;
}

/// #139: a member that comes into the committed membership between the guard's two reads (what was
/// seen, the membership now) gives no evidence: a voter of a store just opened, whose metrics are
/// empty until Raft first reports, and a learner just added. One that goes out between them does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_comes_in_between_the_guard_s_reads_is_not_out() {
    let ca = Arc::new(Ca::generate().unwrap());
    let uid = ClusterUid::from_bytes([7; 16]);
    let mut m = Member::new(uid, 1).await;
    m.start(&ca, uid, None).await;
    let s = m.store().clone();
    let guard = m.run.as_ref().unwrap().guard.clone();
    let watch = guard.replica.lock().unwrap().clone().unwrap();
    // Waits until the membership holds (or no longer holds) `id`, and notes it as the watch does.
    let noted = async |id: NodeId, held: bool| {
        s.raft()
            .wait(Some(Duration::from_secs(10)))
            .metrics(
                |m| {
                    let committed = m.committed_membership_config.membership();
                    committed.get_node(&id).is_some() == held
                },
                "the membership",
            )
            .await
            .unwrap();
        watch.see_membership(&watch.committed());
        assert!(watch.seen.lock().unwrap().members.contains(&id));
    };
    let run = tokio::runtime::Handle::current();
    let confirms = |id, votes, between: &mut dyn FnMut()| {
        tokio::task::block_in_place(|| confirms_around(&watch, id, votes, between))
    };

    assert_eq!(watch.committed(), (vec![], vec![]), "a store just opened");
    let why = confirms(1, true, &mut || {
        run.block_on(async {
            s.initialize(BTreeMap::from([(1, Node::default())]))
                .await
                .unwrap();
            noted(1, true).await;
        });
    });
    assert_eq!(why, None, "a voter that came in");

    leader_of(&[&s], None).await;
    // A membership change waits for an entry of the lead committed (`UncommittedLeaderLog`).
    put(&[&s], "settled").await;
    let why = confirms(3, false, &mut || {
        run.block_on(async {
            s.raft()
                .add_learner(3, Node::default(), false)
                .await
                .unwrap();
            noted(3, true).await;
        });
    });
    assert_eq!(why, None, "a learner that came in");
    let why = confirms(3, false, &mut || {
        run.block_on(async {
            let out = openraft::ChangeMembers::RemoveNodes(BTreeSet::from([3]));
            s.raft().change_membership(out, false).await.unwrap();
            noted(3, false).await;
        });
    });
    assert_eq!(why, Some(Evidence::Records), "a learner taken out");
    // Nobody is out of an empty membership, whatever was seen before.
    assert!(!is_out(1, true, &(vec![], vec![])) && !is_out(1, false, &(vec![], vec![])));
    assert!(is_out(1, true, &(vec![2], vec![1, 2])) && !is_out(1, false, &(vec![2], vec![1, 2])));
    m.stop().await;
}

/// S1-6b fix round 3 (B3): the guard never holds Raft's metrics borrowed while it waits for its
/// own lock of the members seen. With that lock held elsewhere (here by another thread, until the
/// writes were seen applied, however long the disk takes for them),
/// and the guard's watch noting a membership meanwhile (its loop on each metrics change, and one
/// more call), Raft goes on publishing its metrics: writes are made and seen applied, and Raft
/// answers at once what needs no disk ([`turns_of_raft`]), before them and after. Before,
/// the watch borrowed the metrics, then waited for the lock, and Raft's core blocked on its next
/// publication (a writer-preferring lock) until the lock was let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lock_of_the_members_seen_never_holds_raft_back() {
    let (mut m, guard) = alone(&[1]).await;
    let s = m.store().clone();
    leader_of(&[&s], None).await;
    let watch = guard.replica.lock().unwrap().clone().unwrap();
    let (locked, is_locked) = std::sync::mpsc::channel();
    let (let_go, may_let_go) = std::sync::mpsc::channel::<()>();
    let w = watch.clone();
    let holder = std::thread::spawn(move || {
        let _held = w.seen.lock().unwrap();
        locked.send(()).unwrap();
        // Told once the writes were made. Behind the lock they would never be, and whoever reads
        // Raft's metrics would wait with them: the limit only lets the test end, and fail.
        may_let_go.recv_timeout(Duration::from_secs(25)).is_ok()
    });
    is_locked.recv().unwrap();
    let w = watch.clone();
    let noting = std::thread::spawn(move || w.see_membership(&w.committed()));
    std::thread::sleep(Duration::from_millis(100));
    let before = turns_of_raft(&s).await;
    for k in ["seen-1", "seen-2", "seen-3"] {
        let at = put(&[&s], k).await;
        applied(&s, at).await;
    }
    let after = turns_of_raft(&s).await;
    // Refused when the holder gave up waiting: the lock is let go already.
    let _ = let_go.send(());
    let held_until_written = holder.join().unwrap();
    noting.join().unwrap();
    for (when, took) in [("before", before), ("after", after)] {
        assert!(
            took < Duration::from_secs(2),
            "Raft held back {when} the writes: {took:?}"
        );
    }
    assert!(held_until_written, "Raft held back behind the lock");
    m.stop().await;
}

/// How long Raft's core takes to answer three questions, one after the other, about what it holds in
/// memory. It publishes its metrics between two of them, so one that is held back there answers the
/// second late; no disk is waited for.
async fn turns_of_raft(s: &Store) -> Duration {
    let since = Instant::now();
    for _ in 0..3 {
        s.raft().with_raft_state(|_| ()).await.unwrap();
    }
    since.elapsed()
}

/// The timings keep their constraints (next to [`Timing::DEFAULT`]).
#[test]
fn the_default_timings_keep_their_constraints() {
    assert!(Timing::DEFAULT.holds());
}
// ---------- 10c round 2 ----------

/// Code review B1 (10c round 2): the forced controller started again. Raft's metrics hold no
/// membership until its replica has started, so whether it is the only voter is decided from the
/// membership its replica loaded: its first round is waited for before anything is served. Its
/// old voter takes the call's connection and answers nothing until the test closes it, a second
/// later: well within the dialer's `HANDSHAKE_TIMEOUT`, which would end the round too (#139: it
/// ended after a second, as the test looked). `lineage` runs as soon as the store has opened,
/// several times over (not a timing that happens to work). At a last start the old voter keeps the
/// connection: the call's own limit ends the round, before the dialer's would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_controller_started_again_holds_back_its_start_for_its_first_round() {
    let ca = Arc::new(Ca::generate().unwrap());
    let uid = ClusterUid::from_bytes([7; 16]);
    let mut m = Member::new(uid, 1).await;
    m.start(&ca, uid, None).await;
    let s = m.store().clone();
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    leader_of(&[&s], None).await;
    let silent = tokio::net::TcpListener::bind(SocketAddr::new(ip(30), 0))
        .await
        .unwrap();
    let mut r = sample();
    r.old_voters.truncate(1);
    r.old_voters[0].address = Some(silent.local_addr().unwrap());
    r.time = OffsetDateTime::now_utc();
    torngat_members::recovery::write_recovery(&s, r)
        .await
        .unwrap();
    m.stop().await;
    // Longer than the test takes: a round ends when the old voter closes, and no second one begins.
    let long = Timing {
        call: Duration::from_secs(60),
        first_round: Duration::from_secs(60),
        round: Duration::from_secs(120),
        ..Q
    };
    let short = Timing {
        call: Duration::from_secs(5),
        ..long
    };
    let soon = Duration::from_secs(20);
    // Less than the dialer's 10 s, which also run from the connection.
    let before_the_dialer = Duration::from_secs(8);
    let closed = (long, false, soon);
    let kept = (short, true, before_the_dialer);
    for (timing, keeps, within) in [closed, closed, closed, closed, closed, kept] {
        let wired = m.open(&ca, uid).await;
        let (first, mut first_done) = tokio::sync::oneshot::channel();
        let run = tokio::spawn(lineage(
            wired.clone(),
            m.data.path().to_path_buf(),
            m.section(),
            timing,
            first,
        ));
        let (called, _) = tokio::select! {
            biased;
            _ = &mut first_done => panic!("the start was not held back for the first call"),
            c = tokio::time::timeout(soon, silent.accept()) => {
                c.expect("the old voter is called").unwrap()
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut first_done)
                .await
                .is_err(),
            "the start was not held back for the first round"
        );
        let _called = keeps.then_some(called);
        tokio::time::timeout(within, first_done)
            .await
            .expect("held back past the first round")
            .unwrap();
        run.abort();
        let _ = run.await;
        wired.store.shutdown().await.unwrap();
    }
}

fn place(id: NodeId, k: u8, key: &str) -> Recorded {
    Recorded {
        node: name(&format!("c{id}")),
        address: SocketAddr::from(([198, 51, 100, k], 7445)),
        spki_sha256: key.repeat(32),
    }
}

fn follows_at(id: NodeId, at: &Recorded) -> Answer {
    Answer::Follows(Some(Followed {
        id,
        at: Some(at.clone()),
    }))
}

fn held(id: NodeId, state: MemberState, key: &str) -> torngat_members::Record {
    torngat_members::Record {
        node: name(&format!("c{id}")),
        kind: MemberKind::Controller,
        state,
        address: None,
        spki_sha256: key.repeat(32),
        since: OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    }
}

fn places(
    r: &Recovery,
    answers: &[(NodeId, Answer)],
    own: &BTreeMap<NodeId, Record>,
) -> Vec<(NodeId, Recorded)> {
    beyond(r, answers, own, &mut Noted::default(), Q.slow_round)
}

/// Security review N1 (10c round 2): one old voter cannot hide the leader another places. The
/// first answer places `c4` somewhere hostile (another address and key), the second at the true
/// leader: both are called, and the true leader's refusal makes the record void at its address.
/// A member is called at no more than [`PLACES_MAX`] places, each once.
#[test]
fn one_old_voter_cannot_hide_the_leader_another_places() {
    let r = sample();
    let (hostile, truth) = (place(4, 66, "ee"), place(4, 4, "cd"));
    let answers = [(2, follows_at(4, &hostile)), (3, follows_at(4, &truth))];
    assert_eq!(
        places(&r, &answers, &BTreeMap::new()),
        vec![(4, hostile.clone()), (4, truth.clone())]
    );
    let mut void = r.clone();
    assert!(settle(
        &mut void,
        &answers,
        &[(4, truth.clone(), Answer::Refused)]
    ));
    assert_eq!(void.state, RecoveryState::Void);
    assert_eq!(
        void.refused_by,
        Some(RefusedBy {
            id: 4,
            node: name("c4"),
            address: Some(truth.address),
        })
    );
    // The same place once, and no more than the cap per member.
    let many: Vec<_> = (0..10u8)
        .flat_map(|k| [2, 3].map(|by| (by, follows_at(4, &place(4, k, "cd")))))
        .collect();
    let called = places(&r, &many, &BTreeMap::new());
    assert_eq!(called.len(), PLACES_MAX);
    assert_eq!(
        called,
        (0..PLACES_MAX as u8)
            .map(|k| (4, place(4, k, "cd")))
            .collect::<Vec<_>>()
    );
}

/// Security review N3 (10c round 2): a leader is checked against this controller's own records. A
/// member it holds and has not removed (one of its own cluster: a voter, one being removed) is not
/// called; a member it holds as removed is called only at a place with the name and key it holds;
/// a member it does not hold is called where the voter places it. Never the forced controller, nor
/// an old voter already called at its recorded address.
#[test]
fn a_followed_leader_is_checked_against_the_controller_s_own_records() {
    let r = sample();
    let own = BTreeMap::from([
        (4, held(4, MemberState::Voter, "cd")),
        (5, held(5, MemberState::Removed, "cd")),
        (6, held(6, MemberState::Removing, "cd")),
    ]);
    let answers = [
        (2, follows_at(4, &place(4, 4, "cd"))),
        (2, follows_at(5, &place(5, 5, "ee"))),
        (3, follows_at(5, &place(5, 5, "cd"))),
        (3, follows_at(6, &place(6, 6, "cd"))),
        (3, follows_at(7, &place(7, 7, "ee"))),
        (3, follows_at(1, &place(1, 1, "cd"))),
        (3, follows_at(2, &place(2, 2, "ab"))),
    ];
    assert_eq!(
        places(&r, &answers, &own),
        vec![(5, place(5, 5, "cd")), (7, place(7, 7, "ee"))]
    );
    // Another name for a removed member is not taken either.
    let renamed = Recorded {
        node: name("c9"),
        ..place(5, 5, "cd")
    };
    assert!(places(&r, &[(2, follows_at(5, &renamed))], &own).is_empty());
}

/// Code review N3 (10c round 2): an old voter of the record with no recorded address that another
/// old voter follows is called where that voter places it, only under the name and key of the
/// record; its answer counts as an old voter's (`left` marks it; `refused` voids, naming it at
/// that place).
#[test]
fn an_old_voter_without_an_address_is_called_where_another_places_it() {
    let mut r = sample();
    r.old_voters[1].address = None;
    let at = place(3, 3, "ab");
    let answers = [(2, follows_at(3, &at))];
    assert_eq!(
        places(&r, &answers, &BTreeMap::new()),
        vec![(3, at.clone())]
    );
    assert!(
        places(
            &r,
            &[(2, follows_at(3, &place(3, 3, "ee")))],
            &BTreeMap::new()
        )
        .is_empty()
    );
    let mut left = r.clone();
    assert!(settle(
        &mut left,
        &answers,
        &[(3, at.clone(), Answer::Left)]
    ));
    assert_eq!(left.old_voters[1].state, OldVoterState::Left);
    assert_eq!(left.state, RecoveryState::Active);
    let mut void = r.clone();
    assert!(settle(
        &mut void,
        &answers,
        &[(3, at.clone(), Answer::Refused)]
    ));
    assert_eq!(
        void.refused_by.map(|b| (b.id, b.address)),
        Some((3, Some(at.address)))
    );
    // One that left is not called again.
    let mut gone = r;
    gone.old_voters[1].state = OldVoterState::Left;
    assert!(places(&gone, &answers, &BTreeMap::new()).is_empty());
}

/// Code review N2 (10c round 2): the recovered controller's record is `removing` (the reconciler
/// takes it out): the lineage's leader does not hand leadership back to it, which would only make
/// the reconciler move it away again. Nobody calls the old voters then (said in the docs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_hand_back_to_a_recovered_controller_being_removed() {
    let mut t = Three::form().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    t.join(4, &[1]).await;
    t.hand(&[1, 4], 4).await;
    let removing = torngat_members::Record {
        state: MemberState::Removing,
        ..t.m[0].record()
    };
    let s = t.m[3].store().clone();
    let deadline = Instant::now() + Duration::from_secs(30);
    while s
        .put(
            torngat_members::record_key(1).unwrap(),
            torngat_members::encode(&removing).unwrap(),
            Precondition::None,
        )
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "c1's record not written");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let last = put(&[&s], "removing-c1").await;
    applied(t.m[0].store(), last).await;
    let section = t.m[3].section();
    let mut noted = Noted::default();
    for _ in 0..5 {
        let r = round(t.m[3].wired(), &section, Q, Duration::ZERO, &mut noted)
            .await
            .unwrap();
        assert_eq!(r, Round::On);
        tokio::time::sleep(Q.round).await;
    }
    assert_eq!(leader_of(&t.stores(&[1, 4]), None).await, 4);
    t.stop().await;
}

/// Security review N2 (10c round 2): the failures noted for the logs stay bounded whatever ids the
/// old voters name; one just noted is still not logged again within the period.
#[tokio::test]
async fn the_failures_noted_stay_bounded() {
    let mut n = Noted::default();
    for id in 0..10_000 {
        assert!(n.due(id, "unplaced", Q.slow_round));
    }
    assert!(n.len() <= NOTED_MAX, "{}", n.len());
    assert!(!n.due(9_999, "unplaced", Q.slow_round));
}

/// 10c round 3: a controller whose replica has no membership yet (not yet added) is not the only
/// voter, and is told so as soon as Raft's core answers: its start waits for no bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_with_no_membership_is_not_held_back() {
    let ca = Arc::new(Ca::generate().unwrap());
    let uid = ClusterUid::from_bytes([7; 16]);
    let m = Member::new(uid, 1).await;
    let wired = m.open(&ca, uid).await;
    let (first, first_done) = tokio::sync::oneshot::channel();
    let run = tokio::spawn(lineage(
        wired.clone(),
        m.data.path().to_path_buf(),
        m.section(),
        Timing {
            first_round: Duration::from_secs(20),
            ..Q
        },
        first,
    ));
    tokio::time::timeout(Duration::from_secs(1), first_done)
        .await
        .expect("held back")
        .unwrap();
    assert!(!only_voter(&wired.store, 1).await);
    run.abort();
    let _ = run.await;
    wired.store.shutdown().await.unwrap();
}
// ---------- Q10-2 a′: a removed member asks a voter ----------

impl Member {
    /// Its replica's watch.
    fn watch(&self) -> Arc<Watch> {
        let guard = &self.run.as_ref().unwrap().guard;
        guard.replica.lock().unwrap().clone().unwrap()
    }

    /// The probes its watch has made so far.
    fn probes(&self) -> usize {
        self.watch()
            .probes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Its listener's full handshakes so far (each probe it is asked makes one).
    fn handshakes(&self) -> u64 {
        self.run
            .as_ref()
            .unwrap()
            .stats
            .full_handshakes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The evidence its guard has for the end of its own membership (`votes`: as a voter's).
    fn evidence(&self, votes: bool) -> Result<crate::kept::Evidence, Held> {
        self.run.as_ref().unwrap().guard.evidence(self.id, votes)
    }

    /// [`Member::evidence`], waited for up to `within`.
    async fn evidence_within(&self, votes: bool, within: Duration) -> crate::kept::Evidence {
        let deadline = Instant::now() + within;
        loop {
            match self.evidence(votes) {
                Ok(e) => return e,
                Err(e) => assert!(Instant::now() < deadline, "member {}: {e}", self.id),
            }
            tokio::time::sleep(Q.sample / 2).await;
        }
    }
}

impl Three {
    /// A standby `c<id>` (the next id): its record a non-voting member's, started from the
    /// leader of `side` and made its learner, caught up.
    async fn standby(&mut self, id: NodeId, side: &[NodeId]) {
        assert_eq!(self.m.len() + 1, id as usize);
        let (ca, uid) = (self.ca.clone(), self.uid);
        let one = Member::new(uid, id).await;
        self.m.extend([one]);
        let l = leader_of(&self.stores(side), None).await;
        let s = self.m[l as usize - 1].store().clone();
        let me = &self.m[id as usize - 1];
        let record = torngat_members::Record {
            kind: MemberKind::NonVoting,
            state: MemberState::Ready,
            ..me.record()
        };
        s.put(
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&record).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        torngat_members::pin(&s, id, &me.spki).await.unwrap();
        let boot = self.m[l as usize - 1].leader();
        self.m[id as usize - 1].start(&ca, uid, Some(&boot)).await;
        s.raft()
            .add_learner(id, Node::default(), true)
            .await
            .unwrap();
        let last = put(&self.stores(side), &format!("standby-{id}")).await;
        applied(self.m[id as usize - 1].store(), last).await;
    }

    /// Ends member `id` on the leader of `side` (`id` stopped, so its replica sees none of it):
    /// out of Raft's membership, then its record `removed`, applied on all of `side` and in the
    /// copy of the records that each decides from.
    async fn remove(&self, id: NodeId, side: &[NodeId]) {
        // A write of the leader's term committed first: Raft refuses a membership change until the
        // leader's own blank entry is committed (a leader just handed over may not have it yet).
        put(&self.stores(side), &format!("before-removing-{id}")).await;
        let l = leader_of(&self.stores(side), None).await;
        let s = self.m[l as usize - 1].store().clone();
        let mut voters = s.membership().voters;
        if voters.remove(&id) {
            s.change_voters_if(voters, s.membership().id).await.unwrap();
        }
        if s.membership().learners.contains(&id) {
            s.raft()
                .change_membership(
                    openraft::ChangeMembers::RemoveNodes(BTreeSet::from([id])),
                    false,
                )
                .await
                .unwrap();
        }
        let key = torngat_members::record_key(id).unwrap();
        let held = s.get(&key).await.unwrap().unwrap();
        let removed = torngat_members::Record {
            state: MemberState::Removed,
            ..torngat_members::decode(&held.value).unwrap()
        };
        s.put(
            key,
            torngat_members::encode(&removed).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        let last = put(&self.stores(side), &format!("removed-{id}")).await;
        for i in side {
            let one = &self.m[*i as usize - 1];
            applied(one.store(), last).await;
            within("its records say so", || one.holds_removed(id) == Some(true)).await;
        }
    }
}

/// Q10-2 a′: a member removed while it was stopped gets its evidence once started: a voter's
/// listener takes its former address and refuses it as removed, at its read behind the leader it
/// names, or at the voter its probe asks. First a voter; then a standby whose last leader is
/// stopped too (its probe asks the other voter, which has no quorum and still refuses it). Before:
/// closed before TLS, no evidence, held until `torngatd member reset`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removed_while_stopped_gets_its_evidence_from_a_voter() {
    let mut t = Three::form_with(true).await;
    t.standby(4, &[1, 2, 3]).await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    let x = (1..=3).find(|i| *i != l).unwrap();
    let side: Vec<NodeId> = (1..=3).filter(|i| *i != x).collect();
    t.m[x as usize - 1].stop().await;
    t.remove(x, &side).await;
    t.start(x).await;
    let within = Duration::from_secs(20);
    assert_eq!(
        t.m[x as usize - 1].evidence_within(true, within).await,
        crate::kept::Evidence::Refused
    );
    // A standby whose last leader is stopped too.
    t.m[3].stop().await;
    t.remove(4, &side).await;
    let l = leader_of(&t.stores(&side), None).await;
    t.m[l as usize - 1].stop().await;
    t.start(4).await;
    assert_eq!(
        t.m[3].evidence_within(false, within).await,
        crate::kept::Evidence::Refused
    );
    t.stop().await;
}

/// Q10-2 a′, rule against option d (guard): a live standby and the one voter left without a
/// quorum. The standby's read is never made, so it asks a voter at each sample: the live voter
/// takes it as a member and refuses nothing, the others are off. However long, no evidence for
/// either, and no time without a leader counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_without_a_refusal_gives_no_evidence_however_long() {
    let mut t = Three::form_with(true).await;
    t.standby(4, &[1, 2, 3]).await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    for i in (1..=3).filter(|i| *i != l) {
        t.m[i as usize - 1].stop().await;
    }
    let asked = t.m[3].probes();
    let end = Instant::now() + Q.no_leader * 3;
    while Instant::now() < end {
        assert!(t.m[3].evidence(false).is_err(), "the live standby");
        assert!(t.m[l as usize - 1].evidence(true).is_err(), "the voter");
        tokio::time::sleep(Q.sample / 2).await;
    }
    assert!(t.m[3].probes() > asked, "the standby asked no voter");
    t.stop().await;
}

/// Q10-2 a′, the probe's bounds: a member whose read behind its leader is made asks no voter
/// (none of the voters' listeners sees a new connection); one whose read fails asks one voter per
/// sample at most, the voters in turn (the one voter left running is asked about one sample in
/// three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_a_working_leader_asks_no_voter_and_one_without_asks_one_per_sample() {
    let mut t = Three::form_with(true).await;
    t.standby(4, &[1, 2, 3]).await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    // A working leader.
    tokio::time::sleep(Q.sample * 3).await;
    let (asked, shakes): (usize, Vec<u64>) = (
        t.m[3].probes(),
        t.m[..3].iter().map(Member::handshakes).collect(),
    );
    tokio::time::sleep(Q.sample * 20).await;
    assert_eq!(t.m[3].probes(), asked, "a probe with a working leader");
    assert_eq!(
        t.m[..3].iter().map(Member::handshakes).collect::<Vec<_>>(),
        shakes,
        "a voter's listener saw a new connection"
    );
    // No working leader: the voters but `l` stopped.
    for i in (1..=3).filter(|i| *i != l) {
        t.m[i as usize - 1].stop().await;
    }
    let (asked, shakes, since) = (
        t.m[3].probes(),
        t.m[l as usize - 1].handshakes(),
        Instant::now(),
    );
    let deadline = since + Duration::from_secs(30);
    while t.m[3].probes() < asked + 9 {
        assert!(Instant::now() < deadline, "the standby asks too few voters");
        tokio::time::sleep(Q.sample).await;
    }
    let (probes, elapsed) = (t.m[3].probes() - asked, since.elapsed());
    let samples = elapsed.as_millis() / Q.sample.as_millis() + 1;
    assert!(
        probes as u128 <= samples,
        "{probes} probes in {samples} samples"
    );
    let at_l = t.m[l as usize - 1].handshakes() - shakes;
    assert!(at_l >= 1, "the running voter never asked");
    assert!(
        at_l as usize <= probes / 3 + 1,
        "{at_l} of {probes} probes to one voter of three"
    );
    t.stop().await;
}

/// Q10-2 a′ (guard): the refusal, once noted, is never cleared: later samples whose read is not
/// made ask no voter, and the evidence stays, however long. A live standby whose voters but one
/// are off: it probes at each sample until its latch is set, then never again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_refused_latch_outlives_a_later_probe() {
    let mut t = Three::form_with(true).await;
    t.standby(4, &[1, 2, 3]).await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    for i in (1..=3).filter(|i| *i != l) {
        t.m[i as usize - 1].stop().await;
    }
    let s = &t.m[3];
    let deadline = Instant::now() + Duration::from_secs(20);
    while s.probes() < 2 {
        assert!(Instant::now() < deadline, "no probe");
        tokio::time::sleep(Q.sample).await;
    }
    assert!(s.evidence(false).is_err());
    s.watch()
        .refused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // A probe in progress when the latch was set ends within its bound.
    tokio::time::sleep(Q.call + Q.sample).await;
    let asked = s.probes();
    let end = Instant::now() + Q.no_leader * 2;
    while Instant::now() < end {
        assert_eq!(s.evidence(false).unwrap(), crate::kept::Evidence::Refused);
        tokio::time::sleep(Q.sample / 2).await;
    }
    assert_eq!(s.probes(), asked, "a probe once refused");
    t.stop().await;
}

/// Q10-2-a4: after a forced recovery, a member of the side it replaced (here a standby, stopped
/// through the recovery) gets no evidence from the recovered controller while an old voter still
/// waits: its listener closes the former address before TLS (guard). Once every old voter has
/// left, it takes it and refuses it as removed: evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_evidence_from_a_recovered_controller_while_an_old_voter_waits() {
    let mut t = Three::form_with(true).await;
    t.standby(4, &[1, 2, 3]).await;
    t.m[3].stop().await;
    t.m[2].stop().await;
    t.m[1].stop().await;
    t.recover_c1().await;
    let closed = t.m[0].run.as_ref().unwrap().stats.clone();
    let refused_before = closed
        .refused_source
        .load(std::sync::atomic::Ordering::SeqCst);
    t.start(4).await;
    let end = Instant::now() + Q.no_leader * 2;
    while Instant::now() < end {
        assert!(t.m[3].evidence(false).is_err(), "while an old voter waits");
        tokio::time::sleep(Q.sample / 2).await;
    }
    assert!(
        closed
            .refused_source
            .load(std::sync::atomic::Ordering::SeqCst)
            > refused_before,
        "the standby never reached the recovered controller"
    );
    let r = torngat_members::recovery::update_recovery(t.m[0].store(), 1, |r| {
        for v in &mut r.old_voters {
            v.state = OldVoterState::Left;
        }
        true
    })
    .await
    .unwrap()
    .unwrap();
    assert!(all_left(&r) && r.state == RecoveryState::Active);
    assert_eq!(
        t.m[3].evidence_within(false, Duration::from_secs(20)).await,
        crate::kept::Evidence::Refused
    );
    t.stop().await;
}

/// Owner's decision 3 (10c round 1) with Q10-2 a′: the old side removed `c1` during the split,
/// and its voters' listeners, as `run_controller` makes them, take `c1`'s former address and
/// refuse it as removed (before: closed before TLS, `an_old_side_that_removed_the_recovered_
/// controller_does_not_stop_it`). Told apart as such, and logged as before; `c1` does not stand
/// down for it, nor does anyone leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_side_that_removed_the_recovered_controller_refuses_it_as_removed() {
    let mut t = Three::form_with(true).await;
    t.m[0].stop().await;
    // A write committed first: a new leader changes no membership before its own first entry is.
    put(&t.stores(&[2, 3]), "elected").await;
    t.remove(1, &[2, 3]).await;
    t.recover_c1().await;
    // It calls nobody before its records were read for the first time since its start.
    within("c1's records are read", || t.m[0].holds(1)).await;
    let f = torngat_peer::recovered::tell(
        &t.m[0].wired().dialer,
        &torngat_peer::recovered::Recorded {
            node: t.m[1].node.clone(),
            address: t.m[1].addr,
            spki_sha256: t.m[1].spki.clone(),
        }
        .member(2),
        1,
        torngat_store::LogPosition {
            term: 1,
            leader: 1,
            index: 1,
        },
        Duration::ZERO,
        Q.call,
    )
    .await
    .unwrap_err();
    assert_eq!(f.failure, Failure::Removed, "{f}");
    let section = t.m[0].section();
    let mut noted = Noted::default();
    for _ in 0..5 {
        let r = round(t.m[0].wired(), &section, Q, Duration::ZERO, &mut noted)
            .await
            .unwrap();
        assert_eq!(r, Round::On);
        tokio::time::sleep(Q.round).await;
    }
    let r = t.record(&[1]).await;
    assert_eq!(r.state, RecoveryState::Active);
    assert!(
        r.old_voters
            .iter()
            .all(|v| v.state == OldVoterState::Waiting)
    );
    assert!(!t.m[1].is_plain() && !t.m[2].is_plain());
    t.stop().await;
}

// ---------- #141: a member that was away asks the voters it knows ----------

impl Member {
    /// Whether its replica cannot catch up by itself now.
    fn stuck(&self) -> bool {
        self.watch().stuck().is_some()
    }

    /// What its guard gives the program's report for the node's status (`member_fault`, #141 PR
    /// 2), as `program::report` reads it.
    fn fault(&self) -> Option<&'static str> {
        self.run.as_ref().unwrap().guard.fault()
    }

    /// Why its replica cannot catch up by itself now, if it cannot.
    fn stuck_kind(&self) -> Option<crate::meeting::Stuck> {
        self.watch().stuck()
    }

    /// The text of the last line its replica logged that it cannot catch up.
    fn last_stuck_line(&self) -> Option<&'static str> {
        *self.watch().last_stuck_line.lock().unwrap()
    }

    /// How many times its replica logged that the controllers it reaches have no leader.
    fn no_leader_lines(&self) -> usize {
        self.watch()
            .no_leader_lines
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether its replica's watch has made a read behind a working leader since it started.
    fn has_read_behind_leader(&self) -> bool {
        self.watch().working.lock().unwrap().is_some()
    }

    /// How many times its replica logged that it cannot catch up.
    fn stuck_lines(&self) -> usize {
        self.watch()
            .stuck_lines
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The index its replica has applied.
    fn applied(&self) -> u64 {
        self.store().progress().1
    }

    /// Whether its records hold member `id`. They are a copy, read again after the change that its
    /// replica applied (`torngat_peer`'s `StoredRoster`): once that is applied, wait for this.
    fn holds(&self, id: NodeId) -> bool {
        self.holds_removed(id).is_some()
    }

    /// Whether the record of member `id` is a removed one, if its records hold it.
    fn holds_removed(&self, id: NodeId) -> Option<bool> {
        use torngat_peer::Roster;
        let records = self.wired().roster.members()?;
        records.iter().find(|r| r.id == id).map(|r| r.removed)
    }
}

/// Waits (up to 30 s) for `cond`.
async fn within(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Q.sample).await;
    }
}

/// Spec §2.2: `c1` stopped; `c4` added by the leader of `c2` and `c3`, made a voter, then made
/// the leader; a write after it, whose index is returned.
async fn cut_off_while_added(t: &mut Three) -> u64 {
    t.m[0].stop().await;
    t.join(4, &[2, 3]).await;
    t.hand(&[2, 3, 4], 4).await;
    put(&t.stores(&[2, 3, 4]), "while-away").await
}

/// #141, the owner's first test: a controller that was away during the whole addition of a new
/// controller, which then leads, catches up with no operator step once both voters it knows are
/// up (both follow the new leader: a majority of the three it knows). Its records then hold the
/// new leader, the introduction ends, and all four agree on the leader. Before: it refused the
/// new leader's appends for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_cut_off_while_a_new_one_was_added_catches_up_when_the_new_one_leads() {
    let mut t = Three::form().await;
    let last = cut_off_while_added(&mut t).await;
    assert!(t.m[3].holds(4));
    t.start(1).await;
    applied(t.m[0].store(), last).await;
    within("its records hold the new leader", || t.m[0].holds(4)).await;
    within("the introduction ends once the records hold it", || {
        t.m[0].wired().introduced().is_none()
    })
    .await;
    assert_eq!(leader_of(&t.stores(&[1, 2, 3, 4]), None).await, 4);
    t.stop().await;
}

/// The same, the new leader's log compacted past what the returning controller has: it catches
/// up by a snapshot the introduction lets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_cut_off_while_a_new_one_was_added_catches_up_by_a_snapshot() {
    let mut t = Three::form().await;
    t.config = Some(openraft::Config {
        max_in_snapshot_log_to_keep: 0,
        ..torngat_store::default_config()
    });
    let mut last = cut_off_while_added(&mut t).await;
    for i in 0..20 {
        last = put(&t.stores(&[2, 3, 4]), &format!("more-{i}")).await;
    }
    let d = t.m[3].store().clone();
    applied(&d, last).await;
    d.raft().trigger().snapshot().await.unwrap();
    d.raft()
        .wait(Some(Duration::from_secs(20)))
        .metrics(
            |m| m.snapshot.map(|l| l.index) >= Some(last),
            "snapshot built",
        )
        .await
        .unwrap();
    d.raft().trigger().purge_log(last).await.unwrap();
    t.start(1).await;
    applied(t.m[0].store(), last).await;
    let (_, _, snapshot) = t.m[0].store().progress();
    assert!(
        snapshot >= last,
        "caught up by a snapshot: {snapshot} < {last}"
    );
    t.stop().await;
}

/// Case 10: one of the two other voters it knows is down (the cluster runs without it, five
/// voters with the new ones). Fewer than a majority of the three it knows can answer: nothing is
/// introduced, its copy stays behind, and after `no_leader` it cannot catch up (logged). Once that
/// voter is back, a majority names the leader: it catches up, and the condition ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_one_of_its_two_known_voters_down_it_waits_and_then_catches_up() {
    let mut t = Three::form().await;
    t.m[0].stop().await;
    t.join(4, &[2, 3]).await;
    t.join(5, &[2, 3, 4]).await;
    t.hand(&[2, 3, 4, 5], 4).await;
    t.m[2].stop().await;
    let last = put(&t.stores(&[2, 4, 5]), "c3-down").await;
    t.start(1).await;
    within("it cannot catch up", || t.m[0].stuck()).await;
    within("logged", || t.m[0].stuck_lines() >= 1).await;
    // Q273 b: c2 names c4, alone of the three c1 knows.
    assert_eq!(t.m[0].stuck_kind(), Some(crate::meeting::Stuck::Named));
    // #141 PR 2: and its node's status says so.
    assert_eq!(t.m[0].fault(), Some("cannot_catch_up"));
    assert!(
        t.m[0]
            .last_stuck_line()
            .unwrap()
            .starts_with("no leader a majority")
    );
    assert_eq!(t.m[0].wired().introduced(), None);
    assert!(t.m[0].applied() < last);
    t.start(3).await;
    applied(t.m[0].store(), last).await;
    within("the condition ends", || !t.m[0].stuck()).await;
    assert_eq!(t.m[0].fault(), None);
    t.stop().await;
}

/// Case 9: one of the voters it knows was replaced while it was away (`c3` stopped and its
/// membership ended, `c4` and `c5` added). Of the three it knows, the one left is never a
/// majority: it never repairs itself, its copy stays as it was, and it reports that it cannot
/// catch up (logged at error), however long. The condition and its line fail without this
/// change; for the repair, a guard (none may happen).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_one_known_voter_replaced_it_does_not_repair_itself() {
    let mut t = Three::form().await;
    t.m[0].stop().await;
    t.join(4, &[2, 3]).await;
    t.join(5, &[2, 3, 4]).await;
    t.hand(&[2, 3, 4, 5], 4).await;
    t.m[2].stop().await;
    t.remove(3, &[2, 4, 5]).await;
    let last = put(&t.stores(&[2, 4, 5]), "replaced").await;
    t.start(1).await;
    within("it cannot catch up", || t.m[0].stuck()).await;
    within("logged", || t.m[0].stuck_lines() >= 1).await;
    // Q273 b: c2 names a leader, alone of the three c1 knows (c3 is gone).
    assert_eq!(t.m[0].stuck_kind(), Some(crate::meeting::Stuck::Named));
    // Its own log replayed by now; nothing after it comes.
    let before = t.m[0].applied();
    tokio::time::sleep(Q.no_leader * 3).await;
    assert!(t.m[0].stuck());
    assert_eq!(t.m[0].fault(), Some("cannot_catch_up"));
    assert_eq!(t.m[0].wired().introduced(), None);
    assert_eq!(t.m[0].applied(), before);
    assert!(before < last);
    t.stop().await;
}

/// Case 24: the voters a standby knows are up and have no leader (the cluster lost its quorum).
/// The standby was away while `c5`, `c6` and `c7` were added; `c7` led, then those three stopped,
/// so `c1` to `c3`, the three it knows, are a majority of what it knows but not of the six voters:
/// they elect no one, send it nothing, and answer `NONE`. No one is introduced, and the standby
/// neither says nor logs that it cannot catch up (there is nothing to catch up to).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_with_no_leader_is_not_one_this_member_cannot_catch_up() {
    let mut t = Three::form().await;
    t.standby(4, &[1, 2, 3]).await;
    t.m[3].stop().await;
    t.join(5, &[1, 2, 3]).await;
    t.join(6, &[1, 2, 3, 5]).await;
    t.join(7, &[1, 2, 3, 5, 6]).await;
    t.hand(&[1, 2, 3, 5, 6, 7], 7).await;
    // Voters 1 to 3 of six, the leader stopped last: no quorum, and no leader among them.
    for i in [4, 5, 6] {
        t.m[i].stop().await;
    }
    t.start(4).await;
    within("the line that they have no leader", || {
        t.m[3].no_leader_lines() >= 1
    })
    .await;
    let end = Instant::now() + Q.no_leader * 4;
    while Instant::now() < end {
        assert!(!t.m[3].stuck());
        // #141 PR 2: nor does its node's status.
        assert_eq!(t.m[3].fault(), None);
        assert_eq!(t.m[3].wired().introduced(), None);
        tokio::time::sleep(Q.sample).await;
    }
    assert_eq!(t.m[3].stuck_lines(), 0);
    assert!(!t.m[3].holds(5), "it still knows only the voters it knew");
    t.stop().await;
}

/// Q280 b: a member still joining reports nothing. A standby started from the leader, whose
/// addition is held back for several `no_leader` (a slow join: no append, no membership holding it,
/// so each round finds no voter to ask), sets no fault and logs no line; its role shows `starting`.
/// Once its addition is committed in its copy, a fault comes as before: here all three voters it
/// knows stop, none answers, and it reports that it cannot catch up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_member_reports_nothing_until_its_id_is_committed() {
    let mut t = Three::form().await;
    let (ca, uid) = (t.ca.clone(), t.uid);
    t.m.push(Member::new(uid, 4).await);
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    let s = t.m[l as usize - 1].store().clone();
    let record = torngat_members::Record {
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        ..t.m[3].record()
    };
    s.put(
        torngat_members::record_key(4).unwrap(),
        torngat_members::encode(&record).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    torngat_members::pin(&s, 4, &t.m[3].spki).await.unwrap();
    let boot = t.m[l as usize - 1].leader();
    t.m[3].start(&ca, uid, Some(&boot)).await;
    // The join held back: a round is due at each sample, with no voter to ask.
    let end = Instant::now() + Q.no_leader * 4;
    while Instant::now() < end {
        assert_eq!(t.m[3].fault(), None, "a fault while joining");
        assert_eq!(t.m[3].stuck_lines(), 0, "a stuck line while joining");
        assert_eq!(t.m[3].no_leader_lines(), 0);
        tokio::time::sleep(Q.sample).await;
    }
    assert!(t.m[3].watch().without_leader() >= Q.no_leader);
    s.raft()
        .add_learner(4, Node::default(), true)
        .await
        .unwrap();
    let last = put(&t.stores(&[1, 2, 3]), "joined-4").await;
    applied(t.m[3].store(), last).await;
    assert_eq!(t.m[3].fault(), None, "caught up");
    for i in [0, 1, 2] {
        t.m[i].stop().await;
    }
    within("it cannot catch up", || t.m[3].stuck()).await;
    within("logged", || t.m[3].stuck_lines() >= 1).await;
    assert_eq!(t.m[3].fault(), Some("cannot_catch_up"));
    t.stop().await;
}

/// Q283 a: a joined member's minute without a leader counts from its join (the first time its
/// replica saw its own id in its committed membership), not from its start. A standby whose
/// addition is held back for twice `no_leader`, then cut off from all three voters as soon as it
/// joined, reports nothing for `no_leader` after its join, then that it cannot catch up (before:
/// at once, its time without a leader counted from its start).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_member_s_minute_without_a_leader_counts_from_its_join() {
    // A longer `no_leader` for the standby, so the three stops fit well within it.
    let timing = Timing {
        no_leader: Duration::from_secs(3),
        ..Q
    };
    let mut t = Three::form().await;
    let (ca, uid) = (t.ca.clone(), t.uid);
    t.m.push(Member::new(uid, 4).await);
    t.m[3].timing = timing;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    let s = t.m[l as usize - 1].store().clone();
    let record = torngat_members::Record {
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        ..t.m[3].record()
    };
    s.put(
        torngat_members::record_key(4).unwrap(),
        torngat_members::encode(&record).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    torngat_members::pin(&s, 4, &t.m[3].spki).await.unwrap();
    let boot = t.m[l as usize - 1].leader();
    t.m[3].start(&ca, uid, Some(&boot)).await;
    tokio::time::sleep(timing.no_leader * 2).await;
    let w4 = t.m[3].watch();
    assert!(w4.without_leader() >= timing.no_leader);
    let raft = s.raft().clone();
    let adding = tokio::spawn(async move { raft.add_learner(4, Node::default(), false).await });
    within("joined", || w4.joined_at().is_some()).await;
    for i in [0, 1, 2] {
        t.m[i].stop().await;
    }
    // The watch's own stamp; the window with no report must not shrink to nothing.
    let quiet = w4.joined_at().unwrap() + timing.no_leader - timing.sample * 2;
    assert!(
        Instant::now() + timing.no_leader / 2 < quiet,
        "the voters took too long to stop"
    );
    while Instant::now() < quiet {
        assert_eq!(t.m[3].fault(), None, "reported within a minute of its join");
        assert_eq!(
            t.m[3].stuck_lines(),
            0,
            "logged within a minute of its join"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    within("it cannot catch up", || t.m[3].stuck()).await;
    assert_eq!(t.m[3].fault(), Some("cannot_catch_up"));
    let _ = adding.await;
    t.stop().await;
}

/// Q280 b: a round started before the joining member saw its own id in its committed
/// membership is never reported, even when it ends after. The standby's addition is held
/// uncommitted (two voters down), so its copy commits the three voters without it, and its round
/// asks them; the leader's answer is held past the call, the other two cannot be reached. The two
/// come back, the addition is committed in its copy, then the round ends with no answer: no fault,
/// no line (before: `Unanswered`, logged at once).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_started_before_the_join_is_not_reported_after_it() {
    let mut t = Three::form().await;
    let (ca, uid) = (t.ca.clone(), t.uid);
    t.m.push(Member::new(uid, 4).await);
    let record = torngat_members::Record {
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        ..t.m[3].record()
    };
    // Its addition, committed once a majority is back: proposed once the two others are stopped,
    // and only while the leader's lease (1.2 s from the last answer of a majority) holds, as
    // openraft takes no write after it (`LeaseExpired`); nor in a lead with no entry committed
    // (`UncommittedLeaderLog`). On a loaded machine their stop took that long, the addition was
    // refused, and nothing replicated to the standby (#139). Then all again, with them back.
    // Relies on openraft not stepping the leader down while two voters are down.
    let mut refused = Vec::new();
    let (l, others, adding) = loop {
        assert!(refused.len() < 10, "no addition taken: {refused:?}");
        let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
        let others: Vec<NodeId> = (1..=3).filter(|i| *i != l).collect();
        let s = t.m[l as usize - 1].store().clone();
        let written = s
            .put(
                torngat_members::record_key(4).unwrap(),
                torngat_members::encode(&record).unwrap(),
                Precondition::None,
            )
            .await
            .is_ok()
            && torngat_members::pin(&s, 4, &t.m[3].spki).await.is_ok();
        if !written {
            refused.push("its record or pin not written".to_string());
            continue;
        }
        for i in &others {
            t.m[*i as usize - 1].stop().await;
        }
        let last = |s: &Store| s.raft().metrics().borrow_watched().last_log_index;
        let before = last(&s);
        let raft = s.raft().clone();
        let adding = tokio::spawn(async move { raft.add_learner(4, Node::default(), false).await });
        // Appended (taken, not committed), or refused at once.
        let deadline = Instant::now() + Duration::from_secs(10);
        while last(&s) == before && !adding.is_finished() {
            assert!(
                Instant::now() < deadline,
                "the addition neither taken nor refused"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if last(&s) != before {
            break (l, others, adding);
        }
        refused.push(format!("{:?}", adding.await.unwrap().map(|_| ())));
        for i in &others {
            t.start(*i).await;
        }
    };
    let answers = t.m[l as usize - 1].answers.clone();
    answers.open.send_replace(false);
    let boot = t.m[l as usize - 1].leader();
    t.m[3].start(&ca, uid, Some(&boot)).await;
    let w4 = t.m[3].watch();
    let committed = |id: NodeId| w4.committed().1.contains(&id);
    within("the voters committed in its copy", || committed(l)).await;
    assert!(!committed(4));
    within("a round asked the leader", || answers.first.get().is_some()).await;
    let asked = *answers.first.get().unwrap();
    for i in &others {
        t.start(*i).await;
    }
    within("its addition committed in its copy", || committed(4)).await;
    assert!(
        Instant::now() < asked + Q.call,
        "joined after the round ended"
    );
    // The round held at the leader ends at the call's limit, after the join.
    while Instant::now() < asked + Q.call + Q.no_leader * 2 {
        assert_eq!(t.m[3].fault(), None, "a round before the join reported");
        assert_eq!(t.m[3].stuck_lines(), 0, "a round before the join logged");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    answers.open.send_replace(true);
    adding.await.unwrap().unwrap();
    t.stop().await;
}

/// Spec §2.1 row 2 (guard): a controller added while one was away, and a leader the returning
/// controller knows leads: it catches up from that leader; nothing is introduced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_cut_off_catches_up_from_a_leader_it_knows() {
    let mut t = Three::form().await;
    t.m[0].stop().await;
    t.join(4, &[2, 3]).await;
    if leader_of(&t.stores(&[2, 3, 4]), None).await != 2 {
        t.hand(&[2, 3, 4], 2).await;
    }
    assert_eq!(leader_of(&t.stores(&[2, 3, 4]), None).await, 2);
    let last = put(&t.stores(&[2, 3, 4]), "known-leader").await;
    t.start(1).await;
    applied(t.m[0].store(), last).await;
    assert_eq!(t.m[0].wired().introduced(), None);
    t.stop().await;
}

/// Q260 a: a standby away while a controller was added, which then leads, catches up the same
/// way; its total is the three voters it knows (it is not one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_cut_off_while_a_new_controller_was_added_catches_up() {
    let mut t = Three::form().await;
    t.standby(4, &[1, 2, 3]).await;
    t.m[3].stop().await;
    t.join(5, &[1, 2, 3]).await;
    t.hand(&[1, 2, 3, 5], 5).await;
    let last = put(&t.stores(&[1, 2, 3, 5]), "standby-away").await;
    t.start(4).await;
    applied(t.m[3].store(), last).await;
    within("its records hold the new controller", || t.m[3].holds(5)).await;
    assert_eq!(t.m[3].holds_removed(5), Some(false));
    t.stop().await;
}

// ---------- #141 fix round 1 ----------

/// Fix round 1, B1, the partial variant: `c1` saw the new controller's record, pin and learner
/// step, and was cut off before its promotion. Its records hold `c4`, a learner here: they do not
/// let it lead, so the introduction lasts until they do, and `c1` catches up from `c4`. Before:
/// the round took `c4` as known and the gate refused it as a learner, for good and silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_cut_off_after_the_new_one_s_learner_step_catches_up() {
    let mut t = Three::form().await;
    t.join_learner(4, &[1, 2, 3]).await;
    let seen = put(&t.stores(&[1, 2, 3]), "learner-seen").await;
    applied(t.m[0].store(), seen).await;
    within("c1's records hold c4", || t.m[0].holds(4)).await;
    t.m[0].stop().await;
    t.promote(4, &[2, 3]).await;
    t.hand(&[2, 3, 4], 4).await;
    let last = put(&t.stores(&[2, 3, 4]), "after-the-promotion").await;
    t.start(1).await;
    applied(t.m[0].store(), last).await;
    assert_eq!(leader_of(&t.stores(&[1, 2, 3, 4]), None).await, 4);
    t.stop().await;
}

/// Fix round 1, B1: `c1` cut off before the new controller's addition; `c4`, which leads, sends it
/// a snapshot it built while it was still a learner. Once installed, `c1`'s records hold `c4` as a
/// learner, and its membership has it as one: the introduction lasts, and the appends that follow
/// (the promotion among them) are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_catches_up_by_a_snapshot_built_while_the_new_leader_was_a_learner() {
    let mut t = Three::form().await;
    t.config = Some(openraft::Config {
        max_in_snapshot_log_to_keep: 0,
        ..torngat_store::default_config()
    });
    t.m[0].stop().await;
    t.join_learner(4, &[2, 3]).await;
    let d = t.m[3].store().clone();
    let at = d.progress().1;
    d.raft().trigger().snapshot().await.unwrap();
    d.raft()
        .wait(Some(Duration::from_secs(20)))
        .metrics(
            |m| m.snapshot.map(|l| l.index) >= Some(at),
            "snapshot built",
        )
        .await
        .unwrap();
    d.raft().trigger().purge_log(at).await.unwrap();
    t.promote(4, &[2, 3]).await;
    t.hand(&[2, 3, 4], 4).await;
    let last = put(&t.stores(&[2, 3, 4]), "after-the-snapshot").await;
    t.start(1).await;
    applied(t.m[0].store(), last).await;
    let (_, _, snapshot) = t.m[0].store().progress();
    assert!(
        snapshot >= at,
        "caught up by the snapshot: {snapshot} < {at}"
    );
    assert_eq!(leader_of(&t.stores(&[1, 2, 3, 4]), None).await, 4);
    t.stop().await;
}

/// Fix round 1, S1: a leader a majority agrees on but the screen drops (here its id is below
/// `c1`'s id counter: ids up to 9 were handed out before `c1` was cut off) is no agreed leader for
/// the condition: `c1` cannot catch up, and says so. Before: the dropped leader counted as agreed,
/// and the condition stayed false.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_dropped_by_the_screen_leaves_the_member_unable_to_catch_up() {
    let mut t = Three::form().await;
    let key = torngat_members::next_id_key().unwrap();
    let value = torngat_members::encode_next_id(10).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let seen = loop {
        let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
        if let Ok(i) = t.m[l as usize - 1]
            .store()
            .put(key.clone(), value.clone(), Precondition::None)
            .await
        {
            break i;
        }
        assert!(Instant::now() < deadline, "no write");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    applied(t.m[0].store(), seen).await;
    let last = cut_off_while_added(&mut t).await;
    t.start(1).await;
    within("it cannot catch up", || t.m[0].stuck()).await;
    within("logged", || t.m[0].stuck_lines() >= 1).await;
    assert_eq!(t.m[0].stuck_kind(), Some(crate::meeting::Stuck::Named));
    assert_eq!(t.m[0].wired().introduced(), None);
    assert!(t.m[0].applied() < last);
    t.stop().await;
}

// ---------- #141, Q273 b: what the answers say ----------

/// Q273 b, case 2: answers came and every one was `NONE`, whatever their number. Here the standby
/// knows all six voters, three of them down: the three up have no leader and say so, fewer than
/// a majority of six. Not "cannot catch up": the warn line that the controllers it reaches have no
/// leader, and no error line. Before: fewer than a majority answering `NONE` read as stuck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voters_that_all_answer_none_are_a_cluster_without_a_leader_whatever_their_number() {
    let mut t = Three::form().await;
    t.standby(4, &[1, 2, 3]).await;
    t.join(5, &[1, 2, 3]).await;
    t.join(6, &[1, 2, 3, 5]).await;
    t.join(7, &[1, 2, 3, 5, 6]).await;
    let last = put(&t.stores(&[1, 2, 3, 5, 6, 7]), "six-voters").await;
    applied(t.m[3].store(), last).await;
    for i in [4, 5, 6] {
        t.m[i].stop().await;
    }
    within("the line that they have no leader", || {
        t.m[3].no_leader_lines() >= 1
    })
    .await;
    let end = Instant::now() + torngat_store::READ_TIMEOUT * 2;
    while Instant::now() < end {
        assert!(!t.m[3].stuck());
        tokio::time::sleep(Q.sample).await;
    }
    assert_eq!(t.m[3].stuck_lines(), 0);
    t.stop().await;
}

/// Q273 b, case 3: no controller it knows answers (all of them down here). It cannot catch up,
/// and its line says that no known controller gave an answer it can use (the network first).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_known_controller_answering_is_one_it_cannot_catch_up() {
    let mut t = Three::form().await;
    for i in 0..3 {
        t.m[i].stop().await;
    }
    t.start(1).await;
    within("it cannot catch up, unanswered", || {
        t.m[0].stuck_kind() == Some(crate::meeting::Stuck::Unanswered)
    })
    .await;
    within("logged", || t.m[0].stuck_lines() >= 1).await;
    assert!(
        t.m[0]
            .last_stuck_line()
            .unwrap()
            .starts_with("no controller this member knows gave an answer"),
        "{:?}",
        t.m[0].last_stuck_line()
    );
    assert_eq!(t.m[0].no_leader_lines(), 0);
    t.stop().await;
}

/// Fix round 3, S1: a member behind a leader it knows (here its apply held back past
/// `no_leader`, so its reads behind the leader end in `Store(Unavailable)`) makes no round, and
/// reports nothing from an earlier round or from none: no "cannot catch up" line. Before: the
/// report ran after every failed sample and read no round as no answer.
///
/// Its watch starts with the member's process, before it joins: the samples of a slow join have
/// no leader and no records ([`Last::Unasked`]), and one past `no_leader` logs a stuck line. So
/// the member is started again once it holds the leader and its records, and the stall waits for
/// its watch's first read behind the leader: before it, the last sample's round may still be one
/// made without them, kept as the last one until the stalled read ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_behind_a_leader_it_knows_reports_no_stuck_line() {
    let mut t = Three::form().await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    let id = (1..=3).find(|i| *i != l).unwrap();
    let f = id as usize - 1;
    t.m[f].stop().await;
    t.start(id).await;
    within("a read behind the leader", || {
        t.m[f].has_read_behind_leader()
    })
    .await;
    let l = leader_of(&t.stores(&[1, 2, 3]), None).await;
    assert_ne!(l, id, "the member started again leads");
    let stall = Q.no_leader * 8;
    t.m[f]
        .store()
        .stall_apply_until(tokio::time::Instant::now() + stall)
        .unwrap();
    let last = put(&t.stores(&[l]), "while-stalled").await;
    let end = Instant::now() + stall;
    while Instant::now() < end {
        assert_eq!(
            t.m[f].stuck_lines(),
            0,
            "a stuck line while behind a known leader"
        );
        assert_eq!(t.m[f].stuck_kind(), None);
        tokio::time::sleep(Q.sample).await;
    }
    applied(t.m[f].store(), last).await;
    assert_eq!(t.m[f].stuck_lines(), 0);
    t.stop().await;
}

/// Fix round 3, S1 and N2: what the last failed sample's round says. No round made in it, nothing
/// (before: read as no answer); a round due with no voter to ask, its own kind (before:
/// [`Stuck::Unanswered`], "check the network"); answers skipped as unusable are no answer.
#[test]
fn a_report_comes_only_from_a_round_made_in_the_sample() {
    use torngat_peer::leader::Tally;
    let made = |answered, no_leader| {
        Last::Made(Tally {
            total: 3,
            needed: 2,
            asked: 2,
            answered,
            no_leader,
            ..Tally::default()
        })
    };
    assert_eq!(Last::None.report(), None);
    assert_eq!(Last::Unasked.report(), Some(Report::Stuck(Stuck::Unasked)));
    assert_eq!(made(2, true).report(), Some(Report::NoLeader));
    assert_eq!(made(1, false).report(), Some(Report::Stuck(Stuck::Named)));
    assert_eq!(
        made(0, false).report(),
        Some(Report::Stuck(Stuck::Unanswered))
    );
}

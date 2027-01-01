//! The membership reconciler with real stores on the real peer transport, as `torngatd` wires
//! them (`torngat_peer::Wired`: the store's Raft network is the transport's dialer, its member
//! list the store's own records), one store and one listener per member, over loopback sockets.
//! Each member listens on an address of its own (`127.0.0.k`), so that the listener's check of
//! source addresses is real. Waits are bounded and on conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::FutureExt;
use rcgen::PublicKeyData;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tempfile::TempDir;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{
    ClearedMembership, ClearingMembership, HeldMembership, MemberKind, MemberState,
    MembershipReport, NodePhase,
};
use torngat_controller::membership::{self, RaftView, Step};
use torngat_members::{Members, NewMember};
use torngat_peer::listen::Stats;
use torngat_peer::{Bootstrap, Kind, Member, Roster, Wired};
use torngat_pki::{Ca, KeyStorage, NodeIdentity, PeerCert};
use torngat_store::{ClusterUid, Key, Node, NodeId, Precondition, Store, StoreError};

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn ip(k: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, k))
}

/// The role that makes a node a standby controller, as an administrator gives it.
fn standby_role() -> BTreeSet<torngat_api::node::Role> {
    BTreeSet::from([torngat_api::node::Role::StandbyController])
}

/// Takes `node`'s roles away on `store`, as an administrator does before its record is marked
/// `removing` (the API's update): the reconciler then makes it no new member.
async fn take_role(store: &Store, node: &Name) {
    let k = torngat_controller::keys::node(node).unwrap();
    let v = store.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.spec.roles.clear();
    store
        .put(
            k,
            serde_json::to_vec(&n).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
}

fn key(k: &str) -> Key {
    Key::new("compute", ["members", k]).unwrap()
}

/// A member's key and peer certificate.
struct Cred {
    node: Name,
    key: rcgen::KeyPair,
    chain: Vec<CertificateDer<'static>>,
    spki: String,
}

impl Cred {
    fn new(ca: &Ca, node: &str) -> Self {
        let key = torngat_pki::ca::node_key().unwrap();
        let issued = ca
            .sign_peer(
                &name(node),
                &key.subject_public_key_info(),
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        Self {
            node: name(node),
            spki: torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
            chain: vec![
                CertificateDer::from(issued.cert_der),
                CertificateDer::from(ca.cert_der().to_vec()),
            ],
            key,
        }
    }

    fn peer(&self) -> Arc<PeerCert> {
        let key = torngat_pki::tls::provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(self.key.serialize_der().into()))
            .unwrap();
        Arc::new(PeerCert::new(self.chain.clone(), key).unwrap())
    }
}

/// One member: its store on the peer transport, in its own directory, and its listener.
struct Running {
    wired: Arc<Wired>,
    stats: Arc<Stats>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// A joining member's asks of the leader it was named (#404, [`Cluster::start_joining`]).
    asks: Option<tokio::task::JoinHandle<()>>,
}

impl Running {
    fn store(&self) -> &Store {
        &self.wired.store
    }

    /// Stops its asks, its listener, then its store.
    async fn stop(&mut self) {
        if let Some(a) = self.asks.take() {
            a.abort();
            let _ = a.await;
        }
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
        let _ = self.store().shutdown().await;
    }

    /// Calls refused by its listener, by its gate or by a handler.
    fn refused(&self) -> u64 {
        self.stats.refused_calls.load(Ordering::Relaxed)
            + self.stats.refused_in_handlers.load(Ordering::Relaxed)
    }
}

/// A cluster: one CA, one uid; member 1 (`m1`, a controller), a standby (`m2`), a third node
/// (`m3`, made a controller only by the tests that need three voters) and a fourth (`m4`, for the
/// tests that need a joining member beside three voters), each with its directory and its
/// listening address.
struct Cluster {
    ca: Ca,
    uid: ClusterUid,
    config: openraft::Config,
    creds: BTreeMap<NodeId, Cred>,
    dirs: BTreeMap<NodeId, TempDir>,
    addresses: BTreeMap<NodeId, SocketAddr>,
}

impl Cluster {
    async fn new() -> Self {
        let ca = Ca::generate().unwrap();
        let mut c = Self {
            uid: ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap()),
            config: torngat_store::default_config(),
            creds: BTreeMap::new(),
            dirs: BTreeMap::new(),
            addresses: BTreeMap::new(),
            ca,
        };
        for id in 1..=4 {
            c.creds.insert(id, Cred::new(&c.ca, &format!("m{id}")));
            let dir = TempDir::new().unwrap();
            c.uid.create(dir.path()).unwrap();
            c.dirs.insert(id, dir);
            // A port of its own, picked once: a member restarted listens there again.
            let tcp = tokio::net::TcpListener::bind(SocketAddr::new(ip(id as u8), 0))
                .await
                .unwrap();
            c.addresses.insert(id, tcp.local_addr().unwrap());
        }
        c
    }

    /// Starts member `id` from its directory: its store and its listener.
    async fn start(&self, id: NodeId, bootstrap: Option<Bootstrap>) -> Running {
        self.start_giving(id, bootstrap, None).await
    }

    /// [`Cluster::start`], its listener giving the keys a leader needs with `keys`.
    async fn start_giving(
        &self,
        id: NodeId,
        bootstrap: Option<Bootstrap>,
        keys: Option<torngat_peer::keys::Giver>,
    ) -> Running {
        let wired = Arc::new(
            Wired::open(
                self.dirs[&id].path(),
                id,
                self.uid,
                self.ca.cert_der(),
                self.creds[&id].peer(),
                self.config.clone(),
            )
            .await
            .unwrap(),
        );
        // A member started again binds its address again: the listener it had stopped releases its
        // socket from a task of its own, a moment after it stops.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let tcp = loop {
            match tokio::net::TcpListener::bind(self.addresses[&id]).await {
                Ok(tcp) => break tcp,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    assert!(tokio::time::Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        let mut listener = wired
            .listener(bootstrap)
            .with_leader(self.naming(wired.store.clone()));
        if let Some(k) = keys {
            listener = listener.with_keys(k);
        }
        let stats = listener.stats();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            listener
                .serve(tcp, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Running {
            wired,
            stats,
            stop: Some(stop),
            task: Some(task),
            asks: None,
        }
    }

    /// [`Cluster::start`] of a member that joins named to `bootstrap`'s leader, with the asks of
    /// that leader `torngatd` makes for a member with no data (#404), made soon.
    async fn start_joining(&self, id: NodeId, bootstrap: Bootstrap) -> Running {
        let mut r = self.start(id, Some(bootstrap.clone())).await;
        r.asks = Some(tokio::spawn(torngat_peer::leader::follow_named(
            r.wired.clone(),
            bootstrap.leader,
            ip(id as u8),
            ASK_SOON,
        )));
        r
    }

    /// What a voter's listener answers to `Cluster.Leader`, as the controller's run makes it (#141):
    /// that it leads, or the leader it follows at its node, address and key here (the harness
    /// gives each member its own); else none. From its metrics, not behind a read index: the
    /// tests do not need the confirmation.
    fn naming(&self, store: Store) -> torngat_peer::leader::Naming {
        use torngat_peer::leader::{Named, Said};
        let at: BTreeMap<NodeId, torngat_peer::recovered::Recorded> = self
            .creds
            .iter()
            .map(|(id, cred)| {
                (
                    *id,
                    torngat_peer::recovered::Recorded {
                        node: cred.node.clone(),
                        address: self.addresses[id],
                        spki_sha256: cred.spki.clone(),
                    },
                )
            })
            .collect();
        Arc::new(move || -> futures::future::BoxFuture<'static, Said> {
            let said = match store.known_leader() {
                Some(l) if l == store.id() => Said::Leads,
                Some(l) => at.get(&l).map_or(Said::None, |r| {
                    Said::Follows(Named {
                        id: l,
                        at: r.clone(),
                    })
                }),
                None => Said::None,
            };
            Box::pin(async move { said })
        })
    }

    /// Member 1 as `torngatd init` makes it: the only voter, leading, with its record (a
    /// controller at its address) and the id counter.
    async fn first(&self) -> Running {
        self.first_giving(None).await
    }

    /// [`Cluster::first`], its listener giving the keys a leader needs with `keys`.
    async fn first_giving(&self, keys: Option<torngat_peer::keys::Giver>) -> Running {
        let r = self.start_giving(1, None, keys).await;
        let s = r.store();
        s.initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        leading(s).await;
        let cred = &self.creds[&1];
        let first = NewMember {
            node: cred.node.clone(),
            kind: MemberKind::Controller,
            address: Some(self.addresses[&1]),
            spki_sha256: cred.spki.clone(),
        };
        torngat_members::init_first(s, first, OffsetDateTime::now_utc())
            .await
            .unwrap();
        torngat_members::pin(s, 1, &cred.spki).await.unwrap();
        r
    }

    /// The standby `m2` as the API makes it: its node active and enrolled with its key, and its
    /// record (`adding`, id 2) at its address.
    async fn standby_record(&self, leader: &Store) {
        self.member_record(leader, MemberKind::NonVoting).await;
    }

    /// `m2` as the API makes a member of `kind`: its node active with the role of that kind and
    /// enrolled with its key, and its record (`adding`, id 2) at its address.
    async fn member_record(&self, leader: &Store, kind: MemberKind) {
        self.member_record_of(leader, 2, kind).await;
    }

    /// `m<id>` as the API makes a member of `kind`, as [`Cluster::member_record`]: its record gets
    /// id `id` (the next one the store gives).
    async fn member_record_of(&self, leader: &Store, id: NodeId, kind: MemberKind) {
        let role = match kind {
            MemberKind::NonVoting => standby_role(),
            MemberKind::Controller => BTreeSet::from([torngat_api::node::Role::Controller]),
        };
        let cred = &self.creds[&id];
        // File keys accepted, as the API requires of a standby enrolled with one.
        let (space, path) = torngat_pki::TPM_POLICY_KEY;
        leader
            .put(
                Key::new(space, path).unwrap(),
                br#"{"required":false}"#.to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
        torngat_controller::create_first_node(leader, &cred.node, uid_of(&cred.node), role)
            .await
            .unwrap();
        let k = torngat_controller::keys::node(&cred.node).unwrap();
        let v = leader.get(&k).await.unwrap().unwrap();
        let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
        n.status.phase = NodePhase::Active;
        // The address an administrator gave with the role.
        n.spec.peer_address = Some(self.addresses[&id]);
        leader
            .put(
                k,
                serde_json::to_vec(&n).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let identity = NodeIdentity {
            spki_sha256: cred.spki.clone(),
            key_storage: KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: None,
            node_uid: Some(uid_of(&cred.node)),
        };
        torngat_controller::identity::enroll(leader, &cred.node, &identity)
            .await
            .unwrap();
        let new = NewMember {
            node: cred.node.clone(),
            kind,
            address: Some(self.addresses[&id]),
            spki_sha256: cred.spki.clone(),
        };
        let made = torngat_members::create(leader, &new, now).await.unwrap();
        assert_eq!(made, id);
        torngat_members::pin(leader, id, &cred.spki).await.unwrap();
    }

    /// What the standby's instruction names as its leader: member 1.
    fn bootstrap(&self) -> Bootstrap {
        self.bootstrap_by(1)
    }

    /// An instruction that names member `id` as the leader.
    fn bootstrap_by(&self, id: NodeId) -> Bootstrap {
        Bootstrap {
            leader: Member {
                id,
                node: self.creds[&id].node.clone(),
                address: self.addresses[&id],
                spki_sha256: self.creds[&id].spki.clone(),
                kind: Kind::Controller,
                removed: false,
                learns: false,
                removing: false,
            },
        }
    }
}

/// The asks of a member with no data (#404), made soon: the tests do not wait 10 s.
const ASK_SOON: torngat_peer::leader::AskTiming = torngat_peer::leader::AskTiming {
    first: Duration::from_millis(300),
    every: Duration::from_millis(300),
    wait: Duration::from_secs(2),
    quiet: Duration::from_secs(60),
};

/// Waits (up to 20 s) until `store` leads and has committed an entry of its own term.
async fn leading(store: &Store) {
    store
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .current_leader(store.id(), "leader")
        .await
        .unwrap();
    put(store, "first").await;
}

/// Writes `k` on the leader `store`, again while it answers "unavailable" (a loaded machine).
async fn put(store: &Store, k: &str) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match store
            .put(key(k), k.as_bytes().to_vec(), Precondition::None)
            .await
        {
            Ok(r) => return r,
            Err(e @ (StoreError::Unavailable | StoreError::NotLeader { .. })) => {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Waits (up to 20 s) until `store` has applied `index`.
async fn applied(store: &Store, index: u64) {
    store
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

fn state(m: &Members, id: NodeId) -> Option<MemberState> {
    m.records().find(|(i, _)| *i == id).map(|(_, r)| r.state)
}

/// Runs the reconciler's passes on `leader` until member `id`'s record is `want` (within 30 s);
/// the steps made, in order.
async fn reconcile_until(leader: &Store, id: NodeId, want: MemberState) -> Vec<Step> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut steps = Vec::new();
    loop {
        match membership::reconcile_once(leader, OffsetDateTime::now_utc()).await {
            Ok(s) => steps.extend(s),
            Err(e) => eprintln!("pass: {e}"),
        }
        let m = torngat_members::read(leader).await.unwrap();
        if state(&m, id) == Some(want) {
            return steps;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "member {id} never reached {want:?}: {:?}, steps {steps:?}",
            state(&m, id)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The record of member `id` as stored (its bytes and revision).
async fn stored(store: &Store, id: NodeId) -> torngat_store::Versioned {
    store
        .get(&torngat_members::record_key(id).unwrap())
        .await
        .unwrap()
        .unwrap()
}

/// Member 1 leads alone with a compacted log; then the standby is made, started empty with its
/// instruction's leader, and the reconciler adds it: `adding` → in Raft → `learner` → caught up →
/// `ready`. The standby received a snapshot (the log it would need was purged), then follows: a
/// write made after reaches it, and it reads it behind the leader's read index. No call was
/// refused on either listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_is_added_to_a_one_controller_cluster_gets_a_snapshot_and_follows() {
    let mut c = Cluster::new().await;
    c.config = openraft::Config {
        max_in_snapshot_log_to_keep: 0,
        ..torngat_store::default_config()
    };
    let mut leader = c.first().await;
    let mut last = 0;
    for i in 0..40 {
        last = put(leader.store(), &format!("k{i}")).await;
    }
    c.standby_record(leader.store()).await;
    let s = leader.store().clone();
    let (log, _, _) = s.progress();
    s.raft().trigger().snapshot().await.unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(20)))
        .metrics(|m| m.snapshot.map(|l| l.index) >= Some(log), "snapshot")
        .await
        .unwrap();
    s.raft().trigger().purge_log(log).await.unwrap();

    let mut standby = c.start(2, Some(c.bootstrap())).await;
    assert!(!torngat_peer::knows_voters(standby.store()).await.unwrap());
    let steps = reconcile_until(leader.store(), 2, MemberState::Ready).await;
    assert_eq!(
        steps,
        vec![Step::Add(2), Step::Learner(2), Step::Ready(2)],
        "one step at a time, in order"
    );
    applied(standby.store(), last).await;
    let (_, _, snapshot) = standby.store().progress();
    assert!(
        snapshot >= log,
        "caught up by a snapshot: {snapshot} < {log}"
    );
    assert!(torngat_peer::knows_voters(standby.store()).await.unwrap());
    let (raft, _) = RaftView::of(leader.store());
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::from([2]))
    );

    // It follows: a write made now reaches it, and it reads it behind the leader's read index.
    let r = put(leader.store(), "after").await;
    applied(standby.store(), r).await;
    let read = torngat_peer::read::ReadIndexClient::new(
        standby.wired.dialer.clone(),
        standby.store().clone(),
    )
    .read(tokio::time::Instant::now() + Duration::from_secs(5))
    .await
    .unwrap();
    assert_eq!(read.get(&key("after")).unwrap().unwrap().revision, r);
    assert_eq!((leader.refused(), standby.refused()), (0, 0));
    standby.stop().await;
    leader.stop().await;
}

/// The lab's case (origin/main 105a2af): member 1 leads alone, its own record and pin written
/// after other entries (`torngatd init` writes the policies, keys and roots first; a cluster that
/// has run a while holds many more). A standby is then added and takes its first data by appends
/// (nothing compacted). Its first batch holds Raft's first membership (member 1 a voter) but not
/// member 1's record: from then on its replica knows a voter, so the transport's bootstrap rule
/// no longer takes member 1, while its gate has no record of member 1 yet. It must still take the
/// rest of the log from member 1 and follow, and no call is refused on either listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_takes_the_log_by_appends_when_the_leader_s_record_is_past_its_first_batch() {
    let c = Cluster::new().await;
    let mut leader = c.start(1, None).await;
    let s = leader.store().clone();
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    leading(&s).await;
    // More entries before member 1's record than one append carries.
    for i in 0..2 * torngat_store::MAX_PAYLOAD_ENTRIES {
        put(&s, &format!("before{i}")).await;
    }
    let cred = &c.creds[&1];
    torngat_members::init_first(
        &s,
        NewMember {
            node: cred.node.clone(),
            kind: MemberKind::Controller,
            address: Some(c.addresses[&1]),
            spki_sha256: cred.spki.clone(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    torngat_members::pin(&s, 1, &cred.spki).await.unwrap();
    c.standby_record(&s).await;

    let mut standby = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(&s, 2, MemberState::Ready).await;
    let r = put(&s, "after").await;
    let followed = standby
        .store()
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(r), "applied")
        .await;
    let (log, applied, _) = standby.store().progress();
    let refused = (
        leader.refused(),
        standby.refused(),
        standby.stats.refused_source.load(Ordering::Relaxed),
    );
    standby.stop().await;
    leader.stop().await;
    assert!(
        followed.is_ok(),
        "the standby never took the log: its log {log}, applied {applied}, the leader's write \
         {r}; refused (leader, standby's gate, standby's source filter) {refused:?}"
    );
    assert_eq!(refused, (0, 0, 0));
}

/// Q128 a. The leader is a promoted controller (member 2), with more entries between its pinned
/// record and its promotion than one append carries. A standby named to it takes its first data
/// by appends: for a while its copy holds member 2's record and pin while member 2 is still a
/// learner in its membership, and it must still take member 2's appends (the bootstrap rule) and
/// follow; no call is refused on member 2's listener or the standby's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_named_to_a_promoted_leader_takes_the_log_by_appends() {
    let c = Cluster::new().await;
    let mut first = c.first().await;
    let s1 = first.store().clone();
    // Member 2: its record and pin, then more than one append's worth of entries, then its
    // promotion (as `voter_of`).
    c.member_record_of(&s1, 2, MemberKind::Controller).await;
    for i in 0..2 * torngat_store::MAX_PAYLOAD_ENTRIES {
        put(&s1, &format!("between{i}")).await;
    }
    let mut second = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(&s1, 2, MemberState::Learner).await;
    torngat_members::set_state_of(
        &s1,
        2,
        MemberKind::Controller,
        &[MemberState::Learner],
        MemberState::Ready,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    edit_node(&s1, &c.creds[&2].node, |n| {
        n.status.runs_controller = Some(true);
    })
    .await;
    reconcile_until(&s1, 2, MemberState::Voter).await;
    s1.transfer_leader(2, Duration::from_secs(20))
        .await
        .unwrap();
    let s2 = second.store().clone();
    leading(&s2).await;

    // The standby `m3`, named to member 2.
    c.member_record_of(&s2, 3, MemberKind::NonVoting).await;
    let mut standby = c.start(3, Some(c.bootstrap_by(2))).await;
    reconcile_until(&s2, 3, MemberState::Ready).await;
    let r = put(&s2, "after").await;
    let followed = standby
        .store()
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(r), "applied")
        .await;
    let (log, applied_here, _) = standby.store().progress();
    let refused = (
        second.refused(),
        standby.refused(),
        standby.stats.refused_source.load(Ordering::Relaxed),
    );
    standby.stop().await;
    second.stop().await;
    first.stop().await;
    assert!(
        followed.is_ok(),
        "the standby never took the log: its log {log}, applied {applied_here}, the leader's \
         write {r}; refused (leader, standby's gate, standby's source filter) {refused:?}"
    );
    assert_eq!(refused, (0, 0, 0));
}

/// Q141 a (NB1, case 1). The leader is a standby made a controller (member 2: its record a
/// standby's, then, more entries later than two appends carry, made a controller's under the same
/// id, promoted, and leading). A standby named to it takes its first data by appends: for more
/// than one append its copy holds member 2's record as a standby's, pinned, while member 2 is not a
/// voter there, and it must still take member 2's appends and follow; no call is refused on
/// member 2's listener or the standby's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_named_to_a_standby_made_a_controller_takes_the_log_by_appends() {
    let c = Cluster::new().await;
    let mut first = c.first().await;
    let s1 = first.store().clone();
    // Member 2 a standby: its record and pin, its copy started and ready.
    c.member_record_of(&s1, 2, MemberKind::NonVoting).await;
    let mut second = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(&s1, 2, MemberState::Ready).await;
    // More than two appends' worth of entries while it is a standby.
    for i in 0..2 * torngat_store::MAX_PAYLOAD_ENTRIES + 1 {
        put(&s1, &format!("standby{i}")).await;
    }
    // Made a controller (the role `controller` given), ready, promoted, and leading.
    let now = OffsetDateTime::now_utc();
    edit_node(&s1, &c.creds[&2].node, |n| {
        n.spec.roles = BTreeSet::from([torngat_api::node::Role::Controller]);
        n.status.runs_controller = Some(true);
    })
    .await;
    torngat_members::make_controller(&s1, 2, now, &[])
        .await
        .unwrap();
    torngat_members::set_state_of(
        &s1,
        2,
        MemberKind::Controller,
        &[MemberState::Learner],
        MemberState::Ready,
        now,
    )
    .await
    .unwrap();
    reconcile_until(&s1, 2, MemberState::Voter).await;
    s1.transfer_leader(2, Duration::from_secs(20))
        .await
        .unwrap();
    let s2 = second.store().clone();
    leading(&s2).await;

    // The standby `m3`, named to member 2.
    c.member_record_of(&s2, 3, MemberKind::NonVoting).await;
    let mut standby = c.start(3, Some(c.bootstrap_by(2))).await;
    reconcile_until(&s2, 3, MemberState::Learner).await;
    let r = put(&s2, "after").await;
    let followed = standby
        .store()
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(r), "applied")
        .await;
    let (log, applied_here, _) = standby.store().progress();
    let refused = (
        second.refused(),
        standby.refused(),
        standby.stats.refused_source.load(Ordering::Relaxed),
    );
    standby.stop().await;
    second.stop().await;
    first.stop().await;
    assert!(
        followed.is_ok(),
        "the standby never took the log: its log {log}, applied {applied_here}, the leader's \
         write {r}; refused (leader, standby's gate, standby's source filter) {refused:?}"
    );
    assert_eq!(refused, (0, 0, 0));
}

/// #404 (Q381 a, Q382 a, Q389 b). The controller `m3` is given its record and its instruction
/// while member 1 leads (the instruction names member 1), then the lead moves to member 2, whose
/// reconciler adds `m3` as a learner. `m3` knows no voter, so it asks member 1 which leader it
/// follows; member 1 names member 2, which `m3` then takes for an append or a snapshot: `m3`
/// applies member 2's write, a blocking `add_learner` from member 2 completes, and `m3` knows
/// voters and holds a log. Member 2's connections before the first answer are closed before TLS
/// (`refused_source` may count them), but its gate refuses no call. Once the lead is back on
/// member 1, `m3` still follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_named_to_a_leader_that_lost_the_lead_takes_the_log_from_the_new_one() {
    let c = Cluster::new().await;
    let mut first = c.first().await;
    let s1 = first.store().clone();
    let mut second = second_voter(&c, &s1).await;

    // `m3`'s record and instruction while member 1 leads; then the lead moves, before the add.
    c.member_record_of(&s1, 3, MemberKind::Controller).await;
    let mut joining = c.start_joining(3, c.bootstrap()).await;
    s1.transfer_leader(2, Duration::from_secs(20))
        .await
        .unwrap();
    let s2 = second.store().clone();
    leading(&s2).await;
    reconcile_until(&s2, 3, MemberState::Learner).await;
    let r = put(&s2, "after").await;
    let took = joining
        .store()
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .applied_index_at_least(Some(r), "applied")
        .await;
    let blocking = tokio::time::timeout(
        Duration::from_secs(30),
        s2.raft().add_learner(3, Node::default(), true),
    )
    .await;
    let (log, _, _) = joining.store().progress();
    assert!(took.is_ok(), "m3 never took member 2's write {r}");
    assert!(
        matches!(blocking, Ok(Ok(_))),
        "a blocking add_learner did not complete: {blocking:?}"
    );
    assert!(log >= r, "m3 holds log {log}, short of {r}");
    assert!(torngat_peer::knows_voters(joining.store()).await.unwrap());
    // Its gate refused none of member 2's calls.
    assert_eq!(joining.refused(), 0);

    // The lead back on member 1: `m3` follows.
    s2.transfer_leader(1, Duration::from_secs(20))
        .await
        .unwrap();
    leading(&s1).await;
    let r = put(&s1, "back").await;
    applied(joining.store(), r).await;
    joining.stop().await;
    second.stop().await;
    first.stop().await;
}

/// #404, edge 1: the lead moves twice before a joining controller has data. `m4` is given its
/// record and its instruction while member 1 leads (the instruction names member 1); the lead
/// moves to member 2, then to member 3, whose reconciler adds `m4` as a learner. `m4` asks member 1,
/// which names member 3: `m4` takes its log from member 3, a blocking `add_learner` completes,
/// and its gate refuses no call. `m4` is not a learner while member 2 leads, so member 1 names
/// member 2 to it at no point: this does not show a leader held by name replaced by another (that
/// is `a_by_name_introduction_follows_what_the_named_leader_says`), only that the leader followed
/// is the one leading once `m4` is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_controller_follows_a_lead_that_moves_twice() {
    let c = Cluster::new().await;
    let mut first = c.first().await;
    let s1 = first.store().clone();
    let mut second = second_voter(&c, &s1).await;
    let mut third = voter_of(&c, &s1, 3).await;

    c.member_record_of(&s1, 4, MemberKind::Controller).await;
    let mut joining = c.start_joining(4, c.bootstrap()).await;
    s1.transfer_leader(2, Duration::from_secs(20))
        .await
        .unwrap();
    let s2 = second.store().clone();
    leading(&s2).await;
    s2.transfer_leader(3, Duration::from_secs(20))
        .await
        .unwrap();
    let s3 = third.store().clone();
    leading(&s3).await;
    reconcile_until(&s3, 4, MemberState::Learner).await;
    let r = put(&s3, "after").await;
    let took = joining
        .store()
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .applied_index_at_least(Some(r), "applied")
        .await;
    let blocking = tokio::time::timeout(
        Duration::from_secs(30),
        s3.raft().add_learner(4, Node::default(), true),
    )
    .await;
    assert!(took.is_ok(), "m4 never took member 3's write {r}");
    assert!(
        matches!(blocking, Ok(Ok(_))),
        "a blocking add_learner did not complete: {blocking:?}"
    );
    assert!(torngat_peer::knows_voters(joining.store()).await.unwrap());
    assert_eq!(joining.refused(), 0);
    joining.stop().await;
    third.stop().await;
    second.stop().await;
    first.stop().await;
}

/// Q126 a. A standby added to a leader whose log is far shorter than `READY_LAG`, whose copy
/// never answers (its store and listener not started), is a learner in Raft and stays `learner`:
/// the leader's own metrics show it matched nothing, so it received no data and is not `ready`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_that_received_nothing_is_not_made_ready() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    reconcile_until(leader.store(), 2, MemberState::Learner).await;
    let (raft, _) = RaftView::of(leader.store());
    assert!(raft.last_log < membership::READY_LAG, "{}", raft.last_log);
    assert_eq!(raft.matched.get(&2), None);
    assert!(!passes(leader.store()).await.contains(&Step::Ready(2)));
    let m = torngat_members::read(leader.store()).await.unwrap();
    assert_eq!(state(&m, 2), Some(MemberState::Learner));
    leader.stop().await;
}

/// A learner is added only for a node that is active and is enrolled with the key its record
/// holds: before that, a pass makes no step and Raft's membership stays as it is. (A node that
/// does not exist: its record ends, `a_record_whose_node_is_gone_ends`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_is_added_only_for_an_active_node_enrolled_with_its_records_key() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store();
    let cred = &c.creds[&2];
    let at = OffsetDateTime::now_utc();
    let new = NewMember {
        node: cred.node.clone(),
        kind: MemberKind::NonVoting,
        address: Some(c.addresses[&2]),
        spki_sha256: cred.spki.clone(),
    };
    // A node, not active (a record without a node record ends: `a_record_whose_node_is_gone_ends`).
    torngat_controller::create_first_node(s, &cred.node, uid_of(&cred.node), standby_role())
        .await
        .unwrap();
    assert_eq!(torngat_members::create(s, &new, at).await.unwrap(), 2);
    let none = Vec::<Step>::new();
    assert_eq!(membership::reconcile_once(s, at).await.unwrap(), none);
    // Active, enrolled with another key.
    let k = torngat_controller::keys::node(&cred.node).unwrap();
    let v = s.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.phase = NodePhase::Active;
    s.put(
        k,
        serde_json::to_vec(&n).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    let identity = |spki: String| NodeIdentity {
        spki_sha256: spki,
        key_storage: KeyStorage::File,
        issue_time: at,
        not_after: at + time::Duration::days(365),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: Some(uid_of(&cred.node)),
    };
    torngat_controller::identity::enroll(s, &cred.node, &identity("cd".repeat(32)))
        .await
        .unwrap();
    assert_eq!(membership::reconcile_once(s, at).await.unwrap(), none);
    assert_eq!(RaftView::of(s).0.learners, BTreeSet::new());
    // Enrolled with the record's key (the identity replaced): added.
    let k = torngat_controller::keys::node_identity(&cred.node).unwrap();
    let v = s.get(&k).await.unwrap().unwrap();
    s.put(
        k,
        serde_json::to_vec(&identity(cred.spki.clone())).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    assert_eq!(
        membership::reconcile_once(s, at).await.unwrap(),
        vec![Step::Add(2)]
    );
    leader.stop().await;
}

/// An add planned before the member's role was taken away is not made: the record is read again
/// just before the change, and Raft's membership stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_planned_before_a_removal_is_not_made() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let (_, membership) = RaftView::of(s);
    let at = OffsetDateTime::now_utc();
    take_role(s, &c.creds[&2].node).await;
    torngat_members::set_state(s, 2, &[MemberState::Adding], MemberState::Removing, at)
        .await
        .unwrap();
    membership::apply(s, Step::Add(2), membership, at)
        .await
        .unwrap();
    let (raft, _) = RaftView::confirmed(s).await.unwrap();
    assert_eq!(raft.learners, BTreeSet::new());
    leader.stop().await;
}

/// Keeps the core of `store`'s Raft in one round of messages from the return of this call until the
/// answer is dropped: it takes the messages sent to it, in order, and publishes no metrics (it
/// does so between two rounds). Each request sends the next before it ends, so the core's queue is
/// never empty; a round ends after about 1,000 messages at the latest, some 20 s here.
async fn held_round(store: &Store) -> impl Drop + use<> {
    type Request = Box<dyn FnOnce(&openraft::RaftState<torngat_store::TypeConfig>) + Send>;
    struct Release(Arc<AtomicBool>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    fn request(store: Store, released: Arc<AtomicBool>) -> Request {
        Box::new(move |_| {
            if released.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
            let next = request(store.clone(), released);
            // The queue has room, so the send ends at its first poll.
            tokio::task::unconstrained(store.raft().external_request(next))
                .now_or_never()
                .expect("room in the core's queue")
                .unwrap();
        })
    }
    let released = Arc::new(AtomicBool::new(false));
    let first = request(store.clone(), released.clone());
    let (began, held) = tokio::sync::oneshot::channel();
    store
        .raft()
        .external_request(move |st| {
            first(st);
            let _ = began.send(());
        })
        .await
        .unwrap();
    held.await.unwrap();
    Release(released)
}

/// `m2`'s record marked `removing` on the leader `s` while an add of it, planned before, is sent
/// to Raft (its message queued, no answer awaited: what a pass that gave up on the change leaves),
/// in a round of Raft's core that is held: the hold, and the add's log index to come.
async fn add_in_flight(c: &Cluster, s: &Store) -> (impl Drop + use<>, impl Future<Output = u64>) {
    c.standby_record(s).await;
    take_role(s, &c.creds[&2].node).await;
    let at = OffsetDateTime::now_utc();
    torngat_members::set_state(s, 2, &[MemberState::Adding], MemberState::Removing, at)
        .await
        .unwrap();
    let (_, from) = RaftView::confirmed(s).await.unwrap();
    // The core learns that a write is applied after its writer does. Held before that, it could
    // answer no read in the round: each would wait for the metrics to show the apply (#139).
    s.confirm_leader().await.unwrap();
    let hold = held_round(s).await;
    let raft = s.raft().clone();
    let mut add = Box::pin(async move {
        let node = openraft::ChangeMembers::AddNodes(BTreeMap::from([(2, Node::default())]));
        let planned = openraft::Precondition::LastMembershipLogId {
            last_membership_log_id: from,
        };
        let answer = raft.change_membership_if(node, false, [planned]).await;
        answer.unwrap().log_id.index
    });
    assert!(futures::poll!(&mut add).is_pending(), "sent, not answered");
    (hold, add)
}

/// #139: an add of a member still in flight (a pass gave up on it) while the member's record is
/// `removing`, and Raft's metrics not published since: Raft does not show its membership in time,
/// so the pass fails and writes nothing: the record is not `removed` while the log has the add.
/// The next passes take the member out of Raft, then mark it `removed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_is_not_marked_removed_while_an_add_of_it_is_in_flight() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    let (hold, add) = add_in_flight(&c, &s).await;
    let mut pass = Box::pin(membership::reconcile_once(&s, OffsetDateTime::now_utc()));
    let limit = membership::VIEW_WAIT + Duration::from_secs(2);
    let held = tokio::time::timeout(limit, &mut pass).await;
    let (raft, _) = RaftView::of(&s);
    assert!(
        raft.settled && raft.learners.is_empty(),
        "the metrics were held back during the pass: {raft:?}"
    );
    drop(hold);
    let made = match held {
        Ok(made) => made,
        Err(_) => pass.await,
    };
    let added = add.await;
    let m = torngat_members::read(&s).await.unwrap();
    assert_eq!(
        state(&m, 2),
        Some(MemberState::Removing),
        "the add is in the log at {added}; the pass: {made:?}, the record written at {}",
        stored(&s, 2).await.revision
    );
    assert!(
        matches!(made, Err(membership::ReconcileError::ViewLate)),
        "{made:?}"
    );
    let steps = reconcile_until(&s, 2, MemberState::Removed).await;
    assert_eq!(steps, vec![Step::Remove(2), Step::Removed(2)]);
    leader.stop().await;
}

/// #139: a view asked for after a change was sent waits until Raft's metrics show the change;
/// until then the metrics alone still say that nothing is in progress and the member is absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_view_shows_a_change_sent_before_it() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    let (hold, add) = add_in_flight(&c, &s).await;
    let mut view = Box::pin(RaftView::confirmed(&s));
    let early = tokio::time::timeout(Duration::from_secs(1), &mut view).await;
    assert!(early.is_err(), "answered from old metrics: {early:?}");
    let (old, _) = RaftView::of(&s);
    assert!(old.settled && old.learners.is_empty(), "{old:?}");
    drop(hold);
    let (raft, _) = view.await.unwrap();
    assert!(!raft.settled || raft.learners.contains(&2), "{raft:?}");
    add.await;
    let (raft, _) = RaftView::confirmed(&s).await.unwrap();
    assert!(raft.settled, "{raft:?}");
    assert_eq!(raft.learners, BTreeSet::from([2]));
    leader.stop().await;
}

/// A store that stops while the view is waited for answers `Closed`, which ends the reconciler's
/// loop, not a failed pass to log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_asked_of_a_store_that_stops_is_closed() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    s.stop_raft_as_shutdown_does().await.unwrap();
    let view = RaftView::confirmed(&s).await;
    assert!(
        matches!(
            view,
            Err(membership::ReconcileError::Store(
                torngat_store::StoreError::Closed
            ))
        ),
        "{view:?}"
    );
    leader.stop().await;
}

/// Member 1 restarts (its store and listener, from its directory) right after the reconciler
/// added the standby to Raft, before its record says so: the next passes start from what the
/// store and Raft say, and the add completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_restarts_in_the_middle_of_an_add_and_the_add_completes() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    let steps = membership::reconcile_once(leader.store(), OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(steps, vec![Step::Add(2)]);
    let m = torngat_members::read(leader.store()).await.unwrap();
    assert_eq!(state(&m, 2), Some(MemberState::Adding));

    leader.stop().await;
    let mut leader = c.start(1, None).await;
    leading(leader.store()).await;
    let steps = reconcile_until(leader.store(), 2, MemberState::Ready).await;
    assert!(!steps.contains(&Step::Add(2)), "added once: {steps:?}");
    let r = put(leader.store(), "after").await;
    applied(standby.store(), r).await;
    assert_eq!((leader.refused(), standby.refused()), (0, 0));
    standby.stop().await;
    leader.stop().await;
}

/// Each step run again changes nothing: a record step finds its record moved already (or removed
/// for good), a change of Raft's membership planned from an earlier membership is refused by its
/// precondition, and a pass over a settled cluster makes no step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_reconciler_step_run_again_is_a_no_op() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let (_, before) = RaftView::of(leader.store());
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(leader.store(), 2, MemberState::Ready).await;
    let s = leader.store();
    let record = stored(s, 2).await;
    let (raft, now_at) = RaftView::of(s);
    let at = OffsetDateTime::now_utc();
    for step in [Step::Learner(2), Step::Ready(2), Step::Removed(2)] {
        membership::apply(s, step, now_at, at).await.unwrap();
    }
    // Planned from the membership before the add: refused, nothing changes.
    let e = membership::apply(s, Step::Add(2), before, at).await;
    assert!(e.is_err(), "{e:?}");
    assert_eq!(stored(s, 2).await, record);
    assert_eq!(RaftView::of(s).0.learners, raft.learners);
    assert_eq!(
        membership::reconcile_once(s, at).await.unwrap(),
        Vec::<Step>::new()
    );

    // Removed (its role taken away), then the removal's steps again.
    take_role(s, &c.creds[&2].node).await;
    torngat_members::set_state(s, 2, &[MemberState::Ready], MemberState::Removing, at)
        .await
        .unwrap();
    let (_, ready_at) = RaftView::of(s);
    reconcile_until(s, 2, MemberState::Removed).await;
    let removed = stored(s, 2).await;
    let (_, removed_at) = RaftView::of(s);
    let e = membership::apply(s, Step::Remove(2), ready_at, at).await;
    assert!(e.is_err(), "{e:?}");
    membership::apply(s, Step::Removed(2), removed_at, at)
        .await
        .unwrap();
    assert_eq!(
        stored(s, 2).await,
        removed,
        "a removed record never changes"
    );
    assert_eq!(
        membership::reconcile_once(s, at).await.unwrap(),
        Vec::<Step>::new()
    );
    standby.stop().await;
    leader.stop().await;
}

/// A standby taken away: out of Raft, then `removed`, its record kept; from then on its
/// connections are refused before TLS (its address is no member's any more) and its calls never
/// reach Raft.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_standby_ends_removed_and_is_refused() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(leader.store(), 2, MemberState::Ready).await;
    let at = OffsetDateTime::now_utc();
    take_role(leader.store(), &c.creds[&2].node).await;
    torngat_members::set_state(
        leader.store(),
        2,
        &[MemberState::Ready],
        MemberState::Removing,
        at,
    )
    .await
    .unwrap();
    let steps = reconcile_until(leader.store(), 2, MemberState::Removed).await;
    assert_eq!(steps, vec![Step::Remove(2), Step::Removed(2)]);
    let (raft, _) = RaftView::of(leader.store());
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::new())
    );

    // Once member 1's own replica shows the record removed, the standby asks it for a read
    // index, with its own certificate, from its address.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !leader
        .wired
        .roster
        .members()
        .is_some_and(|m| m.iter().any(|m| m.id == 2 && m.removed))
    {
        assert!(tokio::time::Instant::now() < deadline, "roster");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let refused_before = leader.stats.refused_source.load(Ordering::Relaxed);
    let config = torngat_pki::member::peer_client_config(
        c.ca.cert_der(),
        c.creds[&2].peer(),
        &c.creds[&1].node,
        &c.creds[&1].spki,
    )
    .unwrap();
    let r = read_index(config, &c.creds[&1].node, c.addresses[&1], ip(2), &c.uid).await;
    assert!(r.is_err(), "{r:?}");
    assert!(leader.stats.refused_source.load(Ordering::Relaxed) > refused_before);
    assert_eq!(leader.stats.admitted_calls.load(Ordering::Relaxed), 0);
    standby.stop().await;
    leader.stop().await;
}

/// A standby that is gone (its store and listener stopped: unreachable) and is taken away still
/// ends `removed`: taking a learner out of Raft needs no answer from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_member_being_removed_still_ends_removed() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(leader.store(), 2, MemberState::Learner).await;
    standby.stop().await;
    let at = OffsetDateTime::now_utc();
    let m = torngat_members::read(leader.store()).await.unwrap();
    let from = state(&m, 2).unwrap();
    take_role(leader.store(), &c.creds[&2].node).await;
    torngat_members::set_state(leader.store(), 2, &[from], MemberState::Removing, at)
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    reconcile_until(leader.store(), 2, MemberState::Removed).await;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let (raft, _) = RaftView::of(leader.store());
    assert!(raft.learners.is_empty());
    leader.stop().await;
}

/// A read index asked of the member at `address` (verified as `server`) with the client TLS
/// `config`, from `source`, as member 2.
async fn read_index(
    mut config: rustls::ClientConfig,
    server: &Name,
    address: SocketAddr,
    source: IpAddr,
    uid: &ClusterUid,
) -> Result<torngat_proto::peer::v1::ReadIndexReply, String> {
    use torngat_proto::peer::v1::cluster_client::ClusterClient;
    use torngat_proto::peer::v1::{Envelope, ReadIndexRequest};
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let sni = rustls::pki_types::ServerName::try_from(torngat_pki::member::peer_dns_name(server))
        .unwrap();
    let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let (tls, sni) = (tls.clone(), sni.clone());
        async move {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(SocketAddr::new(source, 0))?;
            let tcp = socket.connect(address).await?;
            let s = tls.connect(sni, tcp).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
        }
    });
    let channel = tonic::transport::Endpoint::from_static("http://peer.invalid")
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .connect_with_connector_lazy(connector);
    ClusterClient::new(channel)
        .read_index(ReadIndexRequest {
            envelope: Some(Envelope {
                protocol: torngat_peer::PEER_PROTOCOL,
                cluster_uid: uid.as_bytes().to_vec(),
                from_id: 2,
                to_id: 1,
            }),
            nonce: vec![7; 16],
        })
        .await
        .map(tonic::Response::into_inner)
        .map_err(|s| s.to_string())
}

/// The node of member `name`'s record reports `version` (none: no version).
async fn report(store: &Store, node: &Name, version: Option<&str>) {
    let k = torngat_controller::keys::node(node).unwrap();
    let v = store.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.agent_version = version.map(str::to_owned);
    store
        .put(
            k,
            serde_json::to_vec(&n).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
}

/// Whether a node may be added at a level: its release is known and at least the level.
#[test]
fn a_node_may_be_added_only_at_or_above_the_level() {
    use torngat_controller::membership::may_be_added_at;
    use torngat_members::level::Level;
    let l = Level::new(2026, 2);
    assert!(may_be_added_at(l, Some("2026.2.0"), None));
    assert!(may_be_added_at(l, Some("2026.2.7"), None));
    assert!(may_be_added_at(l, Some("2026.3.0"), None));
    assert!(may_be_added_at(l, Some("2027.1.0"), None));
    assert!(!may_be_added_at(l, Some("2026.1.9"), None));
    assert!(!may_be_added_at(l, Some("2025.9.0"), None));
    assert!(!may_be_added_at(l, Some("nonsense"), None));
    assert!(!may_be_added_at(l, None, None));
    // A store with no level asks nothing.
    assert!(may_be_added_at(None, None, None));
    // The reported peer number must accept the level's (1 today): a node that reports none counts
    // as 1, 2 accepts 1, 3 does not.
    let ok = Some("2026.2.0");
    assert!(may_be_added_at(l, ok, None));
    assert!(may_be_added_at(l, ok, Some(1)));
    assert!(may_be_added_at(l, ok, Some(2)));
    assert!(!may_be_added_at(l, ok, Some(3)));
    assert!(!may_be_added_at(l, ok, Some(0)));
    assert!(!may_be_added_at(l, Some("2026.1.9"), Some(2)));
}

/// With a cluster level, a record stays `adding` while its node reports no release, an unreadable
/// one or one below the level, and is added once it reports the level or more. A replica that is
/// not the leader runs no level pass: it is refused and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_below_the_cluster_level_is_not_added() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    torngat_members::level::write_first(&s, torngat_members::level::Level::new(2026, 2).unwrap())
        .await
        .unwrap();
    c.standby_record(&s).await;
    let node = c.creds[&2].node.clone();
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    let before = stored(&s, 2).await;
    for report_as in [None, Some("garbage"), Some("2026.1.4")] {
        report(&s, &node, report_as).await;
        for _ in 0..3 {
            let steps = membership::reconcile_once(&s, OffsetDateTime::now_utc())
                .await
                .unwrap();
            assert!(steps.is_empty(), "{report_as:?}: {steps:?}");
        }
        assert_eq!(stored(&s, 2).await, before, "{report_as:?}: still adding");
        let (raft, _) = RaftView::of(&s);
        assert_eq!(raft.learners, BTreeSet::new());
    }
    report(&s, &node, Some("2026.2.0")).await;
    let steps = reconcile_until(&s, 2, MemberState::Ready).await;
    assert_eq!(steps, vec![Step::Add(2), Step::Learner(2), Step::Ready(2)]);

    // A replica that does not lead: no level pass, nothing written.
    let own = torngat_members::level::Level::new(2026, 3).unwrap();
    let r = torngat_controller::level::level_once(standby.store(), own).await;
    assert!(
        matches!(
            r,
            Err(torngat_controller::level::PassError::Store(
                StoreError::NotLeader { .. }
            ))
        ),
        "{:?}",
        r.err()
    );
    let after = torngat_members::level::read(&s).await.unwrap().unwrap().0;
    assert_eq!(
        after.level,
        torngat_members::level::Level::new(2026, 2).unwrap()
    );
    standby.stop().await;
    leader.stop().await;
}

/// A stored cluster level that does not decode holds adds only: a member being taken away still
/// goes out of Raft and ends `removed`, and a record `adding` (whose node passes every other check
/// and reports a recent release) is not added; every pass succeeds. The record `adding` is the one
/// the reconciler makes itself for the node, which still holds the role (`follow_roles`): a member
/// made that way passes the same level gate as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_level_holds_adds_and_not_removals() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    c.standby_record(&s).await;
    let mut standby = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(&s, 2, MemberState::Learner).await;
    s.put(
        torngat_members::level::key().unwrap(),
        b"{}".to_vec(),
        Precondition::Absent,
    )
    .await
    .unwrap();

    let at = OffsetDateTime::now_utc();
    let from = state(&torngat_members::read(&s).await.unwrap(), 2).unwrap();
    torngat_members::set_state(&s, 2, &[from], MemberState::Removing, at)
        .await
        .unwrap();
    let steps = reconcile_until(&s, 2, MemberState::Removed).await;
    // The node still holds the role, but member 2 is not cleared yet (role removal's gate): not
    // made a member again in the pass that ended member 2.
    assert_eq!(steps, vec![Step::Remove(2), Step::Removed(2)]);
    // Its node clears it and reports it: the records follow the role, and the same node is made a
    // member again.
    cleared_by_its_node(&c, &s, 2).await;
    assert_eq!(makes_a_member(&s).await, Some(3));

    // That member: `adding`, id 3, not added while the level is unreadable.
    let node = c.creds[&2].node.clone();
    let members = torngat_members::read(&s).await.unwrap();
    let (id, _, r) = members.current(&node).unwrap().unwrap();
    assert_eq!(
        (id, r.state, r.kind, r.address, r.spki_sha256.as_str()),
        (
            3,
            MemberState::Adding,
            MemberKind::NonVoting,
            Some(c.addresses[&2]),
            c.creds[&2].spki.as_str()
        )
    );
    report(&s, &node, Some("2099.1.0")).await;
    let before = stored(&s, 3).await;
    for _ in 0..3 {
        let steps = membership::reconcile_once(&s, OffsetDateTime::now_utc())
            .await
            .unwrap();
        assert!(steps.is_empty(), "{steps:?}");
    }
    assert_eq!(stored(&s, 3).await, before, "still adding");
    let (raft, _) = RaftView::of(&s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::new())
    );
    standby.stop().await;
    leader.stop().await;
}

/// The records follow the roles (`membership::follow_roles`, in each pass): a node that holds the
/// role and whose records are all removed (a renewed member) gets a new member, a new id, under
/// the checks of the role's grant, and only while it passes them (not while it is not active);
/// a record whose node lost the role is marked `removing`, and then, the role gone, no new member
/// is made: taking the role away ends the membership for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_records_follow_the_roles() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let node = &c.creds[&2].node;
    let at = OffsetDateTime::now_utc();
    // A renewal that completed: the record removed, the role held.
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(s, 2, &[from], to, at)
            .await
            .unwrap();
    }
    // Its node cleared it and reported holding nothing (role removal's gate: the leader's mark).
    cleared_by_its_node(&c, s, 2).await;
    // Not active: no new member while it does not pass the grant's checks.
    let k = torngat_controller::keys::node(node).unwrap();
    let v = s.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.phase = NodePhase::Joining;
    s.put(
        k.clone(),
        serde_json::to_vec(&n).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    assert!(
        !membership::reconcile_once(s, at)
            .await
            .unwrap()
            .iter()
            .any(|st| matches!(st, Step::Made(_)))
    );
    let v = s.get(&k).await.unwrap().unwrap();
    n.status.phase = NodePhase::Active;
    s.put(
        k,
        serde_json::to_vec(&n).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    let steps = membership::reconcile_once(s, at).await.unwrap();
    assert!(steps.contains(&Step::Made(3)), "{steps:?}");
    let m = torngat_members::read(s).await.unwrap();
    let (id, _, r) = m.current(node).unwrap().unwrap();
    assert_eq!(
        (id, r.state, r.address, r.spki_sha256.as_str()),
        (
            3,
            MemberState::Adding,
            Some(c.addresses[&2]),
            c.creds[&2].spki.as_str()
        )
    );
    // Again: nothing more (one current record).
    assert!(
        !membership::reconcile_once(s, at)
            .await
            .unwrap()
            .iter()
            .any(|st| matches!(st, Step::Made(_)))
    );
    // The role taken away (a record made while it was being taken away): marked removing, then
    // removed, and no new member after.
    take_role(s, node).await;
    let steps = membership::reconcile_once(s, at).await.unwrap();
    assert!(steps.contains(&Step::Unwanted(3)), "{steps:?}");
    reconcile_until(s, 3, MemberState::Removed).await;
    for _ in 0..3 {
        let steps = membership::reconcile_once(s, at).await.unwrap();
        assert!(
            !steps.iter().any(|st| matches!(st, Step::Made(_))),
            "{steps:?}"
        );
    }
    assert!(
        torngat_members::read(s)
            .await
            .unwrap()
            .current(node)
            .unwrap()
            .is_none()
    );
    leader.stop().await;
}

/// A taken-over serving program (S2-N7), which may ask for no operation on a member (#571), and whose
/// writes of a node's record change no role and no address: it neither ends a standby's membership,
/// nor has a node that was a standby made one again, with an address and a peer key of its own. The
/// records follow the roles that an administrator gave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serving_program_neither_ends_nor_takes_a_standby_s_membership() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let node = c.creds[&2].node.clone();
    torngat_members::pin(s, 2, &c.creds[&2].spki).await.unwrap();
    let serving = torngat_seam::Seam::serving(s.clone(), None);
    let writes = async |change: &dyn Fn(&mut torngat_api::node::Node)| {
        let k = torngat_controller::keys::node(&node).unwrap();
        let v = serving.get(&k).await.unwrap().unwrap();
        let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
        change(&mut n);
        let value = serde_json::to_vec(&n).unwrap();
        serving
            .put(k, value, Precondition::Revision(v.revision))
            .await
    };
    let refused = |wrote: Result<u64, StoreError>| {
        matches!(wrote, Err(torngat_store::StoreError::Refused(_)))
    };
    let at = OffsetDateTime::now_utc();
    let wrote = writes(&|n| n.spec.roles.clear()).await;
    let steps = membership::reconcile_once(s, at).await.unwrap();
    assert!(!steps.contains(&Step::Unwanted(2)), "{steps:?}");
    assert!(refused(wrote));

    // An administrator takes the role away, and the serving program says that the node is cleared.
    edit_node(s, &node, |n| n.spec.roles.clear()).await;
    reconcile_until(s, 2, MemberState::Removed).await;
    let cleared = |n: &mut torngat_api::node::Node| {
        n.status.membership = Some(MembershipReport {
            cleared: Some(ClearedMembership {
                cluster_uid: c.uid.to_string(),
                id: 2,
            }),
            ..Default::default()
        });
    };
    writes(&cleared).await.unwrap();
    let wrote = writes(&|n| {
        n.spec.roles = standby_role();
        n.spec.peer_address = Some("192.0.2.66:9999".parse().unwrap());
    });
    let wrote = wrote.await;
    torngat_controller::removals::members_once(s, Some(&c.uid), at)
        .await
        .unwrap();
    assert_eq!(makes_a_member(s).await, None);
    assert!(refused(wrote));
    let own = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&own).unwrap();
    let cert = c.creds[&2].chain[0].as_ref();
    let issued = torngat_controller::member_certs::issue(s, &c.ca, &node, cert, &csr, &[], at);
    assert!(issued.await.is_err(), "no member to pin a key for");

    // The administrator gives it back: the member is made, where the record said before.
    edit_node(s, &node, |n| n.spec.roles = standby_role()).await;
    assert_eq!(makes_a_member(s).await, Some(3));
    let members = torngat_members::read(s).await.unwrap();
    let (_, _, member) = members.current(&node).unwrap().unwrap();
    assert_eq!(member.address, Some(c.addresses[&2]));
    leader.stop().await;
}

/// A taken-over scheduling program, whose writes of a node's record say only whether the leader hears
/// it (#571): it neither ends a standby's membership, nor says the node cleared, nor has it made a
/// member again with an address of its own. The records follow the roles that an administrator gave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scheduling_program_neither_ends_nor_renews_a_standby_s_membership() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let node = c.creds[&2].node.clone();
    torngat_members::pin(s, 2, &c.creds[&2].spki).await.unwrap();
    let scheduling = torngat_seam::Seam::scheduling(s.clone());
    let writes = async |change: &dyn Fn(&mut torngat_api::node::Node)| {
        let k = torngat_controller::keys::node(&node).unwrap();
        let v = scheduling.get(&k).await.unwrap().unwrap();
        let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
        change(&mut n);
        let value = serde_json::to_vec(&n).unwrap();
        scheduling
            .put(k, value, Precondition::Revision(v.revision))
            .await
    };
    let refused = |wrote: Result<u64, StoreError>| {
        matches!(wrote, Err(torngat_store::StoreError::Refused(_)))
    };
    let at = OffsetDateTime::now_utc();
    let wrote = writes(&|n| n.spec.roles.clear()).await;
    let steps = membership::reconcile_once(s, at).await.unwrap();
    assert!(!steps.contains(&Step::Unwanted(2)), "{steps:?}");
    assert!(refused(wrote));

    // An administrator takes the role away: that the node is cleared is not this program's to say, and
    // the role not its to give back.
    edit_node(s, &node, |n| n.spec.roles.clear()).await;
    reconcile_until(s, 2, MemberState::Removed).await;
    let clear = |n: &mut torngat_api::node::Node| {
        n.status.membership = Some(MembershipReport {
            cleared: Some(ClearedMembership {
                cluster_uid: c.uid.to_string(),
                id: 2,
            }),
            ..Default::default()
        });
    };
    let cleared = writes(&clear).await;
    let give = |n: &mut torngat_api::node::Node| {
        n.spec.roles = standby_role();
        n.spec.peer_address = Some("192.0.2.66:9999".parse().unwrap());
    };
    let wrote = writes(&give).await;
    torngat_controller::removals::members_once(s, Some(&c.uid), at)
        .await
        .unwrap();
    assert_eq!(makes_a_member(s).await, None);
    assert!(refused(cleared) && refused(wrote));
    leader.stop().await;
}

/// `m<id>`'s node reports `membership` (as `Register` stores it).
async fn reports(c: &Cluster, s: &Store, id: NodeId, membership: Option<MembershipReport>) {
    edit_node(s, &c.creds[&id].node, |n| n.status.membership = membership).await;
}

/// `m<id>`'s node reports member `id` cleared in its cluster, and the leader's removal pass writes
/// its mark.
async fn cleared_by_its_node(c: &Cluster, s: &Store, id: NodeId) {
    let cleared = MembershipReport {
        cleared: Some(ClearedMembership {
            cluster_uid: c.uid.to_string(),
            id,
        }),
        ..Default::default()
    };
    reports(c, s, id, Some(cleared)).await;
    let at = OffsetDateTime::now_utc();
    let written = torngat_controller::removals::members_once(s, Some(&c.uid), at)
        .await
        .unwrap();
    assert_eq!(written, vec![(id, torngat_members::cleared::How::Reported)]);
}

/// Whether a pass of the reconciler on `s` made a member.
async fn makes_a_member(s: &Store) -> Option<NodeId> {
    membership::reconcile_once(s, OffsetDateTime::now_utc())
        .await
        .unwrap()
        .into_iter()
        .find_map(|st| match st {
            Step::Made(id) => Some(id),
            _ => None,
        })
}

/// The member gate on the reconciler's own new member (spec row 1, role removal): a renewed standby
/// (its record removed, the role held) is made a member again only once the removal is cleared,
/// by its node's report of it and the leader's mark, and its node reports holding nothing. Until
/// then nothing is made: no report (an earlier release), the membership still held, still
/// clearing, cleared in another cluster or at a lower id, a later release's report. The pass's
/// mark, then the reconciler's member, follow the report without an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_made_a_member_only_once_its_removals_are_cleared() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let node = &c.creds[&2].node;
    // A renewal: the record marked removing, then removed by the reconciler.
    torngat_members::renew(s, node, OffsetDateTime::now_utc(), &[])
        .await
        .unwrap();
    reconcile_until(s, 2, MemberState::Removed).await;
    let uid = c.uid.to_string();
    let part =
        |cleared: Option<(&str, NodeId)>, held: Option<NodeId>, clearing: bool| MembershipReport {
            cleared: cleared.map(|(u, id)| ClearedMembership {
                cluster_uid: u.into(),
                id,
            }),
            held: held.map(|id| HeldMembership {
                cluster_uid: uid.clone(),
                id,
                kind: "non_voting".into(),
            }),
            clearing: clearing.then(|| ClearingMembership {
                cluster_uid: uid.clone(),
                id: 2,
                reason: "no_evidence".into(),
            }),
            ..Default::default()
        };
    let later: MembershipReport = serde_json::from_value(serde_json::json!({
        "cleared": {"cluster_uid": uid, "id": 2}, "retired": {}
    }))
    .unwrap();
    let other = "ffeeddccbbaa99887766554433221100";
    for report in [
        None,
        Some(part(None, Some(2), false)),
        Some(part(None, None, true)),
        Some(part(Some((other, 2)), None, false)),
        Some(part(Some((&uid, 1)), None, false)),
        Some(later),
        // Holds nothing, but never said member 2 is cleared: its peer key was pinned.
        Some(MembershipReport::default()),
    ] {
        reports(&c, s, 2, report.clone()).await;
        let written =
            torngat_controller::removals::members_once(s, Some(&c.uid), OffsetDateTime::now_utc())
                .await
                .unwrap();
        assert_eq!(written, Vec::new(), "{report:?}");
        assert_eq!(makes_a_member(s).await, None, "{report:?}");
    }
    let m = torngat_members::read(s).await.unwrap();
    assert!(m.cleared(2).unwrap().is_none());
    assert!(m.current(node).unwrap().is_none());
    // Its node reports it cleared: the pass marks it. Its removal cleared, the node is still
    // made a member only while it reports holding nothing: not with no report, nor while it holds
    // a membership (another cluster's) or clears one, nor with a later release's report.
    cleared_by_its_node(&c, s, 2).await;
    let mut held = part(None, Some(5), false);
    held.held
        .iter_mut()
        .for_each(|h| h.cluster_uid = other.into());
    let later: MembershipReport = serde_json::from_value(serde_json::json!({
        "cleared": {"cluster_uid": uid, "id": 2}, "retired": {}
    }))
    .unwrap();
    for report in [None, Some(held), Some(part(None, None, true)), Some(later)] {
        reports(&c, s, 2, report.clone()).await;
        assert_eq!(makes_a_member(s).await, None, "{report:?}");
    }
    // Holding nothing: the reconciler makes the new member.
    reports(&c, s, 2, Some(MembershipReport::default())).await;
    assert_eq!(makes_a_member(s).await, Some(3));
    // The new member's node holds nothing yet: one current record, nothing more made.
    assert_eq!(makes_a_member(s).await, None);
    leader.stop().await;
}

/// Member `id`'s record, from `adding`, ended `removed` (as the reconciler ends it).
async fn ended(s: &Store, id: NodeId) {
    let at = OffsetDateTime::now_utc();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(s, id, &[from], to, at)
            .await
            .unwrap();
    }
}

/// The leader's removal pass (role removal, spec row 3): a removed record is marked `reported`
/// only from its own node's stored report, cleared in this cluster at its id or above, with
/// nothing else held, clearing or unknown. Not from a report of another cluster, of a lower id, of
/// a membership held or still clearing, of a part this release does not know, nor from holding
/// nothing (its node joined: a peer key was pinned). No report, or a pass that does not know the
/// cluster, decides nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_stored_report_of_the_node_itself_clears_its_record() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    c.standby_record(&s).await;
    ended(&s, 2).await;
    assert!(torngat_members::read(&s).await.unwrap().pinned(2).unwrap());
    let uid = c.uid.to_string();
    let cleared = |u: &str, id: NodeId| MembershipReport {
        cleared: Some(ClearedMembership {
            cluster_uid: u.into(),
            id,
        }),
        ..Default::default()
    };
    let mut with_held = cleared(&uid, 2);
    with_held.held = Some(HeldMembership {
        cluster_uid: uid.clone(),
        id: 9,
        kind: "non_voting".into(),
    });
    let mut with_clearing = cleared(&uid, 2);
    with_clearing.clearing = Some(ClearingMembership {
        cluster_uid: uid.clone(),
        id: 2,
        reason: "busy".into(),
    });
    let later: MembershipReport = serde_json::from_value(serde_json::json!({
        "cleared": {"cluster_uid": uid, "id": 2}, "retired": {}
    }))
    .unwrap();
    let pass = async |cluster: Option<&ClusterUid>| {
        torngat_controller::removals::members_once(&s, cluster, OffsetDateTime::now_utc()).await
    };
    for report in [
        None,
        Some(cleared("ffeeddccbbaa99887766554433221100", 2)),
        Some(cleared(&uid, 1)),
        Some(with_held),
        Some(with_clearing),
        Some(later),
        Some(MembershipReport::default()),
    ] {
        reports(&c, &s, 2, report.clone()).await;
        assert_eq!(pass(Some(&c.uid)).await.unwrap(), Vec::new(), "{report:?}");
    }
    // The node's own report, but a pass that does not know the cluster: nothing.
    reports(&c, &s, 2, Some(cleared(&uid, 3))).await;
    assert_eq!(pass(None).await.unwrap(), Vec::new());
    assert!(
        torngat_members::read(&s)
            .await
            .unwrap()
            .cleared(2)
            .unwrap()
            .is_none()
    );
    // Cleared at a later id of this cluster: `reported`.
    assert_eq!(
        pass(Some(&c.uid)).await.unwrap(),
        vec![(2, torngat_members::cleared::How::Reported)]
    );
    leader.stop().await;
}

/// The leader's removal pass writes its marks with no administrator (`by` absent: only an
/// administrator's act names one), each once: `reported` for a node that reported it cleared,
/// `never_joined` for a record that never got a peer key, whose node reports holding nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pass_writes_no_administrator() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    c.standby_record(&s).await;
    ended(&s, 2).await;
    // m3: a record whose node never joined (no peer key pinned).
    let m3 = &c.creds[&3].node;
    torngat_controller::create_first_node(&s, m3, uid_of(m3), standby_role())
        .await
        .unwrap();
    let at = OffsetDateTime::now_utc();
    let new = NewMember {
        node: m3.clone(),
        kind: MemberKind::NonVoting,
        address: Some(c.addresses[&3]),
        spki_sha256: c.creds[&3].spki.clone(),
    };
    assert_eq!(torngat_members::create(&s, &new, at).await.unwrap(), 3);
    ended(&s, 3).await;
    let m = torngat_members::read(&s).await.unwrap();
    assert!(!m.pinned(3).unwrap(), "m3 never joined");
    // No report from m3: not even `never_joined`.
    reports(&c, &s, 3, None).await;
    reports(
        &c,
        &s,
        2,
        Some(MembershipReport {
            cleared: Some(ClearedMembership {
                cluster_uid: c.uid.to_string(),
                id: 2,
            }),
            ..Default::default()
        }),
    )
    .await;
    let pass = || torngat_controller::removals::members_once(&s, Some(&c.uid), at);
    assert_eq!(
        pass().await.unwrap(),
        vec![(2, torngat_members::cleared::How::Reported)]
    );
    reports(&c, &s, 3, Some(MembershipReport::default())).await;
    assert_eq!(
        pass().await.unwrap(),
        vec![(3, torngat_members::cleared::How::NeverJoined)]
    );
    assert_eq!(pass().await.unwrap(), Vec::new(), "each once");
    let m = torngat_members::read(&s).await.unwrap();
    for id in [2, 3] {
        let mark = m.cleared(id).unwrap().unwrap();
        assert_eq!(mark.by, None, "member {id}");
    }
    leader.stop().await;
}

/// An add is not made for a node whose role was taken away after the pass planned it: the node is
/// read again just before the change, and must still hold the role; Raft's membership stays as it
/// was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_is_not_made_for_a_node_that_no_longer_holds_the_role() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let (_, membership) = RaftView::of(s);
    take_role(s, &c.creds[&2].node).await;
    membership::apply(s, Step::Add(2), membership, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let (raft, _) = RaftView::confirmed(s).await.unwrap();
    assert_eq!(raft.learners, BTreeSet::new());
    leader.stop().await;
}

/// A record whose node record is gone (deleted while the reconciler made the record, or between
/// two passes) is never added: the reconciler counts the node as one that does not hold the role,
/// marks the record `removing`, and it ends `removed`; an `adding` one and a `learner` one alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_whose_node_is_gone_ends() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store();
    let at = OffsetDateTime::now_utc();
    let record = |node: &str, k: u8| NewMember {
        node: name(node),
        kind: MemberKind::NonVoting,
        address: Some(SocketAddr::new(ip(k), 7445)),
        spki_sha256: "cd".repeat(32),
    };
    let adding = torngat_members::create(s, &record("g1", 7), at)
        .await
        .unwrap();
    let learner = torngat_members::create(s, &record("g2", 8), at)
        .await
        .unwrap();
    torngat_members::set_state(s, learner, &[MemberState::Adding], MemberState::Learner, at)
        .await
        .unwrap();
    let steps = membership::reconcile_once(s, at).await.unwrap();
    assert!(
        steps.contains(&Step::Unwanted(adding)) && steps.contains(&Step::Unwanted(learner)),
        "{steps:?}"
    );
    assert!(
        !steps.iter().any(|st| matches!(st, Step::Add(_))),
        "{steps:?}"
    );
    for id in [adding, learner] {
        reconcile_until(s, id, MemberState::Removed).await;
    }
    assert_eq!(RaftView::of(s).0.learners, BTreeSet::new());
    leader.stop().await;
}

/// `follow_roles` knows the kind: it never ends a controller record (one whose node is gone, or
/// does not hold the role `controller`), and never makes one (a node that holds the role
/// `controller` and whose records are all removed gets none: only an administrator's update makes
/// a controller record). The records stay byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_records_follow_the_roles_and_leave_controller_records_alone() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store();
    let at = OffsetDateTime::now_utc();
    let controller = |node: &str, k: u8| NewMember {
        node: name(node),
        kind: MemberKind::Controller,
        address: Some(SocketAddr::new(ip(k), 7445)),
        spki_sha256: "cd".repeat(32),
    };
    // A learner whose node record is gone, and an adding one whose node lost the role.
    let gone = torngat_members::create(s, &controller("k1", 7), at)
        .await
        .unwrap();
    torngat_members::set_state(s, gone, &[MemberState::Adding], MemberState::Learner, at)
        .await
        .unwrap();
    torngat_controller::create_first_node(s, &name("k2"), uid_of(&name("k2")), BTreeSet::new())
        .await
        .unwrap();
    let unwanted = torngat_members::create(s, &controller("k2", 8), at)
        .await
        .unwrap();
    // A node that holds the role and would pass a controller's checks (active, enrolled with a
    // TPM key, boot lists set), whose records are all removed: an earlier standby's and a
    // controller's.
    let role = BTreeSet::from([torngat_api::node::Role::Controller]);
    torngat_controller::create_first_node(s, &name("k3"), uid_of(&name("k3")), role)
        .await
        .unwrap();
    let k = torngat_controller::keys::node(&name("k3")).unwrap();
    let v = s.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.phase = NodePhase::Active;
    n.spec.peer_address = Some(SocketAddr::new(ip(9), 7445));
    // It holds no membership (role removal's gate passes: the records below get their marks).
    n.status.membership = Some(MembershipReport::default());
    s.put(
        k,
        serde_json::to_vec(&n).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    let identity = NodeIdentity {
        spki_sha256: "cd".repeat(32),
        key_storage: KeyStorage::Tpm,
        issue_time: at,
        not_after: at + time::Duration::days(365),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: Some(uid_of(&name("k3"))),
    };
    torngat_controller::identity::enroll(s, &name("k3"), &identity)
        .await
        .unwrap();
    let lists = BTreeSet::from(["ab".repeat(32)]);
    let boot = torngat_pki::BootPolicy {
        version: torngat_pki::BOOT_POLICY_VERSION,
        required: false,
        pk: lists.clone(),
        kek: lists.clone(),
        db: lists.clone(),
        boot: lists,
    };
    s.put(
        torngat_controller::keys::boot_policy().unwrap(),
        serde_json::to_vec(&boot).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    let standby = NewMember {
        kind: MemberKind::NonVoting,
        ..controller("k3", 9)
    };
    let mut ended = Vec::new();
    for new in [standby, controller("k3", 9)] {
        let id = torngat_members::create(s, &new, at).await.unwrap();
        for (from, to) in [
            (MemberState::Adding, MemberState::Removing),
            (MemberState::Removing, MemberState::Removed),
        ] {
            torngat_members::set_state(s, id, &[from], to, at)
                .await
                .unwrap();
        }
        // Its node cleared it (the leader's mark), so that only the kind stops a new record.
        torngat_members::cleared::mark(
            s,
            id,
            &torngat_members::cleared::Mark::new(torngat_members::cleared::How::Reported, at),
        )
        .await
        .unwrap();
        ended.push(id);
    }
    let ended = ended[1];
    let before = [
        stored(s, gone).await,
        stored(s, unwanted).await,
        stored(s, ended).await,
    ];
    for _ in 0..3 {
        let steps = membership::follow_roles(s, at).await.unwrap();
        assert_eq!(steps, Vec::new());
    }
    let after = [
        stored(s, gone).await,
        stored(s, unwanted).await,
        stored(s, ended).await,
    ];
    assert_eq!(before, after);
    let m = torngat_members::read(s).await.unwrap();
    assert!(m.current(&name("k3")).unwrap().is_none());
    leader.stop().await;
}

/// A controller record (made by the role `controller`) is added as a standby is: `adding` → Raft
/// learner → `learner`, one step per pass, for a node that holds the role `controller` (not
/// `standby-controller`). It stays `learner` however far it has caught up (a controller is `ready`
/// once it holds the keys, not by its lag), and it does not vote while it is a `learner`: Raft's
/// voters stay member 1 alone (a `ready` one is made a voter:
/// `a_ready_controller_is_made_a_voter_under_the_checks_and_can_lead`). Its role taken away (the API marks it `removing`), it is taken out of Raft and ends `removed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_record_is_added_as_a_learner_and_never_votes() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store().clone();
    let node = c.creds[&2].node.clone();
    // As the API leaves it for the role `controller`: the record a controller's, the node holding
    // `controller` only.
    let k = torngat_members::record_key(2).unwrap();
    let v = s.get(&k).await.unwrap().unwrap();
    let mut r = torngat_members::decode(&v.value).unwrap();
    r.kind = MemberKind::Controller;
    s.put(
        k,
        torngat_members::encode(&r).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    // With the role `standby-controller` only, a controller record is not added.
    let steps = membership::reconcile_once(&s, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert!(!steps.contains(&Step::Add(2)), "{steps:?}");
    let nk = torngat_controller::keys::node(&node).unwrap();
    let v = s.get(&nk).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.spec.roles = BTreeSet::from([torngat_api::node::Role::Controller]);
    s.put(
        nk,
        serde_json::to_vec(&n).unwrap(),
        Precondition::Revision(v.revision),
    )
    .await
    .unwrap();
    let mut learner = c.start(2, Some(c.bootstrap())).await;
    let steps = reconcile_until(&s, 2, MemberState::Learner).await;
    assert_eq!(steps, vec![Step::Add(2), Step::Learner(2)]);
    let last = put(&s, "caught-up").await;
    applied(learner.store(), last).await;
    for _ in 0..5 {
        let steps = membership::reconcile_once(&s, OffsetDateTime::now_utc())
            .await
            .unwrap();
        assert_eq!(steps, Vec::new());
    }
    let m = torngat_members::read(&s).await.unwrap();
    assert_eq!(state(&m, 2), Some(MemberState::Learner));
    let (raft, _) = RaftView::of(&s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::from([2]))
    );
    // Its role taken away: out of Raft, removed.
    torngat_members::set_state(
        &s,
        2,
        &[MemberState::Learner],
        MemberState::Removing,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    reconcile_until(&s, 2, MemberState::Removed).await;
    let (raft, _) = RaftView::of(&s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::new())
    );
    learner.stop().await;
    leader.stop().await;
}
/// The reconciler's `ready` step is a standby's: planned from a standby's `learner` record, then
/// the record made a controller's (the role `controller` given in place of `standby-controller`)
/// before the step is written: the step leaves it a controller's `learner` (a controller is
/// `ready` only once it holds the keys).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_made_a_controller_meanwhile_is_not_made_ready() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    c.standby_record(leader.store()).await;
    let s = leader.store();
    let now = OffsetDateTime::now_utc();
    torngat_members::set_state(s, 2, &[MemberState::Adding], MemberState::Learner, now)
        .await
        .unwrap();
    // Planned from the standby's record.
    let (_, membership) = RaftView::of(s);
    let planned = Step::Ready(2);
    // Then the role update's write.
    torngat_members::make_controller(s, 2, now, &[])
        .await
        .unwrap();
    membership::apply(s, planned, membership, now)
        .await
        .unwrap();
    let m = torngat_members::read(s).await.unwrap();
    let (_, r) = m.records().find(|(id, _)| *id == 2).unwrap();
    assert_eq!(
        (r.kind, r.state),
        (MemberKind::Controller, MemberState::Learner)
    );
    leader.stop().await;
}

/// The keys a leader needs on the real peer transport (#144, S1-4): a controller member that does
/// not vote yet (`m2`, a learner that caught up, its node key recorded as held in its TPM) asks the
/// leader on its own peer connection (`torngat_peer::keys::take`); the leader's listener hears it
/// as the gate admitted it and answers with its own checks (`Desk::giver`, `UNAVAILABLE` until its
/// services run). Every check before the proof passes for it, so the leader asks its node to prove
/// its boot, over the node's `Requests` stream: with no stream open, the proof fails, the member is
/// told why on its peer connection, and nothing is marked; its next attempt within the minute is
/// refused before anything is checked. A minute later (here a desk of its own), with its node's
/// stream answering a passing proof (a software attestation key), the keys cross the peer
/// transport: the member's side checks the envelope, takes them (`Secrets::take`) and writes them
/// as the first controller keeps them, and they are the leader's; the record is marked. Nothing
/// votes. (The gate's refusals: `crates/peer`'s `keys` tests; with a software TPM through the
/// node's agent: `a_controller_member_proves_its_boot_and_takes_the_keys` in `join_tpm.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_member_asks_for_the_keys_on_its_peer_connection() {
    use torngat_attest::testing::{BOOT_LOG, SoftAk, policy_of};
    use torngat_controller::controller_keys::Desk;
    use torngat_peer::dial::CallError;
    use torngat_peer::keys::{TakeError, take};
    use torngat_proto::v1::{BootQuote, node_answer};
    let c = Cluster::new().await;
    // The desk the leader's listener answers with, changed below for "a minute later".
    let desks = Arc::new(std::sync::Mutex::new(Desk::default()));
    let giver: torngat_peer::keys::Giver = {
        let desks = desks.clone();
        Arc::new(move |caller| {
            let give = desks.lock().unwrap().giver();
            give(caller)
        })
    };
    let mut leader = c.first_giving(Some(giver)).await;
    let s = leader.store().clone();
    s.put(
        torngat_controller::keys::boot_policy().unwrap(),
        serde_json::to_vec(&policy_of(BOOT_LOG)).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    c.member_record_of(&s, 2, MemberKind::Controller).await;
    // Its node key held in its TPM, with an attestation key.
    let ak = Arc::new(SoftAk::new());
    let node = c.creds[&2].node.clone();
    let ik = torngat_controller::keys::node_identity(&node).unwrap();
    let v = s.get(&ik).await.unwrap().unwrap();
    let mut ident: NodeIdentity = serde_json::from_slice(&v.value).unwrap();
    ident.key_storage = KeyStorage::Tpm;
    ident.ak_sha256 = Some(torngat_attest::boot::ak_sha256(ak.public()));
    s.put(ik, serde_json::to_vec(&ident).unwrap(), Precondition::None)
        .await
        .unwrap();
    let mut member = c.start(2, Some(c.bootstrap())).await;
    reconcile_until(&s, 2, MemberState::Learner).await;
    let last = put(&s, "caught-up").await;
    applied(member.store(), last).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while s.group().followers.get(&2).and_then(|(m, _)| *m) < Some(last) {
        assert!(tokio::time::Instant::now() < deadline, "never caught up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = |r: Result<_, TakeError>| match r {
        Err(TakeError::Call(CallError::Status { code, message, .. })) => (code, message),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("given"),
    };
    let wait = Duration::from_secs(30);
    // Before the services run, nothing is checked, and the attempt is not counted.
    let (code, _) = status(take(&member.wired.dialer, member.store(), wait).await);
    assert_eq!(code, tonic::Code::Unavailable);
    let platform = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let ca = Arc::new(Ca::from_pem(c.ca.cert_pem(), &c.ca.key_pem()).unwrap());
    let ctl = torngat_controller::Controller::new(s.clone(), platform.clone()).with_ca(ca.clone());
    let open = desks.lock().unwrap().open(ctl);
    let (code, message) = status(take(&member.wired.dialer, member.store(), wait).await);
    assert_eq!(code, tonic::Code::PermissionDenied);
    assert!(
        message.starts_with("this node's boot attestation did not pass"),
        "{message}"
    );
    let m = torngat_members::read(&s).await.unwrap();
    let (_, r) = m.records().find(|(id, _)| *id == 2).unwrap();
    assert_eq!(r.keys_sent, None, "nothing marked");
    // Within the minute: refused before anything is checked.
    let (code, _) = status(take(&member.wired.dialer, member.store(), wait).await);
    assert_eq!(code, tonic::Code::ResourceExhausted);

    // A minute later, its node's `Requests` stream answering a passing proof.
    drop(open);
    let ctl = torngat_controller::Controller::new(s.clone(), platform.clone()).with_ca(ca);
    let quoting = {
        let ak = ak.clone();
        move |nonce: Vec<u8>| {
            let p = ak.prove(&nonce, BOOT_LOG);
            Some(node_answer::Answer::BootQuote(BootQuote {
                quote: p.quote,
                signature: p.signature,
                pcr7: p.pcr7.to_vec(),
                pcr11: p.pcr11.to_vec(),
                event_log: BOOT_LOG.to_vec(),
                ak_public: ak.public().to_vec(),
            }))
        }
    };
    // Its link, by its id (#181).
    let caller = torngat_controller::identity::Caller {
        uid: uid_of(&node),
        name: node.clone(),
    };
    let asked = ctl.links.answer_proofs(&caller, || async {}, quoting);
    let own = torngat_controller::controller_keys::own_ids(&ctl).unwrap();
    let later = Desk::default();
    let _open = later.open(ctl);
    *desks.lock().unwrap() = later;
    let answer = take(&member.wired.dialer, member.store(), wait)
        .await
        .unwrap();
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    let secrets = torngat_controller::key_files::Secrets::take(answer).unwrap();
    let data = tempfile::tempdir().unwrap();
    torngat_controller::key_files::prepare(data.path()).unwrap();
    let ids = torngat_controller::key_files::install(
        data.path(),
        c.ca.cert_pem(),
        &secrets,
        &own.platform_key_id,
    )
    .unwrap();
    assert_eq!(ids, own, "the leader's own keys");
    let m = torngat_members::read(&s).await.unwrap();
    let (_, r) = m.records().find(|(id, _)| *id == 2).unwrap();
    assert!(r.keys_sent.is_some(), "marked");
    let (raft, _) = RaftView::of(&s);
    assert_eq!(raft.voters, BTreeSet::from([1]));
    member.stop().await;
    leader.stop().await;
}

/// Changes `node`'s record on `store` with `change` (compare-and-swap on the revision read).
async fn edit_node(store: &Store, node: &Name, change: impl FnOnce(&mut torngat_api::node::Node)) {
    let k = torngat_controller::keys::node(node).unwrap();
    let v = store.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    change(&mut n);
    store
        .put(
            k,
            serde_json::to_vec(&n).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
}

/// `m2` as a controller member that holds the keys: its record made, added as a learner, then
/// `ready` (as the ready step marks it once its node reports the leader's key ids: the keys
/// themselves are `controller_keys`' tests). Its store started; it is returned.
async fn ready_controller(c: &Cluster, leader: &Store) -> Running {
    ready_controller_of(c, leader, 2).await
}

/// `m<id>` as a controller member that holds the keys, as [`ready_controller`].
async fn ready_controller_of(c: &Cluster, leader: &Store, id: NodeId) -> Running {
    c.member_record_of(leader, id, MemberKind::Controller).await;
    let member = c.start(id, Some(c.bootstrap())).await;
    reconcile_until(leader, id, MemberState::Learner).await;
    torngat_members::set_state_of(
        leader,
        id,
        MemberKind::Controller,
        &[MemberState::Learner],
        MemberState::Ready,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    member
}

/// Runs passes on `leader` for about a second: the steps made (none may change Raft's voters
/// while a promotion waits).
async fn passes(leader: &Store) -> Vec<Step> {
    let mut steps = Vec::new();
    for _ in 0..10 {
        steps.extend(
            membership::reconcile_once(leader, OffsetDateTime::now_utc())
                .await
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    steps
}

/// A `ready` controller member is made a voter only once its node reports that it runs the
/// controller's services and a release at least the cluster level (#217: the add's check); then
/// Raft's voters are {1, 2}, its record is `voter`, and leadership can move to it: a write made
/// by member 2 as the leader reaches member 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ready_controller_is_made_a_voter_under_the_checks_and_can_lead() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = ready_controller(&c, leader.store()).await;
    let s = leader.store();
    let node = c.creds[&2].node.clone();
    let level = torngat_controller::level::own().unwrap();
    torngat_members::level::write_first(s, level).await.unwrap();

    // Its node does not report that it runs the controller's services, which alone is missing: its
    // release is at the level.
    let released = |n: &mut torngat_api::node::Node| {
        n.status.agent_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    };
    edit_node(s, &node, released).await;
    let steps = passes(s).await;
    assert!(!steps.contains(&Step::Promote(2)), "{steps:?}");
    // It does, with no release, then with one below the level.
    for version in [None, Some("2025.1.0")] {
        edit_node(s, &node, |n| {
            n.status.runs_controller = Some(true);
            n.status.agent_version = version.map(str::to_owned);
        })
        .await;
        let steps = passes(s).await;
        assert!(!steps.contains(&Step::Promote(2)), "{version:?}: {steps:?}");
        assert_eq!(RaftView::of(s).0.voters, BTreeSet::from([1]));
    }
    // At the level: a voter, then its record follows.
    edit_node(s, &node, released).await;
    let steps = reconcile_until(s, 2, MemberState::Voter).await;
    assert_eq!(steps, vec![Step::Promote(2), Step::Voter(2)]);
    let (raft, _) = RaftView::of(s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1, 2]), BTreeSet::new())
    );
    assert_eq!(passes(s).await, Vec::<Step>::new(), "settled");

    // Leadership moves to the new voter; what it writes reaches member 1.
    s.transfer_leader(2, Duration::from_secs(20)).await.unwrap();
    let r = put(member.store(), "from-2").await;
    applied(s, r).await;
    assert_eq!((leader.refused(), member.refused()), (0, 0));
    member.stop().await;
    leader.stop().await;
}

/// The leader stops right after Raft made member 2 a voter, before its record says so: the next
/// leader's passes start from what the store and Raft say, the record becomes `voter`, and Raft's
/// voters are changed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_restarts_between_the_voter_change_and_the_record_and_it_completes() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = ready_controller(&c, leader.store()).await;
    let node = c.creds[&2].node.clone();
    edit_node(leader.store(), &node, |n| {
        n.status.runs_controller = Some(true);
    })
    .await;
    // The step alone, as a pass makes it, then the stop.
    let (_, membership) = RaftView::of(leader.store());
    membership::apply(
        leader.store(),
        Step::Promote(2),
        membership,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let m = torngat_members::read(leader.store()).await.unwrap();
    assert_eq!(state(&m, 2), Some(MemberState::Ready));
    leader.stop().await;

    // Two voters now: member 1 leads again once member 2 votes for it (or member 2 leads).
    let mut leader = c.start(1, None).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let lead = loop {
        let known = leader.store().group().leader;
        if let Some(l) = known {
            break l;
        }
        assert!(tokio::time::Instant::now() < deadline, "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let s = if lead == 1 {
        leader.store().clone()
    } else {
        member.store().clone()
    };
    leading(&s).await;
    let steps = reconcile_until(&s, 2, MemberState::Voter).await;
    assert_eq!(steps, vec![Step::Voter(2)], "the voters changed once");
    assert_eq!(RaftView::of(&s).0.voters, BTreeSet::from([1, 2]));
    member.stop().await;
    leader.stop().await;
}

/// `m2` made a voter, as `a_ready_controller_is_made_a_voter_under_the_checks_and_can_lead` makes
/// it: its store is returned.
async fn second_voter(c: &Cluster, leader: &Store) -> Running {
    voter_of(c, leader, 2).await
}

/// `m<id>` made a voter, as [`second_voter`] makes `m2`.
async fn voter_of(c: &Cluster, leader: &Store, id: NodeId) -> Running {
    let member = ready_controller_of(c, leader, id).await;
    edit_node(leader, &c.creds[&id].node, |n| {
        n.status.runs_controller = Some(true);
    })
    .await;
    reconcile_until(leader, id, MemberState::Voter).await;
    member
}

/// Marks member `id`'s controller record `removing` from `voter`, as the API does when the role is
/// taken away.
async fn removing_voter(store: &Store, id: NodeId) {
    torngat_members::set_state_of(
        store,
        id,
        MemberKind::Controller,
        &[MemberState::Voter],
        MemberState::Removing,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

/// A voter whose role is taken away leaves the voters, then Raft, and its record ends `removed`:
/// three steps, one change of Raft's membership each. (The first controller is removed as any
/// voter: `the_first_controller_leading_is_removed_through_a_crash_at_each_step`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_taken_away_leaves_the_voters_then_raft_and_ends_removed() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = second_voter(&c, leader.store()).await;
    let s = leader.store();
    removing_voter(s, 2).await;
    let steps = reconcile_until(s, 2, MemberState::Removed).await;
    assert_eq!(
        steps,
        vec![Step::Demote(2), Step::Remove(2), Step::Removed(2)]
    );
    let (raft, _) = RaftView::of(s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::new())
    );
    // Member 1 writes alone again.
    put(s, "alone").await;
    member.stop().await;
    leader.stop().await;
}

/// Whether node `m<id>` passes the checks for a new member now (the API's and the reconciler's).
async fn admissible(c: &Cluster, s: &Store, id: NodeId) -> Result<(), String> {
    let k = torngat_controller::keys::node(&c.creds[&id].node).unwrap();
    let node: torngat_api::node::Node =
        serde_json::from_slice(&s.get(&k).await.unwrap().unwrap().value).unwrap();
    let members = torngat_members::read(s).await.unwrap();
    torngat_members::admit::admissible(s, &node, &members, torngat_members::admit::Grant::NewMember)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The removal pass's early return (S4): when every removed record has its mark, a pass reads the
/// member records once and stops there. Every node record here cannot be read, so a pass that
/// went on would read them (a second read); it writes nothing. Once a removed record lacks its
/// mark, the pass reads the records again with the node records (two reads), and still writes
/// nothing for a node record it cannot read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_removal_pass_stops_at_the_records_when_every_removal_is_marked() {
    use torngat_members::cleared::{How, Mark};
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let s = leader.store().clone();
    let now = OffsetDateTime::now_utc();
    let removed = async |node: &str| {
        let new = NewMember {
            node: Name::new(node).unwrap(),
            kind: MemberKind::NonVoting,
            address: Some("192.0.2.7:7445".parse().unwrap()),
            spki_sha256: "cd".repeat(32),
        };
        let id = torngat_members::create(&s, &new, now).await.unwrap();
        for (from, to) in [
            (MemberState::Adding, MemberState::Removing),
            (MemberState::Removing, MemberState::Removed),
        ] {
            torngat_members::set_state(&s, id, &[from], to, now)
                .await
                .unwrap();
        }
        s.put(
            torngat_controller::keys::node(&new.node).unwrap(),
            b"{".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
        id
    };
    let marked = removed("x1").await;
    torngat_members::cleared::mark(&s, marked, &Mark::new(How::NeverJoined, now))
        .await
        .unwrap();
    let pass = async || {
        let (reads, writes) = s.op_counts();
        let written = torngat_controller::removals::members_once(&s, Some(&c.uid), now)
            .await
            .unwrap();
        let (r, w) = s.op_counts();
        (written, r - reads, w - writes)
    };
    assert_eq!(pass().await, (Vec::new(), 1, 0));
    removed("x2").await;
    assert_eq!(pass().await, (Vec::new(), 2, 0));
    leader.stop().await;
}

/// Node `m<id>` passes a controller's own checks on `s` (its key in its TPM, the boot lists set),
/// so that only the member gate can refuse it.
/// The unique id of node `node` in these tests: its identity's and its record's (#181).
fn uid_of(node: &Name) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_str().as_bytes())
}

async fn passes_a_controller_s_checks(c: &Cluster, s: &Store, id: NodeId) {
    let now = OffsetDateTime::now_utc();
    let identity = NodeIdentity {
        spki_sha256: c.creds[&id].spki.clone(),
        key_storage: KeyStorage::Tpm,
        issue_time: now,
        not_after: now + time::Duration::days(365),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: Some(uid_of(&c.creds[&id].node)),
    };
    s.put(
        Key::new("platform", ["nodeidentities", c.creds[&id].node.as_str()]).unwrap(),
        serde_json::to_vec(&identity).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    let lists = BTreeSet::from(["ab".repeat(32)]);
    let boot = torngat_pki::BootPolicy {
        version: torngat_pki::BOOT_POLICY_VERSION,
        required: false,
        pk: lists.clone(),
        kek: lists.clone(),
        db: lists.clone(),
        boot: lists,
    };
    s.put(
        torngat_controller::keys::boot_policy().unwrap(),
        serde_json::to_vec(&boot).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
}

/// Role removal across a change of leader (spec row 7): of three voters, member 3 is removed
/// while member 1 leads, and its node then reports the membership cleared. Leadership moves to
/// member 2 before any mark is written. The replica that no longer leads writes none (its pass
/// answers `NotLeader`, the store unchanged); the new leader's pass writes it, and only then does
/// node m3 pass the member gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_is_cleared_by_the_next_leader_and_never_by_a_follower() {
    let c = Cluster::new().await;
    let mut m1 = c.first().await;
    let mut m2 = voter_of(&c, m1.store(), 2).await;
    let mut m3 = voter_of(&c, m1.store(), 3).await;
    let s1 = m1.store().clone();
    removing_voter(&s1, 3).await;
    reconcile_until(&s1, 3, MemberState::Removed).await;
    m3.stop().await;
    passes_a_controller_s_checks(&c, &s1, 3).await;
    reports(
        &c,
        &s1,
        3,
        Some(MembershipReport {
            cleared: Some(ClearedMembership {
                cluster_uid: c.uid.to_string(),
                id: 3,
            }),
            ..Default::default()
        }),
    )
    .await;
    let before = put(&s1, "before").await;
    s1.transfer_leader(2, Duration::from_secs(20))
        .await
        .unwrap();
    let s2 = m2.store().clone();
    leading(&s2).await;
    applied(&s1, before).await;
    let at = OffsetDateTime::now_utc();
    let refused = torngat_controller::removals::members_once(&s1, Some(&c.uid), at).await;
    assert!(
        matches!(refused, Err(membership::ReconcileError::NotLeader)),
        "{refused:?}"
    );
    let m = torngat_members::read(&s2).await.unwrap();
    assert!(m.cleared(3).unwrap().is_none(), "a follower writes no mark");
    assert!(
        admissible(&c, &s2, 3)
            .await
            .unwrap_err()
            .contains("was member 3 of the store")
    );
    let written = torngat_controller::removals::members_once(&s2, Some(&c.uid), at)
        .await
        .unwrap();
    assert_eq!(written, vec![(3, torngat_members::cleared::How::Reported)]);
    admissible(&c, &s2, 3).await.unwrap();
    m1.stop().await;
    m2.stop().await;
}

/// Role removal end to end, for a voter (spec row 7): a voter whose role is taken away ends
/// `removed` on real stores; given the role back, its node is refused while it still holds the
/// membership, while it clears it, and once it holds nothing but the removal is not recorded as
/// cleared. Once its node reports the membership cleared, the leader's pass writes the mark, and
/// only then is the node made a member again, under a new id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_removed_and_given_the_role_back_joins_only_after_it_cleared() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = second_voter(&c, leader.store()).await;
    let s = leader.store().clone();
    removing_voter(&s, 2).await;
    reconcile_until(&s, 2, MemberState::Removed).await;
    member.stop().await;
    // Its node passes a controller's own checks: only the gate can refuse it.
    passes_a_controller_s_checks(&c, &s, 2).await;
    let uid = c.uid.to_string();
    let held = MembershipReport {
        held: Some(HeldMembership {
            cluster_uid: uid.clone(),
            id: 2,
            kind: "controller".into(),
        }),
        ..Default::default()
    };
    let clearing = MembershipReport {
        clearing: Some(ClearingMembership {
            cluster_uid: uid.clone(),
            id: 2,
            reason: "pending".into(),
        }),
        ..Default::default()
    };
    for report in [
        Some(held),
        Some(clearing),
        Some(MembershipReport::default()),
    ] {
        reports(&c, &s, 2, report.clone()).await;
        let pass =
            torngat_controller::removals::members_once(&s, Some(&c.uid), OffsetDateTime::now_utc())
                .await
                .unwrap();
        assert_eq!(pass, Vec::new(), "{report:?}");
        let refused = admissible(&c, &s, 2).await.unwrap_err();
        assert!(
            refused.contains("was member 2 of the store"),
            "{report:?}: {refused}"
        );
    }
    cleared_by_its_node(&c, &s, 2).await;
    admissible(&c, &s, 2).await.unwrap();
    let again = torngat_members::create(
        &s,
        &NewMember {
            node: c.creds[&2].node.clone(),
            kind: MemberKind::Controller,
            address: Some(c.addresses[&2]),
            spki_sha256: c.creds[&2].spki.clone(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert!(again > 2, "a new id: {again}");
    leader.stop().await;
}

/// The leader's own record is `removing`: it hands leadership to the voter of the lowest id in
/// reach (member 1), which takes it out of the voters, then out of Raft, and marks it `removed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_being_removed_hands_leadership_over_first() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = second_voter(&c, leader.store()).await;
    let s = leader.store().clone();
    s.transfer_leader(2, Duration::from_secs(20)).await.unwrap();
    let m2 = member.store().clone();
    leading(&m2).await;
    removing_voter(&m2, 2).await;
    let steps = membership::reconcile_once(&m2, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(steps, vec![Step::HandOver(1)]);
    leading(&s).await;
    let steps = reconcile_until(&s, 2, MemberState::Removed).await;
    assert_eq!(
        steps,
        vec![Step::Demote(2), Step::Remove(2), Step::Removed(2)]
    );
    assert_eq!(RaftView::of(&s).0.voters, BTreeSet::from([1]));
    member.stop().await;
    leader.stop().await;
}

/// What the leader `s` reads of its voters' nodes for a hand-over now
/// (`membership::hand_over_serving`), with the records and Raft's view it read them for.
async fn serving_now(s: &Store) -> (BTreeSet<NodeId>, Members, RaftView) {
    let m = torngat_members::read(s).await.unwrap();
    let (r, _) = RaftView::of(s);
    (membership::hand_over_serving(s, &m, &r).await, m, r)
}

/// #564: the leader reads whether its voters' nodes run the controller's services only while its
/// own record is `removing`: nothing before, though both report it. Once it is, member 2's node
/// no longer reporting it (its controller program restarted), leadership goes to member 3, the
/// higher id, whose node does; with member 3's node record missing too, none counts as running
/// them and the order of before holds (member 2, the lowest id). With member 3's record back, a
/// pass hands leadership to member 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_being_removed_hands_over_to_a_voter_that_runs_the_services() {
    let c = Cluster::new().await;
    let mut m1 = c.first().await;
    let mut m2 = voter_of(&c, m1.store(), 2).await;
    let mut m3 = voter_of(&c, m1.store(), 3).await;
    let s = m1.store().clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !(RaftView::of(&s).0.in_reach(2) && RaftView::of(&s).0.in_reach(3)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "2 and 3 not in reach"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Not being removed: nothing read.
    assert_eq!(serving_now(&s).await.0, BTreeSet::new());

    edit_node(&s, &c.creds[&2].node, |n| n.status.runs_controller = None).await;
    removing_voter(&s, 1).await;
    let (serving, m, r) = serving_now(&s).await;
    assert_eq!(serving, BTreeSet::from([3]));
    assert_eq!(
        membership::demotion(&m, &r, 1, |id| serving.contains(&id)),
        Some(Ok(Step::HandOver(3)))
    );

    // Member 3's node record missing: none runs them, the order of before.
    let k3 = torngat_controller::keys::node(&c.creds[&3].node).unwrap();
    let v3 = s.get(&k3).await.unwrap().unwrap();
    s.delete(k3.clone(), Precondition::Revision(v3.revision))
        .await
        .unwrap();
    let (serving, m, r) = serving_now(&s).await;
    assert_eq!(serving, BTreeSet::new());
    assert_eq!(
        membership::demotion(&m, &r, 1, |id| serving.contains(&id)),
        Some(Ok(Step::HandOver(2)))
    );

    s.put(k3, v3.value, Precondition::Absent).await.unwrap();
    let steps = membership::reconcile_once(&s, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(steps, vec![Step::HandOver(3)]);
    for r in [&mut m1, &mut m2, &mut m3] {
        r.stop().await;
    }
}

/// The leader stops right after Raft took member 2 out of the voters, before anything else: the
/// next leader's passes start from what the store and Raft say (a learner whose record is
/// `removing`), take it out of Raft and mark it `removed`; the voters are changed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_restarts_after_a_voter_is_taken_out_and_the_removal_completes() {
    let c = Cluster::new().await;
    let mut leader = c.first().await;
    let mut member = second_voter(&c, leader.store()).await;
    removing_voter(leader.store(), 2).await;
    let (_, membership) = RaftView::of(leader.store());
    membership::apply(
        leader.store(),
        Step::Demote(2),
        membership,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (raft, _) = RaftView::confirmed(leader.store()).await.unwrap();
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([1]), BTreeSet::from([2]))
    );
    leader.stop().await;

    let mut leader = c.start(1, None).await;
    let s = leader.store().clone();
    leading(&s).await;
    let steps = reconcile_until(&s, 2, MemberState::Removed).await;
    assert_eq!(steps, vec![Step::Remove(2), Step::Removed(2)]);
    assert_eq!(RaftView::of(&s).0.voters, BTreeSet::from([1]));
    member.stop().await;
    leader.stop().await;
}

/// The member of `running` that leads now, confirmed by a quorum (within 30 s).
async fn leader_of(running: &BTreeMap<NodeId, Running>) -> NodeId {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        for (id, r) in running {
            if r.store().believes_leader() && r.store().confirm_leader().await.is_ok() {
                return *id;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Spec case 23: the first controller (member 1), leading, is removed (its role taken away: its
/// record `removing`) from three voters. Its first pass hands leadership to the lowest id in reach
/// (member 2); then the controller that made a pass's steps crashes (stops, then starts again from
/// its directory) after every such pass: each pass starts from what the store and Raft say, so
/// whichever member leads next goes on (member 1, leading again, hands over again). The next
/// leaders take member 1 out of the voters, out of Raft, and mark its record `removed`, each
/// change once; the two that remain are the voters and keep writing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_controller_leading_is_removed_through_a_crash_at_each_step() {
    let c = Cluster::new().await;
    let m1 = c.first().await;
    let m2 = voter_of(&c, m1.store(), 2).await;
    let m3 = voter_of(&c, m1.store(), 3).await;
    assert_eq!(RaftView::of(m1.store()).0.voters, BTreeSet::from([1, 2, 3]));
    removing_voter(m1.store(), 1).await;
    let first = membership::reconcile_once(m1.store(), OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(first, vec![Step::HandOver(2)]);
    let mut running = BTreeMap::from([(1, m1), (2, m2), (3, m3)]);
    let mut made = first;
    // A crash right after the hand-over.
    running.get_mut(&1).unwrap().stop().await;
    running.insert(1, c.start(1, None).await);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let leader = loop {
        let l = leader_of(&running).await;
        let s = running[&l].store().clone();
        let m = torngat_members::read(&s).await.unwrap();
        if state(&m, 1) == Some(MemberState::Removed) {
            break l;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "member 1 never removed: {:?}, steps {made:?}",
            state(&m, 1)
        );
        let steps = match membership::reconcile_once(&s, OffsetDateTime::now_utc()).await {
            Ok(steps) => steps,
            Err(e) => {
                eprintln!("pass on {l}: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // Leadership handed over by member 1: only member 1 hands it over.
        for step in &steps {
            if let Step::HandOver(to) = step {
                assert_eq!(l, 1, "{steps:?}");
                assert_ne!(*to, 1);
            }
        }
        if steps.is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        made.extend(steps);
        // A crash of the member that made the steps: it starts again from its directory. Member 1
        // is never started again once it is out of the voters (it can no longer lead).
        let out = !RaftView::of(&s).0.voters.contains(&1);
        running.get_mut(&l).unwrap().stop().await;
        if l != 1 || !out {
            running.insert(l, c.start(l, None).await);
        } else {
            running.remove(&l);
        }
    };
    for once in [Step::Demote(1), Step::Remove(1), Step::Removed(1)] {
        assert_eq!(
            made.iter().filter(|s| **s == once).count(),
            1,
            "{once:?} once: {made:?}"
        );
    }
    let s = running[&leader].store().clone();
    let (raft, _) = RaftView::of(&s);
    assert_eq!(
        (raft.voters, raft.learners),
        (BTreeSet::from([2, 3]), BTreeSet::new())
    );
    // The two that remain write, and both have it.
    let r = put(&s, "after").await;
    for id in [2, 3] {
        applied(running[&id].store(), r).await;
    }
    for (_, mut r) in running {
        r.stop().await;
    }
}

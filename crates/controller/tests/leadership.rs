//! Leader-only work while leadership moves between controllers: three voters on the real peer
//! transport (one store and one listener per member, each on its own loopback address, as
//! `torngatd` wires them), each with the controller's scheduler loop running, while instances are
//! created and leadership is handed from voter to voter. Waits are bounded and on conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rcgen::PublicKeyData;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use tempfile::TempDir;
use time::OffsetDateTime;
use torngat_api::compute::Instance;
use torngat_api::{Name, Scope};
use torngat_controller::{Controller, keys};
use torngat_peer::dial::Dialer;
use torngat_peer::listen::PeerListener;
use torngat_peer::network::PeerNetwork;
use torngat_peer::{Authority, Bootstrap, Kind, Member, Roster, StaticRoster};
use torngat_pki::{Ca, PeerCert};
use torngat_store::{ClusterUid, Key, Node, NodeId, Precondition, Store, StoreError};

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The election timeouts of `leadership_moves_to_the_node_it_is_transferred_to` (crates/store):
/// long, so that a hand-over is not overtaken by the old leader's own fallback on a loaded
/// machine, and no election happens unless a test asks for one.
fn config() -> openraft::Config {
    openraft::Config {
        heartbeat_interval: 300,
        election_timeout_min: 3000,
        election_timeout_max: 6000,
        ..torngat_store::default_config()
    }
}

/// One member: its store on the peer transport, and its listener.
struct Running {
    store: Store,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    _dir: TempDir,
}

/// Three controllers (`m1`, `m2`, `m3`), voters of one store, on `127.0.0.1..3`.
struct Three {
    members: BTreeMap<NodeId, Running>,
}

impl Three {
    async fn form() -> Self {
        let ca = Ca::generate().unwrap();
        let uid = ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap());
        let roster = StaticRoster::new(Vec::new());
        let mut creds = BTreeMap::new();
        let mut sockets = BTreeMap::new();
        for id in 1..=3u64 {
            let node = name(&format!("m{id}"));
            let key = torngat_pki::ca::node_key().unwrap();
            let issued = ca
                .sign_peer(
                    &node,
                    &key.subject_public_key_info(),
                    OffsetDateTime::now_utc(),
                )
                .unwrap();
            let tcp = tokio::net::TcpListener::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, id as u8)),
                0,
            ))
            .await
            .unwrap();
            let member = Member {
                id,
                node: node.clone(),
                address: tcp.local_addr().unwrap(),
                spki_sha256: torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
                kind: Kind::Controller,
                removed: false,
                learns: false,
                removing: false,
            };
            roster.update(|m| m.extend([member]));
            let tls_key = torngat_pki::tls::provider()
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
                .unwrap();
            let chain = vec![
                CertificateDer::from(issued.cert_der),
                CertificateDer::from(ca.cert_der().to_vec()),
            ];
            creds.insert(id, Arc::new(PeerCert::new(chain, tls_key).unwrap()));
            sockets.insert(id, tcp);
        }
        let first = roster
            .members()
            .unwrap()
            .iter()
            .find(|m| m.id == 1)
            .cloned()
            .unwrap();
        let mut members = BTreeMap::new();
        for (id, tcp) in sockets {
            let dir = TempDir::new().unwrap();
            let dialer = Arc::new(Dialer::new(
                id,
                uid,
                ca.cert_der(),
                creds[&id].clone(),
                roster.clone(),
            ));
            let store = Store::open(dir.path(), id, config(), PeerNetwork::new(dialer.clone()))
                .await
                .unwrap();
            // The replica's noted hand-overs, its dialer's, as `torngatd` wires them (#205 205-A).
            let mut authority = Authority::new(store.clone(), uid, roster.clone())
                .with_hand_overs(dialer.hand_overs().clone());
            if id != 1 {
                authority = authority.with_bootstrap(Bootstrap {
                    leader: first.clone(),
                });
            }
            let listener =
                PeerListener::new(Arc::new(authority), ca.cert_der(), creds[&id].clone());
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                listener
                    .serve(tcp, async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            });
            members.insert(
                id,
                Running {
                    store,
                    stop: Some(stop),
                    task: Some(task),
                    _dir: dir,
                },
            );
        }
        let three = Self { members };
        // Member 1 alone, as `torngatd init` makes it; the others added as learners, then made
        // voters in one change conditioned on the membership read.
        let s1 = three.store(1).clone();
        s1.initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        s1.raft()
            .wait(Some(Duration::from_secs(20)))
            .current_leader(1, "leader")
            .await
            .unwrap();
        until("a first write", || async {
            s1.put(key("first"), vec![], Precondition::None)
                .await
                .is_ok()
        })
        .await;
        for id in [2, 3] {
            s1.raft()
                .add_learner(id, Node::default(), true)
                .await
                .unwrap();
        }
        s1.change_voters_if(BTreeSet::from([1, 2, 3]), s1.membership().id)
            .await
            .unwrap();
        assert_eq!(s1.membership().voters, BTreeSet::from([1, 2, 3]));
        three
    }

    fn store(&self, id: NodeId) -> &Store {
        &self.members[&id].store
    }

    /// The member that takes itself for the leader, once there is one (within 20 s).
    async fn leader(&self) -> Store {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(r) = self.members.values().find(|r| r.store.believes_leader()) {
                return r.store.clone();
            }
            assert!(tokio::time::Instant::now() < deadline, "no leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(&mut self) {
        for r in self.members.values_mut() {
            if let Some(s) = r.stop.take() {
                let _ = s.send(());
            }
            if let Some(t) = r.task.take() {
                let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
            }
            let _ = r.store.shutdown().await;
        }
    }
}

fn key(k: &str) -> Key {
    Key::new("compute", ["markers", k]).unwrap()
}

/// Waits (up to 30 s) until `f` holds.
async fn until<F: std::future::Future<Output = bool>>(what: &str, f: impl Fn() -> F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !f().await {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn scope() -> Scope {
    Scope::Project {
        org: name("acme"),
        project: name("web"),
    }
}

fn instance_key(i: usize) -> Key {
    keys::instance(&scope(), &name(&format!("i{i}"))).unwrap()
}

/// Writes `value` under `k` on whichever member leads, as a client does through a leader change:
/// again while it answers "not the leader" or "unavailable"; an earlier try that was committed
/// after all is found by its precondition.
async fn create(three: &Three, k: Key, value: Vec<u8>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let leader = three.leader().await;
        match leader
            .put(k.clone(), value.clone(), Precondition::Absent)
            .await
        {
            Ok(_) | Err(StoreError::PreconditionFailed { .. }) => return,
            Err(e @ (StoreError::NotLeader { .. } | StoreError::Unavailable)) => {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// The Raft id of the leader whose term holds the log entry at `index`, as `store` has it.
async fn proposer(store: &Store, index: u64) -> Option<NodeId> {
    store
        .raft()
        .with_raft_state(move |st| st.log_ids.get(index).map(|l| l.leader_id.node_id))
        .await
        .unwrap()
}

/// Leadership handed from voter to voter while instances are created, with each controller's
/// scheduler running. Controller `k` sees only node `n<k>` live (liveness is each controller's
/// own memory), so the node an instance is placed on names the controller that placed it.
/// Every instance ends placed; it is placed once and its node never changes (two placements by
/// two controllers would give it two nodes); and each placement is a log entry of a term that
/// its controller led, so no placement landed from a controller that had lost its leadership.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_moves_while_instances_are_placed_and_each_is_placed_once() {
    const INSTANCES: usize = 30;
    let mut three = Three::form().await;
    // What every replica applies, from the first instance on: replica 1's watch.
    let mut watch = three.store(1).watch(keys::all_instances().unwrap());
    let platform_key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let mut tasks = Vec::new();
    for id in 1..=3u64 {
        let node = format!("n{id}");
        let uid = uuid::Uuid::now_v7();
        let n = json!({
            "metadata": {"name": node, "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        create(
            &three,
            keys::node(&name(&node)).unwrap(),
            serde_json::to_vec(&n).unwrap(),
        )
        .await;
        let ctl = Controller::new(three.store(id).clone(), platform_key.clone());
        let live = ctl.live.clone();
        tasks.extend([
            tokio::spawn(ctl.run_scheduler(Duration::from_millis(50))),
            tokio::spawn(async move {
                loop {
                    live.touch_at(uid, std::time::Instant::now());
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }),
        ]);
    }

    // Leadership handed on every 400 ms, to each voter in turn, while the instances are made;
    // then until every instance is placed.
    let made = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mover = {
        let stores: Vec<Store> = (1..=3).map(|id| three.store(id).clone()).collect();
        let made = made.clone();
        tokio::spawn(async move {
            let mut moves = 0;
            let mut target = 1;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
            while (!made.load(std::sync::atomic::Ordering::SeqCst) || moves < 6)
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let Some(leader) = stores.iter().find(|s| s.believes_leader()) else {
                    continue;
                };
                target = target % 3 + 1;
                if target == leader.id() {
                    target = target % 3 + 1;
                }
                if leader
                    .transfer_leader(target, Duration::from_secs(10))
                    .await
                    .is_ok()
                {
                    moves += 1;
                }
            }
            moves
        })
    };
    for i in 0..INSTANCES {
        let v = json!({
            "metadata": {"name": format!("i{i}"), "scope": scope(), "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {},
        });
        create(&three, instance_key(i), serde_json::to_vec(&v).unwrap()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    made.store(true, std::sync::atomic::Ordering::SeqCst);
    let moves = mover.await.unwrap();
    assert!(moves >= 6, "leadership moved {moves} times");

    // Every instance placed, as the leader reads it now.
    let placed = || async {
        let leader = three.leader().await;
        let mut all = BTreeMap::new();
        for i in 0..INSTANCES {
            let Ok(Some(v)) = leader.get(&instance_key(i)).await else {
                return None;
            };
            let inst: Instance = serde_json::from_slice(&v.value).unwrap();
            all.insert(i, (inst.status.node?, v.revision));
        }
        Some(all)
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let last = loop {
        if let Some(all) = placed().await {
            break all.values().map(|(_, r)| *r).max().unwrap();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not every instance was placed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for t in &tasks {
        t.abort();
    }

    // Each instance's history as replica 1 applied it.
    let mut history: BTreeMap<Key, Vec<(u64, Option<Name>)>> = BTreeMap::new();
    loop {
        let e = tokio::time::timeout(Duration::from_secs(30), watch.next())
            .await
            .expect("replica 1 applies every change")
            .unwrap();
        let v = e.value.as_ref().expect("no instance is deleted");
        let inst: Instance = serde_json::from_slice(v).unwrap();
        history
            .entry(e.key.clone())
            .or_default()
            .extend([(e.revision, inst.status.node)]);
        if e.revision >= last
            && history.len() == INSTANCES
            && history.values().all(|h| h.iter().any(|(_, n)| n.is_some()))
        {
            break;
        }
    }
    let s1 = three.store(1).clone();
    for (k, h) in &history {
        assert_eq!(h[0].1, None, "{} made unplaced", k.as_str());
        let placements: Vec<&(u64, Option<Name>)> = h
            .windows(2)
            .filter(|w| w[0].1.is_none() && w[1].1.is_some())
            .map(|w| &w[1])
            .collect();
        assert_eq!(placements.len(), 1, "{} placed once: {h:?}", k.as_str());
        let (revision, node) = placements[0];
        let node = node.clone().unwrap();
        assert!(
            h.iter()
                .skip_while(|(_, n)| n.is_none())
                .all(|(_, n)| n.as_ref() == Some(&node)),
            "{} kept its node: {h:?}",
            k.as_str()
        );
        // The controller that placed it (the only one that sees that node live) led the term of
        // the placement's log entry.
        let controller: NodeId = node.as_str()[1..].parse().unwrap();
        assert_eq!(
            proposer(&s1, *revision).await,
            Some(controller),
            "{} placed on {node} at {revision}",
            k.as_str()
        );
    }
    // Leadership did move between the placements: more than one controller placed.
    let placers: BTreeSet<Name> = history
        .values()
        .filter_map(|h| h.iter().find_map(|(_, n)| n.clone()))
        .collect();
    assert!(placers.len() >= 2, "placed by {placers:?} only");
    three.stop().await;
}

/// A controller that is not the leader runs no round of its scheduler: its store is asked for no
/// read and no write (its confirmation reads no key), while the leader's scheduler places. Since
/// #144 S2-4b `run_scheduler` starts three loops, each with its own confirmation: the scheduling
/// round, the scheduler's own loop, and the controller's own loop (`housekeeping::run`); none of
/// them reads or writes here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_runs_no_leader_only_work() {
    let mut three = Three::form().await;
    let leader = three.leader().await;
    let follower = (1..=3)
        .map(|id| three.store(id).clone())
        .find(|s| s.id() != leader.id())
        .unwrap();
    let platform_key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let before = follower.op_counts();
    let ctl = Controller::new(follower.clone(), platform_key);
    let scheduler = tokio::spawn(ctl.run_scheduler(Duration::from_millis(20)));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!follower.believes_leader());
    assert_eq!(follower.op_counts(), before, "no read, no write");
    scheduler.abort();
    three.stop().await;
}

/// #167 PR 7, case 47: a member of the store that does not lead writes no reachability, even with
/// a node it never heard and a lead long enough: its pass is refused at its first read and writes
/// nothing, while the same pass on the leader records the node `offline`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_does_not_lead_writes_no_reachability() {
    use std::time::Instant;
    use torngat_controller::reachability::reachability_once;
    let mut three = Three::form().await;
    let node = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": []},
        "status": {"phase": "active",
                   "reachability": {"state": "online", "since": "2026-12-14T10:00:00Z"}}});
    let k = keys::node(&name("n1")).unwrap();
    create(&three, k.clone(), serde_json::to_vec(&node).unwrap()).await;
    let leader = three.leader().await;
    let follower = (1..=3)
        .map(|id| three.store(id).clone())
        .find(|s| s.id() != leader.id())
        .unwrap();
    let platform_key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let led = Instant::now();
    let at = (led + Duration::from_secs(600), OffsetDateTime::now_utc());
    let before = follower.op_counts().1;
    let ctl = Controller::new(follower.clone(), platform_key.clone());
    let r = reachability_once(ctl.sched(), led, at).await;
    assert!(
        matches!(
            r,
            Err(torngat_controller::ScheduleError::Store(
                StoreError::NotLeader { .. }
            ))
        ),
        "{r:?}"
    );
    assert_eq!(follower.op_counts().1, before, "no write");
    let stored: serde_json::Value =
        serde_json::from_slice(&leader.get(&k).await.unwrap().unwrap().value).unwrap();
    assert_eq!(stored["status"]["reachability"]["state"], "online");
    // The same pass on the leader writes it.
    let ctl = Controller::new(leader.clone(), platform_key);
    assert_eq!(reachability_once(ctl.sched(), led, at).await.unwrap(), 1);
    three.stop().await;
}

/// The hold of the test below: shorter than the time between moves.
const HOLD: Duration = Duration::from_millis(300);

/// #157 PR B2 (owner's decision Q359 a): the test above with the hold after a new lead on
/// (shortened to 300 ms, under the 400 ms between moves): leadership handed from voter to voter
/// while instances are created, with each controller's scheduler running. Controller `k` sees only node `n<k>` live (liveness is each controller's
/// own memory), so the node an instance is placed on names the controller that placed it.
/// Every instance ends placed; it is placed once and its node never changes (two placements by
/// two controllers would give it two nodes); and each placement is a log entry of a term that
/// its controller led, so no placement landed from a controller that had lost its leadership.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_moves_with_the_hold_on_and_each_instance_is_placed_once() {
    const INSTANCES: usize = 30;
    let mut three = Three::form().await;
    // What every replica applies, from the first instance on: replica 1's watch.
    let mut watch = three.store(1).watch(keys::all_instances().unwrap());
    let platform_key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let mut tasks = Vec::new();
    // What each controller's scheduler says, sampled: a new lead waits for its nodes.
    let mut told = Vec::new();
    for id in 1..=3u64 {
        let node = format!("n{id}");
        let uid = uuid::Uuid::now_v7();
        let n = json!({
            "metadata": {"name": node, "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"roles": ["compute"]},
            "status": {"phase": "active", "compute": {"state": "active"}, "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": 1u64 << 40}]}},
        });
        create(
            &three,
            keys::node(&name(&node)).unwrap(),
            serde_json::to_vec(&n).unwrap(),
        )
        .await;
        let ctl = Controller::new(three.store(id).clone(), platform_key.clone())
            .with_placement_hold(HOLD);
        told.push(ctl.scheduler_status());
        let live = ctl.live.clone();
        tasks.extend([
            tokio::spawn(ctl.run_scheduler(Duration::from_millis(50))),
            tokio::spawn(async move {
                loop {
                    live.touch_at(uid, std::time::Instant::now());
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }),
        ]);
    }

    let waited = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    let sampler = {
        let (told, waited) = (told.clone(), waited.clone());
        tokio::spawn(async move {
            loop {
                for (k, t) in told.iter().enumerate() {
                    if t.get().and_then(|s| s.reason).as_deref() == Some("waiting_for_nodes") {
                        waited.lock().unwrap().insert(k);
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };

    // Leadership handed on every 400 ms, to each voter in turn, while the instances are made;
    // then until every instance is placed.
    let made = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mover = {
        let stores: Vec<Store> = (1..=3).map(|id| three.store(id).clone()).collect();
        let made = made.clone();
        tokio::spawn(async move {
            let mut moves = 0;
            let mut target = 1;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
            while (!made.load(std::sync::atomic::Ordering::SeqCst) || moves < 6)
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let Some(leader) = stores.iter().find(|s| s.believes_leader()) else {
                    continue;
                };
                target = target % 3 + 1;
                if target == leader.id() {
                    target = target % 3 + 1;
                }
                if leader
                    .transfer_leader(target, Duration::from_secs(10))
                    .await
                    .is_ok()
                {
                    moves += 1;
                }
            }
            moves
        })
    };
    for i in 0..INSTANCES {
        let v = json!({
            "metadata": {"name": format!("i{i}"), "scope": scope(), "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {},
        });
        create(&three, instance_key(i), serde_json::to_vec(&v).unwrap()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    made.store(true, std::sync::atomic::Ordering::SeqCst);
    let moves = mover.await.unwrap();
    assert!(moves >= 6, "leadership moved {moves} times");

    // Every instance placed, as the leader reads it now.
    let placed = || async {
        let leader = three.leader().await;
        let mut all = BTreeMap::new();
        for i in 0..INSTANCES {
            let Ok(Some(v)) = leader.get(&instance_key(i)).await else {
                return None;
            };
            let inst: Instance = serde_json::from_slice(&v.value).unwrap();
            all.insert(i, (inst.status.node?, v.revision));
        }
        Some(all)
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let last = loop {
        if let Some(all) = placed().await {
            break all.values().map(|(_, r)| *r).max().unwrap();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not every instance was placed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for t in &tasks {
        t.abort();
    }
    sampler.abort();
    let waited = waited.lock().unwrap().len();
    assert!(waited >= 2, "{waited} controllers held after a new lead");

    // Each instance's history as replica 1 applied it.
    let mut history: BTreeMap<Key, Vec<(u64, Option<Name>)>> = BTreeMap::new();
    loop {
        let e = tokio::time::timeout(Duration::from_secs(30), watch.next())
            .await
            .expect("replica 1 applies every change")
            .unwrap();
        let v = e.value.as_ref().expect("no instance is deleted");
        let inst: Instance = serde_json::from_slice(v).unwrap();
        history
            .entry(e.key.clone())
            .or_default()
            .extend([(e.revision, inst.status.node)]);
        if e.revision >= last
            && history.len() == INSTANCES
            && history.values().all(|h| h.iter().any(|(_, n)| n.is_some()))
        {
            break;
        }
    }
    let s1 = three.store(1).clone();
    for (k, h) in &history {
        assert_eq!(h[0].1, None, "{} made unplaced", k.as_str());
        let placements: Vec<&(u64, Option<Name>)> = h
            .windows(2)
            .filter(|w| w[0].1.is_none() && w[1].1.is_some())
            .map(|w| &w[1])
            .collect();
        assert_eq!(placements.len(), 1, "{} placed once: {h:?}", k.as_str());
        let (revision, node) = placements[0];
        let node = node.clone().unwrap();
        assert!(
            h.iter()
                .skip_while(|(_, n)| n.is_none())
                .all(|(_, n)| n.as_ref() == Some(&node)),
            "{} kept its node: {h:?}",
            k.as_str()
        );
        // The controller that placed it (the only one that sees that node live) led the term of
        // the placement's log entry.
        let controller: NodeId = node.as_str()[1..].parse().unwrap();
        assert_eq!(
            proposer(&s1, *revision).await,
            Some(controller),
            "{} placed on {node} at {revision}",
            k.as_str()
        );
    }
    // Leadership did move between the placements: more than one controller placed.
    let placers: BTreeSet<Name> = history
        .values()
        .filter_map(|h| h.iter().find_map(|(_, n)| n.clone()))
        .collect();
    assert!(placers.len() >= 2, "placed by {placers:?} only");
    three.stop().await;
}

/// #144 S2-4a (owner's decision Q459 a): the scheduling caller's question is read behind the
/// leader's confirmation, as `is_destroyed` reads today: asked of a member that does not lead, it
/// answers `NotLeader` and nothing; asked of the leader, the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_question_reads_behind_a_confirmation() {
    use torngat_controller::volume_keys::VolumeKeyQuestions;
    let mut three = Three::form().await;
    let leader = three.leader().await;
    let follower = (1..=3)
        .map(|id| three.store(id).clone())
        .find(|s| s.id() != leader.id())
        .unwrap();
    let asking = |s: &Store| {
        torngat_seam::Seam::scheduling(s.clone())
            .with_scheduling_questions(Arc::new(VolumeKeyQuestions::new(s.clone())))
    };
    let uid = uuid::Uuid::new_v4();
    let r = asking(&follower).volume_key_destroyed(uid).await;
    assert!(matches!(r, Err(StoreError::NotLeader { .. })), "{r:?}");
    assert!(!asking(&leader).volume_key_destroyed(uid).await.unwrap());
    three.stop().await;
}

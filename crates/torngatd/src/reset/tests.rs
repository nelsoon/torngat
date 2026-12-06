#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{
    MemberAction, MemberInstruction, MemberKind, MemberLeader, MemberState, NodePhase,
};
use torngat_controller::membership;
use torngat_members::NewMember;
use torngat_peer::Wired;
use torngat_pki::{Ca, KeyStorage, NodeIdentity};
use torngat_store::{ClusterUid, Key, Node, NodeId, Precondition, Store, StoreError};

use super::*;
use crate::NodeConfig;
use crate::member::{Ctx, Issuer, MemberConfig};

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn uid(b: u8) -> ClusterUid {
    ClusterUid::from_bytes([b; 16])
}

fn node(member: Option<MemberConfig>, role: Role) -> NodeConfig {
    NodeConfig {
        role,
        name: name("s2"),
        controller: Some("192.0.2.1:7443".into()),
        key: crate::node_key::KeyConfig::File,
        member,
    }
}

fn section(id: NodeId, kind: MemberKind) -> MemberConfig {
    MemberConfig {
        version: member::VERSION,
        id,
        cluster: uid(1).to_string(),
        kind,
        address: Some("192.0.2.2:7445".parse().unwrap()),
        bootstrap: None,
    }
}

/// Every file under `dir`, with its content, but `node.json`.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.extend([p]);
            } else if p != dir.join("node.json") {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// A node's state directory as a standby controller has it: `node.json` with `cfg`, its identity
/// and key, an instance's runtime state, a storage pool's files, and its store and member
/// directories.
fn standby_state(dir: &Path, cfg: &NodeConfig) {
    member::write_section(dir, cfg, cfg.member.clone()).unwrap();
    for (f, content) in [
        ("identity/node.key", "key"),
        ("identity/node.pem", "certificate"),
        ("identity/ca.pem", "ca"),
        ("instances/i1/state.json", "{}"),
        ("pools/data/v1.img", "volume"),
        ("store/cluster", "torngat-cluster 1 x\n"),
        ("store/sm/data", "rows"),
        ("member/peer.pem", "peer"),
    ] {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
}

/// A reset removes the member section of `node.json` and the store and member directories, and
/// nothing else: the node's identity and key, its instances' state and its storage are kept byte
/// for byte, and `node.json` keeps everything but its member section.
#[test]
fn a_reset_removes_the_section_and_the_member_directories_only() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    let before = files(d);
    let r = reset(d).unwrap();
    assert_eq!(
        r.section,
        Some((2, uid(1).to_string(), MemberKind::NonVoting))
    );
    assert_eq!(r.wiped, member::member_dirs(d).to_vec());
    let after = crate::node_config(d).unwrap();
    assert_eq!(
        serde_json::to_value(&after).unwrap(),
        serde_json::to_value(node(None, Role::Agent)).unwrap()
    );
    let kept: BTreeMap<_, _> = before
        .into_iter()
        .filter(|(p, _)| !member::member_dirs(d).iter().any(|m| p.starts_with(m)))
        .collect();
    assert!(files(d) == kept, "every other file kept byte for byte");
    assert!(!d.join("store").exists() && !d.join("member").exists());
    // Done: nothing is left to reset.
    let e = reset(d).unwrap_err().to_string();
    assert!(e.contains("nothing to reset"), "{e}");
}

/// What a crash between a leave's two steps leaves (directories without a section) is reset; a
/// node with neither is refused, saying there is nothing to reset, with nothing changed.
#[test]
fn a_reset_clears_leftovers_and_refuses_when_there_is_nothing() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(None, Role::Agent);
    member::write_section(d, &cfg, None).unwrap();
    std::fs::create_dir_all(d.join("store")).unwrap();
    let r = reset(d).unwrap();
    assert_eq!((r.section, r.wiped), (None, vec![d.join("store")]));
    let json = std::fs::read(d.join("node.json")).unwrap();
    let e = reset(d).unwrap_err().to_string();
    assert!(e.contains("nothing to reset"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
}

/// A controller is never reset: a controller node (its store is the cluster's), and a member
/// section of a controller on any node. Nothing is changed.
#[test]
fn a_reset_is_refused_on_a_controller() {
    for cfg in [
        node(Some(section(1, MemberKind::Controller)), Role::Controller),
        node(Some(section(1, MemberKind::Controller)), Role::Agent),
    ] {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        standby_state(d, &cfg);
        let (json, before) = (std::fs::read(d.join("node.json")).unwrap(), files(d));
        let e = reset(d).unwrap_err().to_string();
        assert!(e.contains("is a controller"), "{e}");
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
        assert!(files(d) == before, "nothing changed");
    }
}

/// While `torngatd` runs on the state directory (it holds it), or while a store holds the store
/// directory open, a reset is refused and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_is_refused_while_torngatd_runs_or_the_store_is_open() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    std::fs::remove_dir_all(d.join("store")).unwrap();
    let store = Store::open(
        member::store_dir(d),
        2,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    let json = std::fs::read(d.join("node.json")).unwrap();
    let e = reset(d).unwrap_err().to_string();
    assert!(e.contains("is torngatd running"), "{e}");
    // The open store writes its own files: the section and both directories are still there.
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(member::member_dirs(d).iter().all(|m| m.exists()));
    store.shutdown().await.unwrap();
    let before = files(d);
    let running = crate::hold_state(d).unwrap();
    let e = reset(d).unwrap_err().to_string();
    assert!(e.contains("torngatd is running"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(files(d) == before, "nothing changed");
    drop(running);
    reset(d).unwrap();
}

// ---------- on sockets: a leader and a standby on the real peer transport ----------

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

/// A member's key: as `torngatd` holds it, and the SHA-256 of its public key.
fn node_key(ca: &Ca, node: &Name) -> (torngat_agent::NodeKey, String) {
    let key = torngat_pki::ca::node_key().unwrap();
    let key = torngat_agent::NodeKey::File(key.serialize_pem().into_bytes());
    let issued = ca
        .sign_peer(node, &key.spki().unwrap(), OffsetDateTime::now_utc())
        .unwrap();
    (key, torngat_pki::spki_sha256(&issued.cert_der).unwrap())
}

/// A controller, member 1 of cluster `uid`, on its store in its own directory with its listener
/// at `addr`, and the reconciler's loop running on it as `torngatd run` runs it.
struct Leader {
    node: Name,
    spki: String,
    addr: SocketAddr,
    wired: Arc<Wired>,
    _dir: tempfile::TempDir,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Leader {
    fn store(&self) -> &Store {
        &self.wired.store
    }

    /// Opens member 1 of `uid` at `addr`, with a log compacted at each snapshot, for `key`.
    async fn open(
        ca: &Arc<Ca>,
        uid: ClusterUid,
        addr: SocketAddr,
        (key, spki): &(torngat_agent::NodeKey, String),
    ) -> Self {
        let node = name("c1");
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        uid.create(&store_dir).unwrap();
        let issuer = Issuer::Ca(ca.clone(), node.clone());
        let (cert, _) = member::peer_cert(&issuer, key).await.unwrap();
        let mut config = torngat_store::default_config();
        config.max_in_snapshot_log_to_keep = 0;
        let wired = Arc::new(
            Wired::open(&store_dir, 1, uid, ca.cert_der(), cert, config)
                .await
                .unwrap(),
        );
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        let listener = wired.listener(None);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            let _ = listener
                .serve(tcp, async {
                    let _ = stopped.await;
                })
                .await;
        });
        Self {
            node,
            spki: spki.clone(),
            addr,
            wired,
            _dir: dir,
            stop: Some(stop),
            tasks: vec![serve],
        }
    }

    /// Initializes it as the only voter, leading, with its member record, as `init` does.
    async fn init(&self) {
        let s = self.store();
        s.initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        leading(s).await;
        let first = NewMember {
            node: self.node.clone(),
            kind: MemberKind::Controller,
            address: Some(self.addr),
            spki_sha256: self.spki.clone(),
        };
        torngat_members::init_first(s, first, OffsetDateTime::now_utc())
            .await
            .unwrap();
    }

    /// Runs the reconciler's loop on it, as `torngatd run` does (a pass every 100 ms).
    fn reconcile(&mut self) {
        let store = self.store().clone();
        self.tasks.extend([tokio::spawn(membership::run(
            store,
            Duration::from_millis(100),
        ))]);
    }

    /// Takes a snapshot and drops the log it covers: a member that joins now gets the snapshot.
    async fn compact(&self) -> u64 {
        let s = self.store();
        let (log, _, _) = s.progress();
        s.raft().trigger().snapshot().await.unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(20)))
            .metrics(|m| m.snapshot.map(|l| l.index) >= Some(log), "snapshot")
            .await
            .unwrap();
        s.raft().trigger().purge_log(log).await.unwrap();
        log
    }

    /// The instruction its standby `id` at `addr` is told: join this cluster, this leader named.
    fn join(&self, id: NodeId, uid: ClusterUid, addr: SocketAddr) -> MemberInstruction {
        MemberInstruction {
            id,
            cluster_uid: uid.to_string(),
            kind: MemberKind::NonVoting,
            action: MemberAction::Join,
            address: Some(addr),
            leader: Some(MemberLeader {
                id: 1,
                node: self.node.clone(),
                address: self.addr,
                spki_sha256: self.spki.clone(),
            }),
        }
    }

    /// Whether it still leads and writes (its Raft did not stop on a fault).
    async fn running(&self) -> bool {
        put(self.store(), "still").await > 0 && self.store().group().leader == Some(1)
    }

    async fn stop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let _ = self.store().shutdown().await;
    }
}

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
    let key = Key::new("compute", ["members", k]).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match store
            .put(key.clone(), k.as_bytes().to_vec(), Precondition::None)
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

/// Waits (up to 30 s) until `store` has applied `index`.
async fn applied(store: &Store, index: u64) {
    store
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

/// Waits (up to 30 s) until member `id`'s record is `want` on `leader`.
async fn record_state(leader: &Store, id: NodeId, want: MemberState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let m = torngat_members::read(leader).await.unwrap();
        let state = m.records().find(|(i, _)| *i == id).map(|(_, r)| r.state);
        if state == Some(want) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "member {id} never reached {want:?}: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The standby `s2`'s node as the API makes it on `leader`: active, enrolled with `spki`; and its
/// record (`adding`) at `addr`. Its id.
async fn standby_record(leader: &Store, spki: &str, addr: SocketAddr) -> NodeId {
    let node = name("s2");
    torngat_controller::create_first_node(leader, &node, BTreeSet::new())
        .await
        .unwrap();
    let k = torngat_controller::keys::node(&node).unwrap();
    let v = leader.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.phase = NodePhase::Active;
    leader
        .put(
            k,
            serde_json::to_vec(&n).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
    torngat_controller::identity::enroll(leader, &node, &identity(spki))
        .await
        .unwrap();
    let new = NewMember {
        node,
        kind: MemberKind::NonVoting,
        address: Some(addr),
        spki_sha256: spki.into(),
    };
    torngat_members::create(leader, &new, OffsetDateTime::now_utc())
        .await
        .unwrap()
}

fn identity(spki: &str) -> NodeIdentity {
    let now = OffsetDateTime::now_utc();
    NodeIdentity {
        spki_sha256: spki.into(),
        key_storage: KeyStorage::File,
        issue_time: now,
        not_after: now + time::Duration::days(365),
        ek_sha256: None,
        renewal_token: None,
    }
}

/// The standby `s2` in `data`: its `node.json` as `node.json` is on disk now, `key`, and its peer
/// certificates from `ca` (in place of the controller).
fn ctx(data: &Path, ca: &Arc<Ca>, key: &torngat_agent::NodeKey) -> Ctx {
    let cfg = crate::node_config(data).unwrap();
    let (ca2, node) = (ca.clone(), cfg.name.clone());
    Ctx {
        data: data.to_path_buf(),
        cfg,
        key: key.clone(),
        ca_der: ca.cert_der().to_vec(),
        issuer: Box::new(move |_| Issuer::Ca(ca2.clone(), node.clone())),
        failed_starts: Arc::default(),
        ignored_addresses: std::sync::Mutex::default(),
        ignored_joins: std::sync::Mutex::default(),
    }
}

/// The standby joins as `i` (what `torngatd` does on that instruction: its certificate, an empty
/// store with the cluster uid, its section), then starts its copy as `torngatd run` does.
async fn join_and_start(
    data: &Path,
    ca: &Arc<Ca>,
    key: &torngat_agent::NodeKey,
    i: &MemberInstruction,
) -> member::Standby {
    member::join(&ctx(data, ca, key), i).await.unwrap();
    let c = ctx(data, ca, key);
    let m = c.cfg.member.clone().unwrap();
    assert_eq!(m.id, i.id);
    member::Standby::start(&c, &m).await.unwrap()
}

/// A standby with data is stopped and reset (the subcommand's own function), starts again as a
/// plain node, is told to join under the same Raft id (its record unchanged), takes a fresh copy
/// (a snapshot: the leader's log was compacted) and follows. The leader lets that learner's log
/// revert (the reconciler), so it neither stops (a debug build's assertion) nor waits for a
/// matching point it will never find: its Raft runs throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_standby_joins_again_under_its_id_takes_a_snapshot_and_follows() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let (leader_at, standby_at) = (address(ip(1)).await, address(ip(2)).await);
    let mut leader = Leader::open(&ca, cluster, leader_at, &node_key(&ca, &name("c1"))).await;
    leader.init().await;
    let (key, spki) = node_key(&ca, &name("s2"));
    let id = standby_record(leader.store(), &spki, standby_at).await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(None, Role::Agent);
    member::write_section(d, &cfg, None).unwrap();
    let join = leader.join(id, cluster, standby_at);

    // A standby with data.
    let standby = join_and_start(d, &ca, &key, &join).await;
    record_state(leader.store(), id, MemberState::Ready).await;
    let mut last = 0;
    for i in 0..20 {
        last = put(leader.store(), &format!("k{i}")).await;
    }
    applied(&standby.wired.store, last).await;

    // Stopped and reset: a plain node, its copy gone.
    standby.stop().await.unwrap();
    let r = reset(d).unwrap();
    assert_eq!(r.section.map(|(i, _, _)| i), Some(id));
    assert!(crate::node_config(d).unwrap().member.is_none());
    assert!(!member::store_dir(d).exists());

    // Meanwhile the cluster goes on, and compacts its log.
    for i in 20..40 {
        last = put(leader.store(), &format!("k{i}")).await;
    }
    let compacted = leader.compact().await;

    // Told to join again (same id, record unchanged): it takes a snapshot, then follows.
    let standby = join_and_start(d, &ca, &key, &join).await;
    applied(&standby.wired.store, last).await;
    let (_, _, snapshot) = standby.wired.store.progress();
    assert!(
        snapshot >= compacted,
        "a snapshot: {snapshot} < {compacted}"
    );
    assert!(
        torngat_peer::knows_voters(&standby.wired.store)
            .await
            .unwrap()
    );
    let after = put(leader.store(), "after").await;
    applied(&standby.wired.store, after).await;
    let m = torngat_members::read(leader.store()).await.unwrap();
    let (got, _, rec) = m.current(&name("s2")).unwrap().unwrap();
    assert_eq!((got, rec.state), (id, MemberState::Ready));
    assert!(leader.running().await, "the leader's Raft did not stop");
    standby.stop().await.unwrap();
    leader.stop().await;
}

/// After a restore, a standby of the backup is a member of the restored cluster under a new id
/// (its old record removed). Reset, it joins under that new id, takes a snapshot of the restored
/// store and follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restore_a_reset_standby_joins_under_its_new_id_and_follows() {
    let ca = Arc::new(Ca::generate().unwrap());
    let (old_uid, new_uid) = (uid(7), uid(8));
    let standby_at = address(ip(2)).await;
    let mut old = Leader::open(
        &ca,
        old_uid,
        address(ip(1)).await,
        &node_key(&ca, &name("c1")),
    )
    .await;
    old.init().await;
    let (key, spki) = node_key(&ca, &name("s2"));
    let old_id = standby_record(old.store(), &spki, standby_at).await;
    old.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    member::write_section(d, &node(None, Role::Agent), None).unwrap();
    let standby = join_and_start(d, &ca, &key, &old.join(old_id, old_uid, standby_at)).await;
    record_state(old.store(), old_id, MemberState::Ready).await;
    let written = put(old.store(), "backup").await;
    applied(&standby.wired.store, written).await;
    let backup: Vec<_> = old
        .store()
        .export()
        .await
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect();
    // The old controller is off for good.
    old.stop().await;

    // Restored on another machine (a new key, a new address), as `torngatd restore` fills it.
    let new_at = address(ip(3)).await;
    let new_key = node_key(&ca, &name("c1"));
    let mut restored = Leader::open(&ca, new_uid, new_at, &new_key).await;
    let s = restored.store().clone();
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    // As `restore` opens it: leading, nothing written yet.
    s.raft()
        .wait(Some(Duration::from_secs(20)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    let filled = crate::backup::fill(&s, backup, &name("c1"), &identity(&new_key.1), Some(new_at))
        .await
        .unwrap();
    let new_id = old_id + 1;
    assert_eq!(
        filled.standbys,
        vec![torngat_members::RestoredStandby {
            node: name("s2"),
            old: old_id,
            new: Some(new_id),
        }]
    );
    restored.reconcile();
    let mut last = 0;
    for i in 0..20 {
        last = put(&s, &format!("r{i}")).await;
    }
    let compacted = restored.compact().await;

    // The standby still holds the old cluster's copy: reset, then told to join the restored
    // cluster under its new id.
    standby.stop().await.unwrap();
    reset(d).unwrap();
    let standby = join_and_start(d, &ca, &key, &restored.join(new_id, new_uid, standby_at)).await;
    record_state(&s, new_id, MemberState::Ready).await;
    applied(&standby.wired.store, last).await;
    let (_, _, snapshot) = standby.wired.store.progress();
    assert!(
        snapshot >= compacted,
        "a snapshot: {snapshot} < {compacted}"
    );
    let after = put(&s, "after").await;
    applied(&standby.wired.store, after).await;
    let read = torngat_peer::read::ReadIndexClient::new(
        standby.wired.dialer.clone(),
        standby.wired.store.clone(),
    )
    .read(tokio::time::Instant::now() + Duration::from_secs(5))
    .await
    .unwrap();
    let backup_key = Key::new("compute", ["members", "backup"]).unwrap();
    assert!(
        read.get(&backup_key).unwrap().is_some(),
        "the backup's data"
    );
    let m = torngat_members::read(&s).await.unwrap();
    let old_state = m
        .records()
        .find(|(i, _)| *i == old_id)
        .map(|(_, r)| r.state);
    assert_eq!(old_state, Some(MemberState::Removed));
    assert!(restored.running().await);
    standby.stop().await.unwrap();
    restored.stop().await;
}

//! Nodes follow the leader (spec PR 7a, edge cases of 4.6): three controllers, voters of one
//! store on the in-process Raft network, each serving the control protocol on its own loopback
//! address at the same port, behind a gate the test opens, freezes (a controller that stops
//! answering, its connections held) or closes (a controller that is gone). Real agents follow
//! them. Waits are bounded and on conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_api::node::{ControllerList, MemberKind, MemberState};
use torngat_controller::leader::{Leader, Records};
use torngat_controller::{CertSlot, Controller, Stop, TlsConfig, keys};
use torngat_pki::Ca;
use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER};
use torngat_store::testnet::TestNet;
use torngat_store::{Node, NodeId, Precondition, Store};
use uuid::Uuid;

use common::n;

fn ip(id: NodeId) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, id as u8))
}

/// The peer address member `id`'s record holds.
fn peer(id: NodeId) -> SocketAddr {
    SocketAddr::new(ip(id), 7445)
}

/// What a gate does with the connections to its controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Open,
    /// Holds every connection and passes nothing: a controller that lost power, as its peers
    /// see it until TCP gives up.
    Frozen,
    /// Closes every connection and refuses new ones: a controller that is gone.
    Closed,
}

/// A TCP relay in front of a controller's control endpoint.
#[derive(Clone)]
struct Gate {
    mode: Arc<watch::Sender<Mode>>,
    to: Arc<watch::Sender<SocketAddr>>,
    /// Bumped to close the connections it relays now, new ones still taken.
    cuts: Arc<watch::Sender<u64>>,
    /// Connections it was asked for (each a dial of a node), whatever its mode.
    accepted: Arc<std::sync::atomic::AtomicU64>,
}

impl Gate {
    async fn start(front: tokio::net::TcpListener, to: SocketAddr) -> Self {
        let gate = Self {
            mode: Arc::new(watch::channel(Mode::Open).0),
            to: Arc::new(watch::channel(to).0),
            cuts: Arc::new(watch::channel(0).0),
            accepted: Arc::default(),
        };
        let g = gate.clone();
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = front.accept().await else {
                    return;
                };
                g.accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if *g.mode.borrow() == Mode::Closed {
                    continue;
                }
                let to = *g.to.borrow();
                let Ok(server) = tokio::net::TcpStream::connect(to).await else {
                    continue;
                };
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                tokio::spawn(pump(cr, sw, g.mode.subscribe(), g.cuts.subscribe()));
                tokio::spawn(pump(sr, cw, g.mode.subscribe(), g.cuts.subscribe()));
            }
        });
        gate
    }

    fn set(&self, mode: Mode) {
        self.mode.send_replace(mode);
    }

    /// Closes the connections it relays now (a connection lost); new ones are taken.
    fn cut(&self) {
        self.cuts.send_modify(|n| *n += 1);
    }

    /// How many connections it was asked for.
    fn accepted(&self) -> u64 {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Relays to `to` from now on (connections already made stay where they are).
    fn retarget(&self, to: SocketAddr) {
        self.to.send_replace(to);
    }
}

/// Copies `from` to `to` while the gate is open; holds the bytes while it is frozen; drops both
/// ends once it is closed.
async fn pump(
    from: tokio::net::tcp::OwnedReadHalf,
    to: tokio::net::tcp::OwnedWriteHalf,
    mut mode: watch::Receiver<Mode>,
    mut cut: watch::Receiver<u64>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            r = from.readable() => if r.is_err() { return },
            _ = mode.wait_for(|m| *m == Mode::Closed) => return,
            _ = cut.changed() => return,
        }
        let got = match from.try_read(&mut buf) {
            Ok(0) => return,
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        };
        // Frozen: hold what came until the gate opens or closes.
        match mode.wait_for(|m| *m != Mode::Frozen).await.map(|m| *m) {
            Ok(Mode::Open) => {}
            _ => return,
        }
        let mut sent = 0;
        while sent < got {
            if to.writable().await.is_err() {
                return;
            }
            match to.try_write(&buf[sent..got]) {
                Ok(k) => sent += k,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
    }
}

/// One controller: its store replica, its controller, its gate.
struct Member {
    store: Store,
    ctl: Controller,
    gate: Gate,
    /// Its control service and scheduler.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _dir: TempDir,
}

/// Three controllers `m1..m3` (Raft ids 1..3), all voters, at `127.0.0.<id>:port`.
struct Three {
    net: TestNet,
    ca: Arc<Ca>,
    tls: TlsConfig,
    platform: Arc<torngat_keys::PlatformKey>,
    port: u16,
    members: BTreeMap<NodeId, Member>,
}

/// Binds `127.0.0.1..3` at one port, free on all three.
async fn fronts() -> (u16, BTreeMap<NodeId, tokio::net::TcpListener>) {
    'again: loop {
        let first = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
            .await
            .unwrap();
        let port = first.local_addr().unwrap().port();
        let mut all = BTreeMap::from([(1, first)]);
        for id in [2, 3] {
            match tokio::net::TcpListener::bind(SocketAddr::new(ip(id), port)).await {
                Ok(l) => {
                    all.insert(id, l);
                }
                Err(_) => continue 'again,
            }
        }
        return (port, all);
    }
}

/// Where member `id`'s leader is found: its name and peer address, as the peer roster gives them.
fn records() -> Records {
    Arc::new(|id| Some((n(&format!("m{id}")), peer(id))))
}

async fn until<F: Future<Output = bool>>(what: &str, within: Duration, f: impl Fn() -> F) {
    let deadline = Instant::now() + within;
    while !f().await {
        assert!(Instant::now() < deadline, "{what}: not within {within:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn scope() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

impl Three {
    async fn form() -> Self {
        let net = TestNet::default();
        let ca = Arc::new(Ca::generate().unwrap());
        let c = ca.issue_controller().unwrap();
        let cert = Arc::new(
            CertSlot::from_pem(c.chain_pem.as_bytes(), c.key_pem.unwrap().as_bytes()).unwrap(),
        );
        let tls = TlsConfig {
            cert,
            client_ca_pem: ca.cert_pem().as_bytes().to_vec(),
        };
        let platform = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        let (port, fronts) = fronts().await;
        let mut stores = BTreeMap::new();
        for id in 1..=3 {
            let dir = TempDir::new().unwrap();
            let store = Store::open(
                dir.path(),
                id,
                torngat_store::default_config(),
                net.factory(id),
            )
            .await
            .unwrap();
            net.register(id, store.raft().clone());
            stores.insert(id, (store, dir));
        }
        stores[&1]
            .0
            .initialize((1..=3).map(|id| (id, Node::default())).collect())
            .await
            .unwrap();
        let mut three = Self {
            net,
            ca,
            tls,
            platform,
            port,
            members: BTreeMap::new(),
        };
        for ((id, (store, dir)), front) in stores.into_iter().zip(fronts.into_values()) {
            let (ctl, back, tasks) = three.serve(id, &store).await;
            let gate = Gate::start(front, back).await;
            three.members.insert(
                id,
                Member {
                    store,
                    ctl,
                    gate,
                    tasks,
                    _dir: dir,
                },
            );
        }
        // At the leader, again while leadership moves (a loaded machine may elect twice).
        three
            .write(
                &torngat_controller::keys::tpm_policy().unwrap(),
                serde_json::to_vec(&torngat_pki::TpmPolicy { required: false }).unwrap(),
            )
            .await;
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Err(e) =
            torngat_controller::sync_history::ensure_history(&three.leader().await).await
        {
            assert!(Instant::now() < deadline, "no history: {e}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for id in 1..=3 {
            three.write(&member_key(id), member_record(id)).await;
        }
        three
    }

    /// A controller for `store`, served on `127.0.0.<id>:0`, and its endpoint.
    async fn serve(
        &self,
        id: NodeId,
        store: &Store,
    ) -> (Controller, SocketAddr, Vec<tokio::task::JoinHandle<()>>) {
        let leader = Leader::new(store.clone(), records()).with_ports(self.port, 8443);
        let ctl = Controller::new(store.clone(), self.platform.clone()).with_leader(leader);
        let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), 0))
            .await
            .unwrap();
        let back = l.local_addr().unwrap();
        let scheduler = tokio::spawn(ctl.clone().run_scheduler(Duration::from_millis(100)));
        let c = ctl.clone();
        let tls = self.tls.clone();
        let serve = tokio::spawn(async move {
            let _ = torngat_controller::serve(c, l, tls, Stop::never()).await;
        });
        (ctl, back, vec![scheduler, serve])
    }

    /// Stops every member's scheduler (its passes write, which a quiet cluster does not).
    fn stop_schedulers(&self) {
        for m in self.members.values() {
            m.tasks[0].abort();
        }
    }

    /// Restarts member `id`'s controller on the same store: its node index is built again, as of
    /// now; its gate relays to the new one.
    async fn restart(&mut self, id: NodeId) {
        let store = self.member(id).store.clone();
        let (ctl, back, tasks) = self.serve(id, &store).await;
        let m = self.members.get_mut(&id).unwrap();
        for t in m.tasks.drain(..) {
            t.abort();
        }
        m.gate.retarget(back);
        m.ctl = ctl;
        m.tasks = tasks;
    }

    fn member(&self, id: NodeId) -> &Member {
        &self.members[&id]
    }

    /// The control endpoint of member `id`, as nodes dial it.
    fn front(&self, id: NodeId) -> SocketAddr {
        SocketAddr::new(ip(id), self.port)
    }

    /// The id of the member that takes itself for the leader, once there is one (within 20 s),
    /// among those not in `but`.
    async fn leader_id_but(&self, but: &[NodeId]) -> NodeId {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some((id, _)) = self
                .members
                .iter()
                .find(|(id, m)| !but.contains(id) && m.store.believes_leader())
            {
                return *id;
            }
            assert!(Instant::now() < deadline, "no leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn leader(&self) -> Store {
        let id = self.leader_id_but(&[]).await;
        self.member(id).store.clone()
    }

    /// Writes at the leader, again while leadership moves.
    async fn write(&self, key: &torngat_store::Key, value: Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let leader = self.leader().await;
            match leader
                .put(key.clone(), value.clone(), Precondition::None)
                .await
            {
                Ok(_) => return,
                Err(e) => {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Cuts member `id` from the others (its Raft messages dropped both ways) and does `mode` at
    /// its gate.
    fn cut(&self, id: NodeId, mode: Mode) {
        self.net.isolate(id);
        self.member(id).gate.set(mode);
    }

    /// An enrolled, active compute node `name`: its agent's configuration, dialing member
    /// `first` and keeping its list and fence in `dir`.
    async fn node(&self, name: &str, first: NodeId, dir: &std::path::Path) -> AgentConfig {
        let issued = self.ca.issue_node(&n(name)).unwrap();
        let identity = issued.identity(torngat_pki::KeyStorage::File).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let leader = self.leader().await;
            match torngat_controller::identity::enroll(&leader, &n(name), &identity).await {
                Ok(_) => break,
                Err(e) => {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let o = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform,
                         "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
        self.write(
            &keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
        AgentConfig {
            controller_url: format!("https://{}", self.front(first)),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: self.ca.cert_pem().as_bytes().to_vec(),
            cert_pem: issued.chain_pem.into_bytes(),
            key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy {
                first: Duration::from_millis(100),
                max: Duration::from_secs(1),
                healthy: Duration::from_secs(2),
            },
            member: None,
            follow: Some(torngat_agent::controllers::Follow {
                node: name.into(),
                dir: dir.to_path_buf(),
                own: None,
                loopback: true,
            }),
        }
    }

    /// The member whose controller holds `node`'s stream, if one does.
    fn serving(&self, node: &str) -> Option<NodeId> {
        self.members
            .iter()
            .find(|(_, m)| m.ctl.links.stream_of(&n(node)).is_some())
            .map(|(id, _)| *id)
    }

    /// Waits until the leader among `but`'s complement holds `node`'s stream; that leader.
    async fn served_by_leader(&self, node: &str, but: &[NodeId], within: Duration) -> NodeId {
        let deadline = Instant::now() + within;
        loop {
            let leader = self.leader_id_but(but).await;
            if self.member(leader).ctl.links.stream_of(&n(node)).is_some() {
                return leader;
            }
            assert!(
                Instant::now() < deadline,
                "{node} not served by the leader m{leader} within {within:?} (served by {:?})",
                self.serving(node)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Puts a running-to-be instance `name` on `node`.
    async fn instance(&self, name: &str, node: &str) -> Uuid {
        let uid = Uuid::now_v7();
        let o = json!({
            "metadata": {"name": name, "scope": scope(), "uid": uid, "generation": 2},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": node, "phase": "scheduled"},
        });
        self.write(
            &keys::instance(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
        uid
    }
}

fn member_key(id: NodeId) -> torngat_store::Key {
    torngat_members::record_key(id).unwrap()
}

fn member_record(id: NodeId) -> Vec<u8> {
    torngat_members::encode(&torngat_members::Record {
        node: n(&format!("m{id}")),
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: Some(peer(id)),
        spki_sha256: "ab".repeat(32),
        since: OffsetDateTime::now_utc(),
        keys_sent: None,
    })
    .unwrap()
}

fn agent(cfg: AgentConfig, runtime: &FakeRuntime) -> tokio::task::JoinHandle<()> {
    tokio::spawn(torngat_agent::run(
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ))
}

/// The list the node keeps in `dir`, as addresses.
fn kept_list(dir: &std::path::Path) -> Vec<SocketAddr> {
    torngat_agent::controllers::read_list(dir, true)
}

async fn running(runtime: &FakeRuntime, uid: Uuid) -> bool {
    runtime.running().await.contains(&uid)
}

/// Every control call to a controller that does not lead is refused before its handler, with the
/// marker and the leader's node and control endpoint; the leader answers. Also the node's list:
/// the three controllers, at their control endpoints, in Raft id order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_does_not_lead_refuses_every_call_and_names_the_leader() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let cfg = three.node("n1", follower, dir.path()).await;
    let connector = torngat_agent::Connector::new(&cfg).unwrap();
    let mut c = connector
        .at(&three.front(follower).to_string())
        .connect()
        .await
        .unwrap();
    use torngat_proto::v1;
    let check = |what: &str, s: tonic::Status| {
        assert_eq!(s.code(), tonic::Code::Unavailable, "{what}: {s:?}");
        let get = |k: &str| s.metadata().get(k).map(|v| v.to_str().unwrap().to_owned());
        assert_eq!(get(NOT_LEADER).as_deref(), Some("1"), "{what}");
        assert_eq!(get(LEADER), Some(format!("m{leader}")), "{what}");
        assert_eq!(
            get(LEADER_ADDRESS),
            Some(three.front(leader).to_string()),
            "{what}"
        );
    };
    check(
        "Register",
        c.register(v1::RegisterRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "Heartbeat",
        c.heartbeat(v1::HeartbeatRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "Sync",
        c.sync(tokio_stream::iter(Vec::<v1::SyncUp>::new()))
            .await
            .unwrap_err(),
    );
    check(
        "ReportInstance",
        c.report_instance(v1::InstanceReport::default())
            .await
            .unwrap_err(),
    );
    check(
        "GetVolumeKey",
        c.get_volume_key(v1::VolumeKeyRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "ReportPool",
        c.report_pool(v1::PoolReport::default()).await.unwrap_err(),
    );
    check(
        "ReportVolume",
        c.report_volume(v1::VolumeReport::default())
            .await
            .unwrap_err(),
    );
    check(
        "ReportImage",
        c.report_image(v1::ImageReport::default())
            .await
            .unwrap_err(),
    );
    check(
        "ReadUpload",
        c.read_upload(v1::ReadUploadRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "GetGuestConfig",
        c.get_guest_config(v1::GuestConfigRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "GetHostTarget",
        c.get_host_target(v1::HostTargetRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "Requests",
        c.requests(tokio_stream::iter(Vec::<v1::NodeAnswer>::new()))
            .await
            .unwrap_err(),
    );
    check(
        "Console",
        c.console(tokio_stream::iter(Vec::<v1::ConsoleUp>::new()))
            .await
            .unwrap_err(),
    );
    check(
        "RenewCertificate",
        c.renew_certificate(v1::RenewCertificateRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "IssueMemberCertificates",
        c.issue_member_certificates(v1::MemberCertificatesRequest::default())
            .await
            .unwrap_err(),
    );
    check(
        "GetControllerSecrets",
        c.get_controller_secrets(v1::ControllerSecretsRequest::default())
            .await
            .unwrap_err(),
    );
    // The leader takes the same caller.
    let mut l = connector
        .at(&three.front(leader).to_string())
        .connect()
        .await
        .unwrap();
    l.heartbeat(v1::HeartbeatRequest::default()).await.unwrap();

    // The agent, configured with the follower, is served by the leader and keeps the list.
    let runtime = FakeRuntime::default();
    let a = agent(cfg, &runtime);
    three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    assert_eq!(
        kept_list(dir.path()),
        (1..=3).map(|id| three.front(id)).collect::<Vec<_>>()
    );
    let json = std::fs::read(dir.path().join(torngat_agent::controllers::LIST_FILE)).unwrap();
    let list: ControllerList = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        list.controllers
            .iter()
            .map(|c| (c.node.to_string(), c.id))
            .collect::<Vec<_>>(),
        vec![("m1".into(), 1), ("m2".into(), 2), ("m3".into(), 3)]
    );
    a.abort();
}

/// A call made once (here the host target) goes to the leader from a follower's address: the
/// refusal's hint is followed, and the leader's answer is returned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_off_call_follows_the_hint_to_the_leader() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let cfg = three.node("n1", follower, dir.path()).await;
    assert!(kept_list(dir.path()).is_empty(), "no list: the hint alone");
    let target = torngat_agent::to_leader(&cfg, |mut client| async move {
        torngat_agent::host::target(&mut client).await
    })
    .await;
    assert!(target.is_ok(), "{target:?}");
    // Every candidate gone: the last error, not a wait without end.
    for id in 1..=3 {
        three.member(id).gate.set(Mode::Closed);
    }
    let err = tokio::time::timeout(
        Duration::from_secs(30),
        torngat_agent::to_leader(&cfg, |mut client| async move {
            torngat_agent::host::target(&mut client).await
        }),
    )
    .await
    .unwrap();
    assert!(err.is_err());
}

/// Case 3: the leader stops (its endpoint gone, cut from the others): the node is served by the
/// next leader, its instance runs on and is not started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_stops_and_nodes_are_served_by_the_next() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let first = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    three.cut(first, Mode::Closed);
    let next = three
        .served_by_leader("n1", &[first], Duration::from_secs(30))
        .await;
    assert_ne!(next, first);
    assert!(running(&runtime, uid).await);
    assert_eq!(runtime.starts(uid), 1, "not started again");
}

/// Case 4: the leader stops answering, its connections held: the node leaves it within its
/// keepalive (twice 5 s), not when TCP gives up, and is served by the next leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_leader_is_left_within_ten_seconds() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let first = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    let frozen = Instant::now();
    three.cut(first, Mode::Frozen);
    // Within the keepalive (10 s), an election (about 1 s), the connect timeout to the silent
    // one again (5 s) and the rest of a round.
    three
        .served_by_leader("n1", &[first], Duration::from_secs(25))
        .await;
    assert!(frozen.elapsed() < Duration::from_secs(25));
}

/// Case 6: the old leader comes back as a follower: it refuses with a hint, and the node stays
/// with the leader it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_back_as_a_follower_sends_nodes_on() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg.clone(), &runtime);
    let first = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    three.cut(first, Mode::Closed);
    let next = three
        .served_by_leader("n1", &[first], Duration::from_secs(30))
        .await;
    // Its session there settled: the same stream for 2 s (a stream opened before the new
    // leader's index serves ends with "retry", and the node opens another).
    let mut stream = three.member(next).ctl.links.stream_of(&n("n1"));
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = three.member(next).ctl.links.stream_of(&n("n1"));
        if now != stream {
            (stream, since) = (now, Instant::now());
        }
    }
    assert!(stream.is_some());
    // Back, as a follower.
    three.net.heal();
    three.member(first).gate.set(Mode::Open);
    until(
        "the old leader follows",
        Duration::from_secs(20),
        || async {
            !three.member(first).store.believes_leader()
                && three.member(first).store.known_leader() == Some(next)
        },
    )
    .await;
    let mut c = torngat_agent::Connector::new(&cfg)
        .unwrap()
        .at(&three.front(first).to_string())
        .connect()
        .await
        .unwrap();
    let s = c
        .heartbeat(torngat_proto::v1::HeartbeatRequest::default())
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::Unavailable);
    assert_eq!(
        s.metadata().get(LEADER_ADDRESS).unwrap().to_str().unwrap(),
        three.front(next).to_string()
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        three.member(next).ctl.links.stream_of(&n("n1")),
        stream,
        "the node stays with its leader"
    );
}

/// Case 8: while the new leader learns its nodes, nothing is stopped or moved: the instance runs
/// on, as it was, with no second start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_stopped_while_a_new_leader_learns_its_nodes() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let first = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    three.cut(first, Mode::Closed);
    let next = three
        .served_by_leader("n1", &[first], Duration::from_secs(30))
        .await;
    // A few seconds of the new leader's passes.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let stored = three
        .member(next)
        .store
        .get(&keys::instance(&scope(), &n("vm-1")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&stored.value).unwrap();
    assert_eq!(v["status"]["node"], "n1", "{v}");
    assert!(running(&runtime, uid).await);
    assert_eq!(runtime.starts(uid), 1);
}

/// Case 13: a restore elsewhere (another store history, one controller) at the address of an old
/// controller: the node reaches it, its list becomes that one controller, and its fence starts
/// again from the new history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_controller_becomes_the_whole_list() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let a = agent(cfg.clone(), &runtime);
    three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    let old = torngat_agent::controllers::read_fence(dir.path()).unwrap();
    a.abort();
    let _ = a.await;
    // What the restored store has of the node, as the backup had it.
    let identity_key = keys::node_identity(&n("n1")).unwrap();
    let identity = three.leader_value(&identity_key).await;
    let node_key = keys::node(&n("n1")).unwrap();
    let node = three.leader_value(&node_key).await;
    for id in 1..=3 {
        three.cut(id, Mode::Closed);
    }
    // The restored cluster: one store, its own history, m1's record only, the same CA.
    let rdir = TempDir::new().unwrap();
    let net = TestNet::default();
    let store = Store::open(
        rdir.path(),
        1,
        torngat_store::default_config(),
        net.factory(1),
    )
    .await
    .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    until("the restored leads", Duration::from_secs(10), || async {
        store.believes_leader()
    })
    .await;
    common::set_policy(&store, false).await;
    torngat_controller::sync_history::ensure_history(&store)
        .await
        .unwrap();
    store
        .put(member_key(1), member_record(1), Precondition::None)
        .await
        .unwrap();
    store
        .put(identity_key, identity, Precondition::None)
        .await
        .unwrap();
    store.put(node_key, node, Precondition::None).await.unwrap();
    let (ctl, back, _tasks) = three.serve(1, &store).await;
    let gate = &three.member(1).gate;
    gate.retarget(back);
    gate.set(Mode::Open);
    let _b = agent(cfg, &runtime);
    until(
        "served by the restored",
        Duration::from_secs(30),
        || async { ctl.links.stream_of(&n("n1")).is_some() },
    )
    .await;
    until("its list", Duration::from_secs(10), || async {
        kept_list(dir.path()) == vec![three.front(1)]
    })
    .await;
    until("its fence", Duration::from_secs(10), || async {
        torngat_agent::controllers::read_fence(dir.path()).is_some_and(|f| f.history != old.history)
    })
    .await;
    store.shutdown().await.unwrap();
}

impl Three {
    /// The value of `key` as the leader has it.
    async fn leader_value(&self, key: &torngat_store::Key) -> Vec<u8> {
        let v = self.leader().await.get(key).await.unwrap();
        v.unwrap_or_else(|| panic!("{key:?}: not stored"))
            .value
            .to_vec()
    }
}

/// Whether a `Sync` stream opened with `pages` is sent the list before its comparison.
async fn listed(
    c: &mut torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
    pages: Vec<torngat_proto::v1::SyncUp>,
) -> Result<bool, tonic::Status> {
    use torngat_proto::v1::{Kind, sync_down::Msg};
    let mut down = c.sync(tokio_stream::iter(pages)).await?.into_inner();
    let mut listed = false;
    loop {
        let d = tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("a comparison within 20 s")?
            .expect("the stream ended before its comparison");
        match &d.msg {
            Some(Msg::Put(p)) if p.kind == Kind::Controllers as i32 => listed = true,
            Some(Msg::Compared(_)) => return Ok(listed),
            _ => {}
        }
    }
}

/// Case 15: a node of the earlier release does not declare the kind: it is sent no list, and the
/// rest of its stream is as before. A node of this release is sent the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_the_kind_gets_no_list() {
    use torngat_proto::v1::Kind;
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let cfg = three.node("n1", leader, dir.path()).await;
    let connector = torngat_agent::Connector::new(&cfg).unwrap();
    for declares in [false, true] {
        let mut c = connector.connect().await.unwrap();
        let mut synced = torngat_agent::Synced::new();
        let mut pages = synced.open();
        if !declares {
            pages[0].kinds.retain(|k| *k != Kind::Controllers as i32);
        }
        // The leader's index serves once built and confirmed: until then, "retry" (on the stream).
        let deadline = Instant::now() + Duration::from_secs(60);
        let listed = loop {
            match listed(&mut c, pages.clone()).await {
                Ok(listed) => break listed,
                Err(s)
                    if [tonic::Code::Unavailable, tonic::Code::ResourceExhausted]
                        .contains(&s.code())
                        && Instant::now() < deadline =>
                {
                    let ms = s
                        .metadata()
                        .get("torngat-retry-after-ms")
                        .and_then(|v| v.to_str().ok()?.parse().ok())
                        .unwrap_or(100);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                Err(s) => panic!("{s:?}"),
            }
        };
        assert_eq!(listed, declares);
    }
}

/// Case 20: the node reaches only the old leader, cut from the others: its stream ends (within
/// the leader's grace), the node runs on and stops nothing; once it reaches the new leader, it is
/// served, and nothing was started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_left_with_a_cut_off_leader_keeps_running_and_is_served_after() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let first = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    // The old leader cut from its peers; the others out of the node's reach.
    three.net.isolate(first);
    for id in (1..=3).filter(|id| *id != first) {
        three.member(id).gate.set(Mode::Closed);
    }
    until(
        "the old leader's stream ends",
        Duration::from_secs(15),
        || async { three.member(first).ctl.links.stream_of(&n("n1")).is_none() },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(running(&runtime, uid).await, "the node stops nothing");
    for id in (1..=3).filter(|id| *id != first) {
        three.member(id).gate.set(Mode::Open);
    }
    three
        .served_by_leader("n1", &[first], Duration::from_secs(30))
        .await;
    assert!(running(&runtime, uid).await);
    assert_eq!(runtime.starts(uid), 1);
}

/// Case 22: a restarted node meets a controller whose comparison is below what the node acted on
/// (a deposed leader in its last 3 s; here the node's fence raised above the store's revision):
/// the comparison is refused, the node acts on nothing it sends, and stops nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_node_refuses_a_deposed_leader() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let a = agent(cfg.clone(), &runtime);
    let uid = three.instance("vm-1", "n1").await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    until("the fence kept", Duration::from_secs(10), || async {
        torngat_agent::controllers::read_fence(dir.path()).is_some()
    })
    .await;
    a.abort();
    let _ = a.await;
    let mut fence = torngat_agent::controllers::read_fence(dir.path()).unwrap();
    fence.revision += 1_000_000;
    torngat_agent::controllers::write_fence(dir.path(), &fence).unwrap();
    let _b = agent(cfg, &runtime);
    let other = three.instance("vm-2", "n1").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(runtime.starts(other), 0, "nothing acted on");
    assert!(running(&runtime, uid).await, "nothing stopped");
    assert_eq!(
        torngat_agent::controllers::read_fence(dir.path()),
        Some(fence),
        "the fence stays"
    );
}
/// Hands leadership to member `to` and waits until it takes itself for the leader.
async fn hand_to(three: &Three, to: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !three.member(to).store.believes_leader() {
        let _ = three
            .leader()
            .await
            .transfer_leader(to, Duration::from_secs(10))
            .await;
        assert!(Instant::now() < deadline, "m{to} never leads");
    }
}

/// A rolling restart in a quiet cluster (B1). A replica builds its node index when it first leads
/// (the build reads linearizably) and keeps it after. The first leader serves a node; then come
/// writes no index watches; a restarted controller leads, its index built after them, and serves
/// the node, whose fence takes its comparison; then the first leader leads again, its index built
/// before those writes, with no write since. Its comparisons are as of what it confirmed, not of
/// its last watched write, so the node's fence takes them and the node is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_built_earlier_serves_a_node_after_one_built_later() {
    let mut three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let earlier = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    let later = (1..=3).find(|id| *id != earlier).unwrap();
    let before = torngat_agent::controllers::read_fence(dir.path()).unwrap();
    // Quiet: nothing written from here on but what the test writes.
    three.stop_schedulers();
    // Writes no index watches: they raise only the applied index.
    for i in 0..30 {
        let k = torngat_store::Key::new("platform", ["settings", &format!("quiet-{i}")]).unwrap();
        three.write(&k, b"{}".to_vec()).await;
    }
    three.restart(later).await;
    three.stop_schedulers();
    hand_to(&three, later).await;
    until(
        "served by the restarted",
        Duration::from_secs(30),
        || async {
            three.member(later).ctl.links.stream_of(&n("n1")).is_some()
                && torngat_agent::controllers::read_fence(dir.path())
                    .is_some_and(|f| f.revision >= before.revision + 30)
        },
    )
    .await;
    let fence = torngat_agent::controllers::read_fence(dir.path()).unwrap();
    hand_to(&three, earlier).await;
    until(
        "served again by the one built earlier",
        Duration::from_secs(30),
        || async {
            three
                .member(earlier)
                .ctl
                .links
                .stream_of(&n("n1"))
                .is_some()
                && torngat_agent::controllers::read_fence(dir.path())
                    .is_some_and(|f| f.revision > fence.revision)
        },
    )
    .await;
}
/// The stream id of `node` on member `id`, once it has been the same for 2 s.
async fn settled_stream(three: &Three, id: NodeId, node: &str) -> u64 {
    let mut stream = None;
    let mut since = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = three.member(id).ctl.links.stream_of(&n(node));
        if now != stream {
            (stream, since) = (now, Instant::now());
        }
        if let Some(s) = stream
            && since.elapsed() >= Duration::from_secs(2)
        {
            return s;
        }
        assert!(Instant::now() < deadline, "{node} never settled on m{id}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// B2: a controller reached through a hint that served a complete comparison is the node's last
/// controller (in memory): after its connection is lost, the next round dials it first, not the
/// follower the node is configured with, which comes first in its list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hinted_leader_that_served_is_dialed_first_after() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    // A node whose list starts at the follower (the list is in id order).
    let name = (0..)
        .map(|k| format!("n{k}"))
        .find(|s| torngat_agent::controllers::start_of(s, 3) == (follower - 1) as usize)
        .unwrap();
    let cfg = three.node(&name, follower, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    three
        .served_by_leader(&name, &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    let first = settled_stream(&three, leader, &name).await;
    let dialed = three.member(follower).gate.accepted();
    three.member(leader).gate.cut();
    until(
        "served again by the leader",
        Duration::from_secs(30),
        || async {
            three
                .member(leader)
                .ctl
                .links
                .stream_of(&n(&name))
                .is_some_and(|s| s != first)
        },
    )
    .await;
    assert_eq!(
        three.member(follower).gate.accepted(),
        dialed,
        "the follower is not dialed: the last controller comes first"
    );
}

/// D3: a served node whose leader moves follows the hint of its last refusal at once: the next
/// round starts at the new leader, and the old one is not dialed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_node_follows_the_new_leader_at_once() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    settled_stream(&three, old, "n1").await;
    let dialed = three.member(old).gate.accepted();
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    three
        .served_by_leader("n1", &[old], Duration::from_secs(30))
        .await;
    assert_eq!(
        three.member(old).gate.accepted(),
        dialed,
        "the old leader is not dialed again"
    );
}

/// The API of member `id`, on plain HTTP whose every request is the administrator's (as
/// `serve_tls` marks a connection whose client proved a stored key), its consoles reached through
/// its controller's links, whether it leads as its controller sees it.
async fn api_of(three: &Three, id: NodeId) -> SocketAddr {
    use torngat_apiserver::{ConsoleError, ConsoleSession, Consoles};
    let m = three.member(id);
    let links = m.ctl.links.clone();
    let open_links = links.clone();
    let error = |e: torngat_controller::links::LinkError| ConsoleError::Failed(e.to_string());
    let consoles = Consoles::new(
        move |node, uid, bytes| {
            let links = links.clone();
            async move { links.console_output(&node, uid, bytes).await.map_err(error) }
        },
        move |node, uid, write| {
            let links = open_links.clone();
            async move {
                let s = links.open_console(&node, uid, write).await.map_err(|e| {
                    match e {
                        // Not connected to this controller (yet).
                        torngat_controller::links::LinkError::NotConnected => {
                            ConsoleError::Unreachable
                        }
                        e => error(e),
                    }
                })?;
                Ok(ConsoleSession {
                    input: s.input,
                    output: s.output,
                })
            }
        },
    );
    let state = torngat_apiserver::AppState {
        store: m.store.clone(),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new().unwrap(),
        ca_hash: three.ca.hash(),
        backup: torngat_apiserver::Backup::new(|| async { Ok(None) }),
        uploads: None,
        consoles,
        controller_node: None,
        leader: Leader::new(m.store.clone(), records()).with_ports(three.port, 8443),
        current: m.ctl.current.clone(),
    };
    let app = torngat_apiserver::router(state)
        .layer(axum::Extension(torngat_apiserver::testing::admin()));
    let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), 0))
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(axum::serve(l, app).into_future());
    addr
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A console session on `vm-1` at the API `api`, or the HTTP status that refused it.
async fn console_at(api: SocketAddr) -> Result<Ws, u16> {
    use tokio_tungstenite::tungstenite;
    let url = format!("ws://{api}/v1/orgs/acme/projects/web/instances/vm-1/console");
    match tokio_tungstenite::connect_async(url).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

/// Reads `ws` until what came holds `want`; the close frame instead, if one comes first.
async fn read_until(
    ws: &mut Ws,
    want: &str,
) -> Option<tokio_tungstenite::tungstenite::protocol::CloseFrame> {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&got).contains(want) {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => panic!("no {want:?} in {:?}", String::from_utf8_lossy(&got)),
            Ok(Some(Ok(Message::Close(f)))) => return f,
            Ok(Some(Ok(m))) => got.extend_from_slice(&m.into_data()),
            Ok(other) => panic!("{other:?}"),
        }
    }
    None
}

/// PR 8b, case 21 with a real agent: a console session opened at the leader that serves the node
/// ends, with close code 1012, once that controller no longer leads; once the node is served by
/// the new leader, a session opens there and shows the guest's output again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_ends_with_its_leader() {
    let three = Three::form().await;
    three
        .write(
            &torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
            torngat_apiserver::admin_keys::AdminKeys::one(
                n("test"),
                torngat_apiserver::testing::admin_key().1,
            )
            .encode()
            .unwrap(),
        )
        .await;
    let mut apis = BTreeMap::new();
    for id in 1..=3 {
        apis.insert(id, api_of(&three, id).await);
    }
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    let mut ws = console_at(apis[&old]).await.unwrap();
    assert_eq!(read_until(&mut ws, "console of").await, None);
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    let moved = Instant::now();
    let close = read_until(&mut ws, "never written")
        .await
        .expect("the session ends");
    assert!(
        moved.elapsed() < Duration::from_secs(5),
        "{:?}",
        moved.elapsed()
    );
    assert_eq!(u16::from(close.code), 1012);
    assert_eq!(close.reason.as_str(), torngat_apiserver::NO_LONGER_LEADS);
    // Opened again at the new leader, once it serves the node (a 503 until then).
    three
        .served_by_leader("n1", &[old], Duration::from_secs(30))
        .await;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ws = loop {
        match console_at(apis[&new]).await {
            Ok(ws) => break ws,
            Err(503) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(s) => panic!("{s}"),
        }
    };
    use futures::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::binary(
        b"again\r".to_vec(),
    ))
    .await
    .unwrap();
    assert_eq!(read_until(&mut ws, "again").await, None);
}

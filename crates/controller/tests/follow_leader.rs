//! Nodes follow the leader (spec PR 7a, edge cases of 4.6): three controllers, voters of one
//! store on the in-process Raft network, each serving the control protocol on its own loopback
//! address at the same port, behind a gate the test opens, freezes (a controller that stops
//! answering, its connections held), makes deaf (what the node sends is held: a call in flight
//! that never arrives) or closes (a controller that is gone). Real agents follow them. Waits are
//! bounded and on conditions.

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
use torngat_controller::local_channel::FinishedUploads;
use torngat_controller::{CertSlot, Controller, Stop, TlsConfig, keys};
use torngat_pki::Ca;
use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER};
use torngat_proto::protocol::Speaks;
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
    Suspended,
    /// Holds what the node sends (a call in flight that never arrives) and passes what the
    /// controller sends.
    Deaf,
    /// Closes every connection and refuses new ones: a controller that is gone.
    Closed,
}

impl Mode {
    /// Whether bytes going `up` (to the controller), or down, are held in this mode.
    fn holds(self, up: bool) -> bool {
        self == Mode::Suspended || (up && self == Mode::Deaf)
    }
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
                tokio::spawn(pump(cr, sw, true, g.mode.subscribe(), g.cuts.subscribe()));
                tokio::spawn(pump(sr, cw, false, g.mode.subscribe(), g.cuts.subscribe()));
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

/// Copies `from` to `to` (`up`: to the controller) while the gate is open; holds the bytes while
/// its mode holds them; drops both ends once it is closed.
async fn pump(
    from: tokio::net::tcp::OwnedReadHalf,
    to: tokio::net::tcp::OwnedWriteHalf,
    up: bool,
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
        // Held: what came waits until the gate passes it or closes.
        match mode.wait_for(|m| !m.holds(up)).await.map(|m| *m) {
            Ok(Mode::Open | Mode::Deaf) => {}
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
    /// Its scheduler, its control service and the clean-up of its uploads, in that order.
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
    /// Each controller's image uploads, under `m<id>`: its own disk.
    uploads: TempDir,
    /// The same, as the program of the API that keeps them on each has them.
    kept: std::sync::Mutex<BTreeMap<NodeId, torngat_uploads::Uploads>>,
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
        Self::form_with(|_| torngat_store::default_config()).await
    }

    /// The same, member `id`'s Raft configured with `config(id)`.
    async fn form_with(config: impl Fn(NodeId) -> openraft::Config) -> Self {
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
            let store = Store::open(dir.path(), id, config(id), net.factory(id))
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
            uploads: TempDir::new().unwrap(),
            kept: std::sync::Mutex::default(),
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
        self.serve_speaking(id, store, Speaks::THIS_RELEASE).await
    }

    /// [`Three::serve`], the controller speaking the control protocol numbers `speaks`.
    async fn serve_speaking(
        &self,
        id: NodeId,
        store: &Store,
        speaks: Speaks,
    ) -> (Controller, SocketAddr, Vec<tokio::task::JoinHandle<()>>) {
        let leader = Leader::new(store.clone(), records()).with_ports(self.port, 8443);
        let uploads = torngat_uploads::Uploads::new(self.uploads.path().join(format!("m{id}")));
        self.kept.lock().unwrap().insert(id, uploads.clone());
        let (socket, reader) = common::served(&uploads);
        let ctl = Controller::new(store.clone(), self.platform.clone())
            .with_leader(leader)
            .with_uploads(FinishedUploads::new(reader.clone(), reader))
            .with_control_protocol(speaks)
            // Nodes are told of their membership, as in `torngatd`.
            .with_cluster(torngat_store::ClusterUid::from_bytes([7; 16]));
        let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), 0))
            .await
            .unwrap();
        let back = l.local_addr().unwrap();
        let scheduler = tokio::spawn(ctl.clone().run_scheduler(Duration::from_millis(100)));
        let c = ctl.clone();
        let tls = self.tls.clone();
        let serve = tokio::spawn(async move {
            let _socket = socket;
            let _ = torngat_controller::serve(c, l, tls, Stop::never()).await;
        });
        // Each member cleans up its own uploads, leader or not (#443); one that does not lead reads
        // the images only once a test gives its `Current` a source ([`recorders`]).
        let cleanup = tokio::spawn(torngat_controller::uploads::run(
            ctl.seam.clone(),
            ctl.current.clone(),
            uploads,
            UPLOADS_EVERY,
        ));
        (ctl, back, vec![scheduler, serve, cleanup])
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
        self.restart_speaking(id, Speaks::THIS_RELEASE).await;
    }

    /// [`Three::restart`], the new controller speaking the control protocol numbers `speaks`: a
    /// controller updated to (or sent back to) another release.
    async fn restart_speaking(&mut self, id: NodeId, speaks: Speaks) {
        let store = self.member(id).store.clone();
        let (ctl, back, tasks) = self.serve_speaking(id, &store, speaks).await;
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
        self.node_and_identity(name, first, dir).await.0
    }

    /// [`Three::node`], and the identity it is enrolled with.
    async fn node_and_identity(
        &self,
        name: &str,
        first: NodeId,
        dir: &std::path::Path,
    ) -> (AgentConfig, torngat_pki::NodeIdentity) {
        let issued = self.ca.issue_node(&n(name)).unwrap();
        // One id for its identity and its record (#181).
        let uid = common::node_uid(name);
        let identity = issued.identity(torngat_pki::KeyStorage::File, uid).unwrap();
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
                         "uid": uid, "generation": 1},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
        self.write(
            &keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
        let cfg = AgentConfig {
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
                refused: Duration::from_secs(60),
            },
            member: None,
            follow: Some(torngat_agent::controllers::Follow {
                node: name.into(),
                dir: dir.to_path_buf(),
                own: None,
                loopback: true,
                member: false,
                speaks: Speaks::THIS_RELEASE,
            }),
        };
        (cfg, identity)
    }

    /// The member whose controller holds `node`'s stream, if one does.
    fn serving(&self, node: &str) -> Option<NodeId> {
        self.members
            .iter()
            .find(|(_, m)| m.ctl.links.stream_of(common::node_uid(node)).is_some())
            .map(|(id, _)| *id)
    }

    /// Waits until the leader among `but`'s complement holds `node`'s stream; that leader.
    async fn served_by_leader(&self, node: &str, but: &[NodeId], within: Duration) -> NodeId {
        let deadline = Instant::now() + within;
        loop {
            let leader = self.leader_id_but(but).await;
            if self
                .member(leader)
                .ctl
                .links
                .stream_of(common::node_uid(node))
                .is_some()
            {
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
            "status": {"node": node, "node_uid": common::node_uid(node), "phase": "scheduled"},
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

fn agent(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    tokio::spawn(torngat_agent::run(
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ))
}

/// The node's fence, once kept. The list is kept as its message comes, the fence once the node
/// acted on the comparison: it can come after the list (#261).
async fn kept_fence(dir: &std::path::Path) -> torngat_agent::controllers::Fence {
    until("the fence kept", Duration::from_secs(10), || async {
        torngat_agent::controllers::read_fence(dir).is_some()
    })
    .await;
    torngat_agent::controllers::read_fence(dir).unwrap()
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

/// #144 7d: each member's `Current` takes read indexes of the leader over the in-process Raft
/// network and records its follower half each second (as `torngatd` wires a voter), and the
/// setting is `voters`. The recorders run while the handles are held.
async fn streams_from_voters(three: &Three) -> Vec<AbortOnDrop> {
    let recorders = recorders(three);
    three
        .write(
            &keys::node_streams().unwrap(),
            br#"{"version":1,"streams":"voters"}"#.to_vec(),
        )
        .await;
    recorders
}

/// Each member's `Current` taking read indexes of the leader over the in-process Raft network,
/// its follower half recorded each second, while the handles are held ([`streams_from_voters`]
/// without the setting).
fn recorders(three: &Three) -> Vec<AbortOnDrop> {
    three
        .members
        .keys()
        .map(|id| recorder(three, *id))
        .collect()
}

/// [`recorders`] for member `id` alone (its controller, as of now: again after a restart).
fn recorder(three: &Three, id: NodeId) -> AbortOnDrop {
    let all: BTreeMap<NodeId, Store> = three
        .members
        .iter()
        .map(|(id, m)| (*id, m.store.clone()))
        .collect();
    let m = three.member(id);
    let source =
        torngat_apiserver::testing::reads_in_process(three.net.clone(), m.store.clone(), all);
    assert!(m.ctl.current.read_from(source));
    AbortOnDrop(tokio::spawn(torngat_members::leader::follow_leader(
        m.ctl.current.clone(),
        torngat_members::leader::FOLLOW_EVERY,
    )))
}

/// A task aborted when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An enrolled, registered node `name` and a raw control client of it at member `id`, once that
/// member answers its heartbeat (its index saw the setting and the node).
async fn raw_client(three: &Three, name: &str, id: NodeId, dir: &std::path::Path) -> ControlClient {
    let cfg = three.node(name, id, dir).await;
    let c = torngat_agent::Connector::new(&cfg)
        .unwrap()
        .at(&three.front(id).to_string())
        .connect()
        .await
        .unwrap();
    until_serves(&c).await;
    c
}

/// Waits until the member `c` is connected to answers its node's heartbeat: it serves nodes now
/// (on one that does not lead: its copy is current with the leader).
async fn until_serves(c: &ControlClient) {
    until("the member serves", Duration::from_secs(20), || {
        let mut c = c.clone();
        async move {
            c.heartbeat(torngat_proto::v1::HeartbeatRequest::default())
                .await
                .is_ok()
        }
    })
    .await;
}

/// A `Sync` stream opened on `c`, read up to its `Compared`: the stream and what the node holds.
async fn compared_stream(
    c: &mut ControlClient,
) -> (
    tonic::Streaming<torngat_proto::v1::SyncDown>,
    torngat_agent::Synced,
) {
    let mut synced = torngat_agent::Synced::new();
    let pages = synced.open();
    let mut down = c
        .sync(tokio_stream::iter(pages))
        .await
        .expect("served")
        .into_inner();
    while !synced.state().compared() {
        let m = down.message().await.unwrap().expect("its answer");
        synced.apply(m).unwrap();
    }
    (down, synced)
}

/// The uids of the instances `synced` holds.
fn held_instances(synced: &torngat_agent::Synced) -> Vec<Uuid> {
    synced
        .lists()
        .unwrap_or_default()
        .instances
        .iter()
        .map(|j| {
            let v: serde_json::Value = serde_json::from_slice(j).unwrap();
            v["metadata"]["uid"].as_str().unwrap().parse().unwrap()
        })
        .collect()
}

/// Case 1, the controller half (the node's half is 7d-2, and the stream outliving the node's
/// leader session 7d-3): a stream on a member that does not lead outlives a leader change to the
/// third member: it waits while no leader is known, then sends again, with no new comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_on_a_follower_outlives_a_leader_change() {
    let three = Three::form().await;
    let _recorders = streams_from_voters(&three).await;
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let third = (1..=3).find(|id| *id != leader && *id != follower).unwrap();
    let dir = TempDir::new().unwrap();
    let mut c = raw_client(&three, "n1", follower, dir.path()).await;
    let (mut down, mut synced) = compared_stream(&mut c).await;
    hand_to(&three, third).await;
    assert!(!three.member(follower).store.believes_leader());
    let uid = three.instance("i1", "n1").await;
    let got = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let m = down.message().await.expect("no end").expect("no end");
            synced.apply(m).unwrap();
            if held_instances(&synced).contains(&uid) {
                return;
            }
        }
    })
    .await;
    assert!(got.is_ok(), "sent after the leader change");
}

/// Case 6: a comparison on a member that does not lead is never behind: every instance written
/// at the leader (acknowledged) before a stream is opened on the follower is in its comparison,
/// however soon after the write the stream comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_on_a_follower_is_never_behind() {
    let three = Three::form().await;
    let _recorders = streams_from_voters(&three).await;
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let dir = TempDir::new().unwrap();
    let mut c = raw_client(&three, "n1", follower, dir.path()).await;
    let mut written = Vec::new();
    // Five: a node opens at most six streams at once (`OPEN_BURST`).
    for i in 0..5 {
        written.push(three.instance(&format!("i{i}"), "n1").await);
        let (_down, synced) = compared_stream(&mut c).await;
        let held = held_instances(&synced);
        for uid in &written {
            assert!(held.contains(uid), "comparison {i} lacks {uid}");
        }
    }
    assert_eq!(
        three.leader_id_but(&[]).await,
        leader,
        "one leader all along"
    );
}

/// Case 21: a heartbeat on a member that does not lead counts for the stream only, never for
/// liveness: made leader, that member holds nothing it only heard as a follower as live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followers_heartbeat_is_not_liveness() {
    let three = Three::form().await;
    let _recorders = streams_from_voters(&three).await;
    three.stop_schedulers();
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let dir = TempDir::new().unwrap();
    let mut c = raw_client(&three, "n1", follower, dir.path()).await;
    for _ in 0..5 {
        c.heartbeat(torngat_proto::v1::HeartbeatRequest::default())
            .await
            .unwrap();
    }
    assert!(
        !three
            .member(follower)
            .ctl
            .live
            .is_live(common::node_uid("n1"))
    );
    hand_to(&three, follower).await;
    assert!(
        !three
            .member(follower)
            .ctl
            .live
            .is_live(common::node_uid("n1")),
        "nothing heard as a follower counts once it leads"
    );
}

/// #144 7d-1 over the sockets: with the setting `voters`, a voting controller that does not lead
/// (its read indexes of the leader over the in-process network) serves a node's `Sync` and
/// `Heartbeat`, and refuses every other call as before, naming the leader; once the setting is
/// back to `leader` the stream it served ends as not current (never as a move of the leader),
/// and a new one is refused naming the leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_serves_a_nodes_stream_off_the_leader_while_the_setting_allows() {
    use torngat_proto::leader::NOT_CURRENT;
    use torngat_proto::v1;
    let three = Three::form().await;
    let _recorders = streams_from_voters(&three).await;
    let streams = keys::node_streams().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let dir = TempDir::new().unwrap();
    let mut c = raw_client(&three, "n1", follower, dir.path()).await;
    // Case 21: a heartbeat there counts for the stream only, never for liveness.
    assert!(
        !three
            .member(follower)
            .ctl
            .live
            .is_live(common::node_uid("n1"))
    );
    let refused = c
        .register(v1::RegisterRequest::default())
        .await
        .unwrap_err();
    assert_eq!(
        refused
            .metadata()
            .get(NOT_LEADER)
            .map(|v| v.to_str().unwrap()),
        Some("1"),
        "{refused:?}"
    );
    assert!(refused.metadata().get(NOT_CURRENT).is_none());

    // A stream, served there to its comparison.
    let mut synced = torngat_agent::Synced::new();
    let pages = synced.open();
    let mut down = c
        .sync(tokio_stream::iter(pages))
        .await
        .expect("served off the leader")
        .into_inner();
    while !synced.state().compared() {
        let m = down.message().await.unwrap().expect("its answer");
        synced.apply(m).unwrap();
    }

    // The setting back to `leader`: the stream ends as not current, and a new one is refused
    // naming the leader.
    three
        .write(&streams, br#"{"version":1,"streams":"leader"}"#.to_vec())
        .await;
    let end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match down.message().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("ended with no status"),
                Err(s) => return s,
            }
        }
    })
    .await
    .expect("the stream ends");
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert_eq!(
        end.metadata().get(NOT_CURRENT).map(|v| v.to_str().unwrap()),
        Some("1")
    );
    assert!(end.metadata().get(NOT_LEADER).is_none());
    until("the gate refuses again", Duration::from_secs(10), || {
        let mut c = c.clone();
        async move {
            c.heartbeat(v1::HeartbeatRequest::default())
                .await
                .is_err_and(|s| s.metadata().get(NOT_LEADER).is_some())
        }
    })
    .await;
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

/// The list of node `name`'s round with `first` where its round starts ([`start_of`]), the
/// others after it.
///
/// [`start_of`]: torngat_agent::controllers::start_of
fn list_from(three: &Three, name: &str, first: NodeId) -> ControllerList {
    use torngat_api::node::{ListedController, ListedKind};
    let mut ids: Vec<NodeId> = (1..=3).filter(|id| *id != first).collect();
    ids.insert(torngat_agent::controllers::start_of(name, 3), first);
    ControllerList {
        version: ControllerList::VERSION,
        controllers: ids
            .iter()
            .map(|id| ListedController {
                node: n(&format!("m{id}")),
                id: *id,
                kind: ListedKind::Controller,
                address: three.front(*id),
                streams: false,
            })
            .collect(),
    }
}

/// #250 item 3: a call made once that the leader answers `UNAVAILABLE`
/// (here the call itself, after the leader served it) moves on to the other controllers, as
/// before; each of them names the leader, and that hint is not followed back to the controller
/// that already answered an `UNAVAILABLE` other than a refusal in the round. Each controller is called
/// once, the leader once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_back_to_a_controller_that_answered_is_not_followed() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let leader = three.leader_id_but(&[]).await;
    let cfg = three.node("n1", leader, dir.path()).await;
    let list = list_from(&three, "n1", leader);
    torngat_agent::controllers::write_list(dir.path(), &serde_json::to_vec(&list).unwrap())
        .unwrap();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let at_leader = std::sync::atomic::AtomicUsize::new(0);
    let answered = torngat_agent::to_leader(&cfg, |mut client| {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let at_leader = &at_leader;
        async move {
            // A follower refuses it with the leader's address; the leader serves it.
            torngat_agent::host::target(&mut client).await?;
            at_leader.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err::<(), _>(torngat_agent::AgentError::Rpc(tonic::Status::unavailable(
                "store unavailable, retry",
            )))
        }
    })
    .await;
    let Err(torngat_agent::AgentError::Rpc(s)) = answered else {
        panic!("{answered:?}");
    };
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
    assert_eq!(
        at_leader.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the leader is not called again on a follower's hint"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
}

/// #250 item 3: a leader cut off from its quorum still takes itself for the leader
/// (openraft does not step it down) and answers a call `UNAVAILABLE` without the mark of a
/// controller that does not lead. A call made once that reaches it first moves on, and the other
/// controllers' hint takes it to the new leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_made_once_leaves_a_cut_off_leader_for_the_new_one() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let old = three.leader_id_but(&[]).await;
    let cfg = three.node("n1", old, dir.path()).await;
    let list = list_from(&three, "n1", old);
    torngat_agent::controllers::write_list(dir.path(), &serde_json::to_vec(&list).unwrap())
        .unwrap();
    // Cut from the others only: the node still reaches it.
    three.net.isolate(old);
    let new = three.leader_id_but(&[old]).await;
    assert_ne!(new, old);
    // Once its last confirmation has run out, the old leader answers unmarked `UNAVAILABLE`,
    // while it still takes itself for the leader.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut c = torngat_agent::connect(&cfg).await.unwrap();
        match torngat_agent::host::target(&mut c).await {
            Err(torngat_agent::AgentError::Rpc(s))
                if s.code() == tonic::Code::Unavailable
                    && s.metadata().get(NOT_LEADER).is_none() =>
            {
                break;
            }
            other => assert!(Instant::now() < deadline, "{other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        three.member(old).store.believes_leader(),
        "not stepped down"
    );
    let before = three.member(new).gate.accepted();
    let target = torngat_agent::to_leader(&cfg, |mut client| async move {
        torngat_agent::host::target(&mut client).await
    })
    .await;
    assert!(target.is_ok(), "{target:?}");
    assert!(
        three.member(new).gate.accepted() > before,
        "the new leader was called"
    );
    assert!(
        three.member(old).store.believes_leader(),
        "still, meanwhile"
    );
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
    let suspended = Instant::now();
    three.cut(first, Mode::Suspended);
    // Within the keepalive (10 s), an election (about 1 s), the connect timeout to the silent
    // one again (5 s) and the rest of a round.
    three
        .served_by_leader("n1", &[first], Duration::from_secs(25))
        .await;
    assert!(suspended.elapsed() < Duration::from_secs(25));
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
    // Its session there settled: one stream, the same for 2 s (a stream opened before the new
    // leader's index serves ends with "retry", and the node opens another after its wait, which
    // with the connection can take longer than that: no stream does not count).
    let mut stream = three
        .member(next)
        .ctl
        .links
        .stream_of(common::node_uid("n1"));
    let mut since = Instant::now();
    let deadline = since + Duration::from_secs(30);
    while since.elapsed() < Duration::from_secs(2) {
        assert!(Instant::now() < deadline, "no settled stream: {stream:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = three
            .member(next)
            .ctl
            .links
            .stream_of(common::node_uid("n1"));
        if now != stream || now.is_none() {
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
        three
            .member(next)
            .ctl
            .links
            .stream_of(common::node_uid("n1")),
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
    let old = kept_fence(dir.path()).await;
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
        || async { ctl.links.stream_of(common::node_uid("n1")).is_some() },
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

/// How long the refusal `s` of a stream asks to wait before the next (100 ms without a hint).
fn retry_hint(s: &tonic::Status) -> Duration {
    let ms = s
        .metadata()
        .get("torngat-retry-after-ms")
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .unwrap_or(100);
    Duration::from_millis(ms)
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
                    tokio::time::sleep(retry_hint(&s)).await;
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
        || async {
            three
                .member(first)
                .ctl
                .links
                .stream_of(common::node_uid("n1"))
                .is_none()
        },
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
    let before = kept_fence(dir.path()).await;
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
            three
                .member(later)
                .ctl
                .links
                .stream_of(common::node_uid("n1"))
                .is_some()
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
                .stream_of(common::node_uid("n1"))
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
        let now = three.member(id).ctl.links.stream_of(common::node_uid(node));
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
                .stream_of(common::node_uid(&name))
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
///
/// The refusal names the new leader only if the old one learns of it within its longest election
/// timeout, the bound of that wait (Q9). At the default 1.2 s a loaded machine can pass it: the
/// refusal then names nobody, and the node rightly starts at its last controller, the old leader
/// (#139). The election timeouts are 15 to 20 s here, so that the refusal names the new leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_node_follows_the_new_leader_at_once() {
    let three = Three::form_with(|_| {
        let mut c = torngat_store::default_config();
        c.election_timeout_min = 15_000;
        c.election_timeout_max = 20_000;
        c
    })
    .await;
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

/// Q9 test 6, on real Raft: a leader deposed while it knows no leader keeps a served node's
/// stream until it learns who leads, then ends it naming that leader. It hands leadership away,
/// and nothing the next leader sends after its vote request reaches it: it has seen that member
/// campaign (its vote is no longer a leader's) but not win. Its election timeouts (15 to 20 s
/// here) keep it from campaigning meanwhile, and the longest bounds the wait: the cut is healed
/// more than a confirmation period (1 s) after it stepped down, within the bound. (Cutting it off
/// before it hands over is not enough: with pre-vote, a leader whose transfer is not taken over
/// stays the leader until a pre-vote succeeds. Cutting only the next leader's messages to it is
/// not either: the replies to its own heartbeats tell it the next leader at once.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ended_by_a_leader_that_knew_no_successor_names_it_once_known() {
    const OLD: NodeId = 1;
    let three = Three::form_with(|id| {
        let mut c = torngat_store::default_config();
        if id == OLD {
            c.election_timeout_min = 15_000;
            c.election_timeout_max = 20_000;
        }
        c
    })
    .await;
    three.stop_schedulers();
    hand_to(&three, OLD).await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", OLD, dir.path()).await;
    let connector = torngat_agent::Connector::new(&cfg).unwrap();
    let mut c = connector
        .at(&three.front(OLD).to_string())
        .connect()
        .await
        .unwrap();
    let mut synced = torngat_agent::Synced::new();
    let mut down = first_message(&mut c, &mut synced).await;
    while !synced.due() {
        let m = tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("a complete comparison")
            .unwrap()
            .expect("the stream ended before its comparison");
        synced.apply(m).unwrap();
    }
    let new = (1..=3).find(|id| *id != OLD).unwrap();
    three.net.cut_after_next_vote(new, OLD);
    // The third member is cut too: `hand_to` waits out its 10 s, as the old leader never sees `new`
    // lead, and a `new` starved meanwhile loses the lead to the third, which told the old one (#139).
    let third = (1..=3).find(|id| ![OLD, new].contains(id)).unwrap();
    three.net.cut(third, OLD);
    hand_to(&three, new).await;
    until(
        "the old leader steps down knowing no leader",
        Duration::from_secs(30),
        || async {
            let s = &three.member(OLD).store;
            !s.believes_leader() && s.known_leader().is_none()
        },
    )
    .await;
    // More than a confirmation period: its streams have seen the loss, and wait.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let early = tokio::time::timeout(Duration::from_millis(10), down.message()).await;
    assert!(
        early.is_err(),
        "the stream ended knowing no leader: {early:?}"
    );
    three.net.heal();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("the stream ends within its bound")
        {
            Ok(Some(m)) => {
                synced.apply(m).unwrap();
            }
            Ok(None) => panic!("ended without a status"),
            Err(s) => break s,
        }
    };
    let get = |k| {
        end.metadata()
            .get(k)
            .map(|v| v.to_str().unwrap().to_owned())
    };
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert_eq!(get(NOT_LEADER).as_deref(), Some("1"), "{end:?}");
    // The leader it learnt: `new`, unless leadership moved again on the heal.
    let named = three.leader_id_but(&[OLD]).await;
    assert!(
        [new, named]
            .map(|id| Some(three.front(id).to_string()))
            .contains(&get(LEADER_ADDRESS)),
        "{end:?}"
    );
}
/// The API of member `id`, on plain HTTP whose every request is the administrator's (as
/// `serve_tls` marks a connection whose client proved a stored key), its consoles reached through
/// its controller's links, whether it leads as its controller sees it.
async fn api_of(three: &Three, id: NodeId) -> SocketAddr {
    let app = api_app(three, id);
    let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), 0))
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(axum::serve(l, app).into_future());
    addr
}

/// The router of [`api_of`], every request the administrator's.
fn api_app(three: &Three, id: NodeId) -> axum::Router {
    use torngat_apiserver::{ConsoleError, Consoles};
    let m = three.member(id);
    let links = m.ctl.links.clone();
    let open_links = links.clone();
    let error = |e: torngat_controller::links::LinkError| ConsoleError::Failed(e.to_string());
    let consoles = Consoles::new(
        move |node, uid, bytes| {
            let links = links.clone();
            async move {
                links
                    .console_output(node.uid, uid, bytes)
                    .await
                    .map_err(error)
            }
        },
        move |node, uid, write| {
            let links = open_links.clone();
            async move {
                links.open_console(node.uid, uid, write).await.map_err(|e| {
                    match e {
                        // Not connected to this controller (yet).
                        torngat_controller::links::LinkError::NotConnected => {
                            ConsoleError::Unreachable
                        }
                        e => error(e),
                    }
                })
            }
        },
    );
    let state = torngat_apiserver::AppState {
        seam: m.ctl.seam.clone(),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new().unwrap(),
        ca_hash: three.ca.hash(),
        cluster: torngat_store::ClusterUid::from_bytes([7; 16]),
        backup: torngat_apiserver::Backup::new(|| async { Ok(None) }),
        uploads: None,
        consoles,
        leader: Leader::new(m.store.clone(), records()).with_ports(three.port, 8443),
        current: m.ctl.current.clone(),
        runs: torngat_apiserver::Runs::Services,
        places: torngat_apiserver::places::Places::default(),
        loads: torngat_apiserver::load::Loads::default(),
        formulas: torngat_apiserver::Formulas::default(),
        on_nodes: m.ctl.on_nodes.clone(),
    };
    torngat_apiserver::testing::both_sides(state)
        .layer(axum::Extension(torngat_apiserver::testing::admin()))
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

/// A leader cut off from its peers and from the node, its API still reached: a console ends long
/// before that controller knows that it lost the lead (up to its grace), and not by the node's
/// word, so with close code 1012, not 1000.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_of_a_cut_off_leader_is_not_closed_by_the_node() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cut_off = "the console was cut off: open the session again";
    let (apis, leader) = consoles_of_a_node(&three, dir.path()).await;
    let mut ws = console_at(apis[&leader]).await.unwrap();
    assert_eq!(read_until(&mut ws, "console of").await, None);
    let cut = Instant::now();
    three.cut(leader, Mode::Suspended);
    let next = futures::StreamExt::next(&mut ws);
    let end = tokio::time::timeout(Duration::from_secs(30), next).await;
    let Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(close))))) = end else {
        panic!("no close: {end:?}");
    };
    let after = cut.elapsed();
    assert_eq!(u16::from(close.code), 1012, "{close:?}, {after:?}");
    let why = [cut_off, torngat_apiserver::NO_LONGER_LEADS];
    assert!(why.contains(&close.reason.as_str()), "{close:?}");
}

/// The API of each member, the agent of `n1` with its files in `dir`, its instance `vm-1`
/// running, and the leader that serves it.
async fn consoles_of_a_node(
    three: &Three,
    dir: &std::path::Path,
) -> (BTreeMap<NodeId, SocketAddr>, NodeId) {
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
        apis.insert(id, api_of(three, id).await);
    }
    let cfg = three.node("n1", 1, dir).await;
    let runtime = FakeRuntime::default();
    let _runs_on = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let leader = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    (apis, leader)
}

/// PR 8b, case 21 with a real agent: a console session opened at the leader that serves the node
/// ends, with close code 1012, once that controller no longer leads; once the node is served by
/// the new leader, a session opens there and shows the guest's output again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_ends_with_its_leader() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let (apis, old) = consoles_of_a_node(&three, dir.path()).await;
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

// ---------------------------------------------------------------------------------------------
// Spec 4.6 cases 5, 9, 10, 11, 12 (#249): a call the leader check admits, at a controller that
// stops leading before the call is done.

/// A pool of `node` in the platform scope; its record as written.
async fn pool_of(three: &Three, name: &str, node: &str) -> serde_json::Value {
    let o = json!({
        "metadata": {"name": name, "scope": torngat_api::Scope::Platform,
                     "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"node": node, "driver": "lvm", "source": "data"},
        "status": {"node_uid": common::node_uid(node)},
    });
    three
        .write(
            &keys::storage_pool(&n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
    o
}

/// A volume of the project, placed in `pool` and in use by an instance: its node may have its key.
async fn volume_in(three: &Three, name: &str, pool: &serde_json::Value) -> Uuid {
    // A key is made only in a project that is there.
    torngat_apiserver::testing::write_project(&three.leader().await, "acme", "web").await;
    let (uid, user) = (Uuid::now_v7(), Uuid::now_v7());
    let node = pool["spec"]["node"].as_str().unwrap();
    let o = json!({
        "metadata": {"name": name, "scope": scope(), "uid": uid, "generation": 1},
        "spec": {"volume_type": "fast", "size_gib": 1},
        "status": {"phase": "placed",
                   "pool": {"name": pool["metadata"]["name"], "uid": pool["metadata"]["uid"]},
                   "attached_to": user, "epoch": 1,
                   "grants": common::grants(node, Some(user))},
    });
    three
        .write(
            &keys::volume(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
    uid
}

type ControlClient = torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>;

/// The key of volume `name` (`uid`), as `c` is answered.
async fn pull_key(c: &mut ControlClient, name: &str, uid: Uuid) -> Result<Vec<u8>, tonic::Status> {
    c.get_volume_key(torngat_proto::v1::VolumeKeyRequest {
        org: "acme".into(),
        project: "web".into(),
        name: name.into(),
        uid: uid.to_string(),
        epoch: 1,
    })
    .await
    .map(|r| r.into_inner().key)
}

/// Whether member `id` has applied a value at `key` (its own copy, not linearizable).
fn applied(three: &Three, id: NodeId, key: &torngat_store::Key) -> bool {
    three
        .member(id)
        .store
        .local_dump()
        .unwrap()
        .iter()
        .any(|(k, _)| k == key)
}

/// Case 12, key pull: a volume key asked of the leader, admitted by its leader check, whose
/// leadership is lost after the call's reads and its write of the key's record (committed: the
/// next leader has it) and before the key is given: the call gives nothing. Asked again of the
/// next leader, the record made then gives the key.
///
/// The leader's state machine is held back (`Store::stall_apply_until`), so that the call waits in
/// its write, committed by the others, while the leader is cut from them; it applies the write
/// after, and only the confirmation of its leadership stands between that and the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_pull_cut_by_a_leader_change_gives_nothing() {
    let mut three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let old = three.leader_id_but(&[]).await;
    // The leader's controller on a handle whose write bound is out of this test's reach: with the
    // store's (10 s), an apply a busy disk held for 3 s past the stall below came after the write
    // had given up, and the confirmation was never asked (#139).
    let store = three.member(old).store.clone();
    three.members.get_mut(&old).unwrap().store =
        store.with_timeouts(torngat_store::READ_TIMEOUT, Duration::from_secs(60));
    three.restart(old).await;
    // Quiet: nothing written from here on but what the test writes.
    three.stop_schedulers();
    let cfg = three.node("n1", old, dir.path()).await;
    let pool = pool_of(&three, "n1-data", "n1").await;
    let a = volume_in(&three, "a", &pool).await;
    let b = volume_in(&three, "b", &pool).await;
    assert_eq!(three.leader_id_but(&[]).await, old, "the leader moved");
    let connector = torngat_agent::Connector::new(&cfg).unwrap();
    let mut c = connector
        .at(&three.front(old).to_string())
        .connect()
        .await
        .unwrap();
    // The project's key is made with the first volume's: `b`'s call writes one record, its own.
    pull_key(&mut c, "a", a).await.unwrap();

    let leader = three.member(old).store.clone();
    // Room for a slow runner to see the write committed and cut the leader. The call outlives the
    // stall: its write waits for the apply within its bound (above), and the node's HTTP/2
    // keepalive is answered by the server's transport meanwhile.
    let released = Instant::now() + Duration::from_secs(7);
    leader.stall_apply_until(released).unwrap();
    let call = tokio::spawn(async move { pull_key(&mut c, "b", b).await });
    let record = keys::volume_key(b).unwrap();
    let others: Vec<NodeId> = (1..=3).filter(|id| *id != old).collect();
    until(
        "the key's record committed",
        Duration::from_secs(5),
        || async { others.iter().any(|id| applied(&three, *id, &record)) },
    )
    .await;
    // Not applied on the leader yet: the call still waits in its write.
    assert!(
        !applied(&three, old, &record),
        "applied on the leader before it was cut"
    );
    three.net.isolate(old);
    assert!(
        Instant::now() < released,
        "the leader was cut after its stall: nothing was tested"
    );
    let got = tokio::time::timeout(Duration::from_secs(20), call)
        .await
        .expect("an answer within its bounds")
        .unwrap();
    // Not `expect_err`: a key is never printed, even a test's.
    let Err(s) = got else {
        panic!("a deposed leader gave a volume key");
    };
    assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
    assert!(
        applied(&three, old, &record),
        "the write was applied: only the confirmation refused ({s:?})"
    );

    // Tried again, at the next leader: the record made then gives the key.
    let next = three.leader_id_but(&[old]).await;
    let mut c = connector
        .at(&three.front(next).to_string())
        .connect()
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let key = loop {
        match pull_key(&mut c, "b", b).await {
            Ok(k) => break k,
            Err(s) if s.code() == tonic::Code::Unavailable && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(s) => panic!("{s:?}"),
        }
    };
    assert_eq!(key.len(), 32);
}

/// A `Sync` stream of `synced` at `c`, once it gives its first message (applied): the leader's
/// index serves once built and confirmed, and says "retry" until then.
async fn first_message(
    c: &mut ControlClient,
    synced: &mut torngat_agent::Synced,
) -> tonic::Streaming<torngat_proto::v1::SyncDown> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let opened = async {
            let mut down = c
                .sync(tokio_stream::iter(synced.open()))
                .await?
                .into_inner();
            let first = down.message().await?;
            Ok::<_, tonic::Status>((down, first))
        };
        match opened.await {
            Ok((down, Some(first))) => {
                synced.apply(first).unwrap();
                return down;
            }
            Ok((_, None)) => panic!("a stream ended before its first message"),
            Err(s)
                if [tonic::Code::Unavailable, tonic::Code::ResourceExhausted]
                    .contains(&s.code())
                    && Instant::now() < deadline =>
            {
                tokio::time::sleep(retry_hint(&s)).await;
            }
            Err(s) => panic!("{s:?}"),
        }
    }
}

/// Case 5: the leader's answer to a comparison is cut by a leader change (here a node that reads
/// slowly, so that most of the answer is still to be sent when leadership moves): the deposed
/// leader sends nothing more of it, no `Compared`, and ends the stream as a controller that does
/// not lead. The node's handlers get nothing from the part it took (its lists stay `None`); the
/// next leader's comparison is complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_cut_by_a_leader_change_stops_nothing() {
    use torngat_proto::v1::sync_down::Msg;
    let three = Three::form().await;
    three.stop_schedulers();
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    // About 8 MB of answer (400 messages of about 20 KiB): well over what the transport holds
    // for a node that does not read, about 3 MB: the client's HTTP/2 stream window (2 MiB), the
    // server's HTTP/2 send buffer (400 KiB) and `SEND_QUEUE` (16) messages. The bulk is in the
    // labels (64, at the longest key and value), which the node gets: user data is not sent to
    // nodes (`for_node`), so 200 instances of 60 KiB of it made 200 small messages, all held by
    // the transport, `Compared` included, before the leader changed (#139). Measured with the
    // gate suspended after 3 s: 98 of the 400 had passed it.
    const MANY: usize = 400;
    let labels: serde_json::Map<String, serde_json::Value> = (0..64)
        .map(|i| {
            (
                format!("k{i:02}-{}", "k".repeat(59)),
                json!("v".repeat(255)),
            )
        })
        .collect();
    for k in 0..MANY {
        let o = json!({
            "metadata": {"name": format!("vm-{k}"), "scope": scope(), "uid": Uuid::now_v7(),
                         "generation": 2, "labels": labels},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "scheduled"},
        });
        three
            .write(
                &keys::instance(&scope(), &n(&format!("vm-{k}"))).unwrap(),
                serde_json::to_vec(&o).unwrap(),
            )
            .await;
    }
    let old = three.leader_id_but(&[]).await;
    let connector = torngat_agent::Connector::new(&cfg).unwrap();
    let mut c = connector
        .at(&three.front(old).to_string())
        .connect()
        .await
        .unwrap();
    let mut synced = torngat_agent::Synced::new();
    let mut down = first_message(&mut c, &mut synced).await;
    // Mid-answer: one `Put` taken, then the node reads nothing while leadership moves.
    let put = down.message().await.unwrap().unwrap();
    assert!(matches!(put.msg, Some(Msg::Put(_))), "{put:?}");
    synced.apply(put).unwrap();
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    let deposed = || async { !three.member(old).store.believes_leader() };
    until(
        "the old leader knows it does not lead",
        Duration::from_secs(20),
        deposed,
    )
    .await;
    // And stays deposed: cut from the others, it cannot be elected again. A leader whose transfer
    // is not taken over within an election timeout steps down and starts an election of its own
    // (openraft), which on a slow runner it can win after the next leader took over: then it leads
    // again, and its answer goes on (CI: the whole answer, or its `Compared`).
    three.net.isolate(old);
    until(
        "the old leader is cut off deposed",
        Duration::from_secs(20),
        deposed,
    )
    .await;
    let mut taken = 1;
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("the stream ends")
        {
            Ok(Some(m)) => {
                assert!(
                    !matches!(m.msg, Some(Msg::Compared(_))),
                    "a deposed leader completed its comparison"
                );
                synced.apply(m).unwrap();
                taken += 1;
            }
            Ok(None) => panic!("ended without a status"),
            Err(s) => break s,
        }
    };
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert_eq!(
        end.metadata().get(NOT_LEADER).map(|v| v.to_str().unwrap()),
        Some("1"),
        "{end:?}"
    );
    assert!(taken < MANY, "{taken} of {MANY} sent: nothing was cut");
    assert_eq!(synced.lists(), None, "the handlers get nothing from it");
    // The next leader's comparison is complete (`new`, or the other one if it took over since).
    let next = three.leader_id_but(&[old]).await;
    let mut c = connector
        .at(&three.front(next).to_string())
        .connect()
        .await
        .unwrap();
    let mut down = first_message(&mut c, &mut synced).await;
    while !synced.due() {
        let m = tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("a complete comparison")
            .unwrap()
            .expect("the stream ended before its comparison");
        synced.apply(m).unwrap();
    }
    assert_eq!(synced.lists().unwrap().instances.len(), MANY);
}

/// Spec 7c, cases 6 and 7: a rolling update across leader changes. Three controllers, one of the
/// next release (2, which also speaks 1) and one that announces none (this release with its
/// numbers set to none: as a node at 1 sees a controller before numbers, not that release
/// itself), the third of this one; a node of this release with a running instance. Leadership
/// moves to the
/// controller at 2 (the node one number older), to the one at "none" (the node one number newer)
/// and back: the node gets a session each time, its instance is never stopped or started again,
/// and its record's number stays 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_keeps_its_instances_across_leaders_of_two_numbers() {
    let mut three = Three::form().await;
    three
        .restart_speaking(2, Speaks { own: 2, oldest: 1 })
        .await;
    three.restart_speaking(3, Speaks::NONE).await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 running", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    let number = || async {
        let key = keys::node(&n("n1")).unwrap();
        let v = three.leader().await.get(&key).await.ok()??;
        let o: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
        o["status"]["control_protocol"].as_u64()
    };
    for to in [2, 3, 1] {
        hand_to(&three, to).await;
        until(
            &format!("served by m{to}"),
            Duration::from_secs(30),
            || async {
                three
                    .member(to)
                    .ctl
                    .links
                    .stream_of(common::node_uid("n1"))
                    .is_some()
            },
        )
        .await;
        assert_eq!(number().await, Some(1), "after m{to}");
        assert!(running(&runtime, uid).await, "after m{to}");
        assert_eq!(runtime.starts(uid), 1, "never started again (m{to})");
    }
}

/// The status of instance `name` as the leader has it now (`None` while it cannot tell).
async fn status_of(three: &Three, name: &str) -> Option<serde_json::Value> {
    let key = keys::instance(&scope(), &n(name)).unwrap();
    let v = three.leader().await.get(&key).await.ok()??;
    let o: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
    Some(o["status"].clone())
}

/// Case 9: a report in flight when leadership moves (here the node's report that it stopped an
/// instance, held on its way to the leader, which is then deposed and gone) is lost; the node
/// makes it again in its session with the next leader, which writes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_lost_in_a_leader_change_is_made_again() {
    let three = Three::form().await;
    let dir = TempDir::new().unwrap();
    let cfg = three.node("n1", 1, dir.path()).await;
    let runtime = FakeRuntime::default();
    let _a = agent(cfg, &runtime);
    let uid = three.instance("vm-1", "n1").await;
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    until("vm-1 reported running", Duration::from_secs(20), || async {
        status_of(&three, "vm-1")
            .await
            .is_some_and(|s| s["phase"] == "running" && s["observed_generation"] == 2)
    })
    .await;
    until("the list kept", Duration::from_secs(10), || async {
        kept_list(dir.path()).len() == 3
    })
    .await;
    // From now on the leader hears nothing from the node, which still hears it.
    three.member(old).gate.set(Mode::Deaf);
    let stop = json!({
        "metadata": {"name": "vm-1", "scope": scope(), "uid": uid, "generation": 3},
        "spec": {"vcpus": 1, "memory_mib": 64, "power_state": "stopped"},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "running", "observed_generation": 2},
    });
    three
        .write(
            &keys::instance(&scope(), &n("vm-1")).unwrap(),
            serde_json::to_vec(&stop).unwrap(),
        )
        .await;
    // The node acts on it, and its report goes out, held.
    until(
        "vm-1 stopped on the node",
        Duration::from_secs(10),
        || async { !running(&runtime, uid).await },
    )
    .await;
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    // The deposed leader is gone, with what it was never given.
    three.member(old).gate.set(Mode::Closed);
    assert_eq!(
        status_of(&three, "vm-1").await.unwrap()["observed_generation"],
        2,
        "the report reached the old leader"
    );
    until(
        "the report made again, to the next leader",
        Duration::from_secs(30),
        || async {
            status_of(&three, "vm-1")
                .await
                .is_some_and(|s| s["phase"] == "stopped" && s["observed_generation"] == 3)
        },
    )
    .await;
    assert_eq!(runtime.starts(uid), 1);
}

const GIB: u64 = 1 << 30;

/// How often each member's controller cleans up its uploads in these tests.
const UPLOADS_EVERY: Duration = Duration::from_millis(200);

/// Node `n1`'s agent, first dialing member 1, keeping its list in `dir`, with file storage under
/// `root` and `tool` for its imports; once its pool `data` is ready, in the volume type `fast`.
async fn storage_node<T: torngat_agent::import::ImageTool>(
    three: &Three,
    dir: &std::path::Path,
    root: &std::path::Path,
    tool: T,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    let cfg = three.node("n1", 1, dir).await;
    std::fs::create_dir(root.join("data")).unwrap();
    let a = tokio::spawn(torngat_agent::run_with(
        cfg,
        FakeRuntime::default(),
        torngat_agent::storage::FileDriver::new(root, 8 * GIB, false),
        torngat_agent::storage::FakeCrypt::default(),
        tool,
        torngat_agent::net::Off,
        None,
    ));
    pool_of(three, "data", "n1").await;
    until("the pool ready", Duration::from_secs(30), || async {
        let key = keys::storage_pool(&n("data")).unwrap();
        let Ok(Some(v)) = three.leader().await.get(&key).await else {
            return false;
        };
        let p: torngat_api::storage::StoragePool = serde_json::from_slice(&v.value).unwrap();
        p.status.ready
    })
    .await;
    let t = json!({
        "metadata": {"name": "fast", "scope": torngat_api::Scope::Platform,
                     "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"pools": ["data"]},
        "status": null,
    });
    three
        .write(
            &keys::volume_type(&n("fast")).unwrap(),
            serde_json::to_vec(&t).unwrap(),
        )
        .await;
    a
}

/// A platform image `name` of the file at `url` (`None`: uploaded), its checksum that of `disk`.
fn image_of(name: &str, url: Option<&str>, disk: &[u8]) -> torngat_api::image::Image {
    serde_json::from_value(json!({
        "metadata": {"name": name, "scope": torngat_api::Scope::Platform,
                     "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"source": {"url": url, "checksum": {"sha256": torngat_pki::hex_sha256(disk)}},
                 "volume_type": "fast"},
        "status": {},
    }))
    .unwrap()
}

fn image_key(name: &str) -> torngat_store::Key {
    keys::image(&torngat_api::Scope::Platform, &n(name)).unwrap()
}

/// Image `name` as the leader has it now, and its revision (`None` while it cannot tell).
async fn image_now(three: &Three, name: &str) -> Option<(torngat_api::image::Image, u64)> {
    let v = three.leader().await.get(&image_key(name)).await.ok()??;
    Some((serde_json::from_slice(&v.value).unwrap(), v.revision))
}

/// Writes `image` at the leader if its record is still at `revision`; whether it was.
async fn write_image_at(three: &Three, image: &torngat_api::image::Image, revision: u64) -> bool {
    let put = three
        .leader()
        .await
        .put(
            image_key(image.metadata.name.as_str()),
            serde_json::to_vec(image).unwrap(),
            Precondition::Revision(revision),
        )
        .await;
    put.is_ok()
}

/// The fake image tool, whose downloads wait until they are let go; it counts them, by URL.
#[derive(Clone, Default)]
struct HeldDownloads {
    fake: torngat_agent::import::FakeImageTool,
    go: Arc<watch::Sender<bool>>,
    started: Arc<std::sync::Mutex<BTreeMap<String, u32>>>,
}

impl HeldDownloads {
    fn started(&self, url: &str) -> u32 {
        self.started.lock().unwrap().get(url).copied().unwrap_or(0)
    }
}

impl torngat_agent::import::ImageTool for HeldDownloads {
    async fn length(
        &self,
        url: &str,
        reach: torngat_agent::fetch::Reach,
        max: u64,
    ) -> Result<u64, String> {
        self.fake.length(url, reach, max).await
    }

    async fn download(
        &self,
        url: &str,
        reach: torngat_agent::fetch::Reach,
        max: u64,
        length: u64,
        checksum: &torngat_api::image::Checksum,
        out: &mut tokio::fs::File,
    ) -> Result<(), String> {
        *self.started.lock().unwrap().entry(url.into()).or_default() += 1;
        let _ = self.go.subscribe().wait_for(|go| *go).await;
        self.fake
            .download(url, reach, max, length, checksum, out)
            .await
    }

    async fn qcow2_size(&self, task: Uuid, src: &std::path::Path, len: u64) -> Result<u64, String> {
        self.fake.qcow2_size(task, src, len).await
    }

    async fn convert(
        &self,
        task: Uuid,
        src: &std::path::Path,
        len: u64,
        format: torngat_api::image::ImageFormat,
        dst: &std::path::Path,
    ) -> Result<(), String> {
        self.fake.convert(task, src, len, format, dst).await
    }

    async fn stop(&self, task: Uuid) {
        self.fake.stop(task).await;
    }
}

/// How long an import may go without progress (the controller's `images::PROGRESS_DEADLINE`).
const PROGRESS_DEADLINE: Duration = Duration::from_secs(15 * 60);

/// What an import that did not move on for that long is told.
const NO_PROGRESS: &str = "the import stopped: no progress for 15 minutes";

/// Case 10: URL imports under way on a node when leadership moves. The node's steps start again
/// in its session with the next leader, and `a` is imported there. The next leader counts the
/// 15 minutes without progress from the progress time stored, not from when it took over: `b`,
/// whose last progress is stored as almost 15 minutes old, fails within seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_goes_on_under_the_next_leader() {
    let three = Three::form().await;
    let (dir, root) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let tool = HeldDownloads::default();
    let disk: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    let (url_a, url_b) = ("https://cloud.example/a.raw", "https://cloud.example/b.raw");
    for url in [url_a, url_b] {
        tool.fake
            .files
            .lock()
            .unwrap()
            .insert(url.into(), disk.clone());
    }
    let _a = storage_node(&three, dir.path(), root.path(), tool.clone()).await;
    for (name, url) in [("a", url_a), ("b", url_b)] {
        let i = image_of(name, Some(url), &disk);
        three
            .write(&image_key(name), serde_json::to_vec(&i).unwrap())
            .await;
    }
    until("both downloads begun", Duration::from_secs(30), || async {
        tool.started(url_a) == 1 && tool.started(url_b) == 1
    })
    .await;
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    three
        .served_by_leader("n1", &[old], Duration::from_secs(30))
        .await;
    // `b`, still importing: its last progress stored as almost 15 minutes old (nothing reports
    // while it waits), written once the next leader leads, so that only it can fail `b`, from
    // what is stored and not from when it took over.
    let (mut b, revision) = image_now(&three, "b").await.unwrap();
    assert_eq!(b.status.phase, torngat_api::image::ImagePhase::Importing);
    let almost = PROGRESS_DEADLINE - Duration::from_secs(8);
    b.status.progress_time = Some(OffsetDateTime::now_utc() - almost);
    assert!(
        write_image_at(&three, &b, revision).await,
        "b changed meanwhile"
    );
    until(
        "a's download begun again",
        Duration::from_secs(20),
        || async { tool.started(url_a) >= 2 },
    )
    .await;
    until("b failed", Duration::from_secs(30), || async {
        image_now(&three, "b").await.is_some_and(|(i, _)| {
            i.status.phase == torngat_api::image::ImagePhase::Failed
                && i.status.message.as_deref() == Some(NO_PROGRESS)
        })
    })
    .await;
    tool.go.send_replace(true);
    until("a imported", Duration::from_secs(30), || async {
        image_now(&three, "a")
            .await
            .is_some_and(|(i, _)| i.status.phase == torngat_api::image::ImagePhase::Ready)
    })
    .await;
}

/// Case 11: an image uploaded to the leader, whose import has not begun when leadership moves
/// (the upload is a file on that controller, the stated gap until the storage release): the next
/// leader starts its import, which cannot read the upload there and fails at once, with a plain
/// message that names no controller. The image must be uploaded again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_left_on_another_controller_fails_with_a_plain_message() {
    use torngat_api::image::ImagePhase;
    let three = Three::form().await;
    let (dir, root) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let _a = storage_node(
        &three,
        dir.path(),
        root.path(),
        torngat_agent::import::FakeImageTool::default(),
    )
    .await;
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    // Its passes stopped: it does not begin the import before leadership moves.
    three.member(old).tasks[0].abort();
    let disk: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut up = image_of("up", None, &disk);
    three
        .write(&image_key("up"), serde_json::to_vec(&up).unwrap())
        .await;
    // Received by the leader's API, kept on its disk.
    let uploads = uploads_of(&three, old);
    uploads
        .put_part(up.metadata.uid, 1, &disk[..])
        .await
        .unwrap();
    let len = uploads
        .finish(up.metadata.uid, &up.spec.source.checksum, GIB)
        .await
        .unwrap();
    up.status.uploaded = true;
    up.status.download_bytes = Some(len);
    three
        .write(&image_key("up"), serde_json::to_vec(&up).unwrap())
        .await;
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    // The upload is on the old leader's disk only: the next leader cannot open it.
    let opened = |id: NodeId| {
        let uploads = uploads_of(&three, id);
        async move { uploads.open(up.metadata.uid, 0).await.is_ok() }
    };
    assert!(opened(old).await, "the upload is kept by the old leader");
    assert!(!opened(new).await, "the next leader has the upload");
    // The node's first read at the next leader fails the import, at once.
    let deadline = Instant::now() + Duration::from_secs(30);
    let failed = loop {
        if let Some((i, _)) = image_now(&three, "up").await {
            match i.status.phase {
                ImagePhase::Ready => panic!("imported without its upload"),
                ImagePhase::Failed => break i,
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "the import did not fail");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // Plain: it names no controller, and promises no retry (the import is failed).
    assert_eq!(
        failed.status.message.as_deref(),
        Some("the upload could not be read")
    );
}

// ---------- #443: every controller removes the upload data it holds ----------

/// Member `id`'s image uploads (its own disk).
fn uploads_of(three: &Three, id: NodeId) -> torngat_uploads::Uploads {
    three.kept.lock().unwrap()[&id].clone()
}

/// Whether member `id` holds anything of the upload of image `uid`: a part or the finished file.
/// For a check while nothing removes it; a wait on its removal takes `holds_nothing`.
async fn holds(three: &Three, id: NodeId, uid: Uuid) -> bool {
    let uploads = uploads_of(three, id);
    !uploads.parts(uid).await.unwrap().is_empty() || uploads.open(uid, 0).await.is_ok()
}

/// Whether member `id` holds nothing of the upload of image `uid` any more, for a wait on its
/// clean-up. The clean-up removes the upload's directory while `parts` may be listing it: a part
/// listed then gone before it is looked at is `NotFound` (#225), and the wait asks again (`parts`
/// takes a directory gone for no parts). Any other error fails the test.
async fn holds_nothing(three: &Three, id: NodeId, uid: Uuid) -> bool {
    let uploads = uploads_of(three, id);
    match uploads.parts(uid).await {
        Ok(parts) => parts.is_empty() && uploads.open(uid, 0).await.is_err(),
        Err(torngat_uploads::UploadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            false
        }
        // Said while the clean-up is at it.
        Err(torngat_uploads::UploadError::Removing) => false,
        Err(e) => panic!("the parts cannot be listed: {e}"),
    }
}

/// Deletes image `name` at the leader, again while leadership moves (an image with no node is
/// deleted from the store at once, as the API does).
async fn delete_image(three: &Three, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while let Err(e) = three
        .leader()
        .await
        .delete(image_key(name), Precondition::None)
        .await
    {
        assert!(Instant::now() < deadline, "{e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An uploaded image `name` of `disk`, pending, written at the leader, and part 1 of it (the first
/// half) received by the leader's API (kept on its disk): the leader's id and the image.
async fn parts_on_the_leader(
    three: &Three,
    name: &str,
    disk: &[u8],
) -> (NodeId, torngat_api::image::Image) {
    let up = image_of(name, None, disk);
    three
        .write(&image_key(name), serde_json::to_vec(&up).unwrap())
        .await;
    let a = three.leader_id_but(&[]).await;
    uploads_of(three, a)
        .put_part(up.metadata.uid, 1, &disk[..disk.len() / 2])
        .await
        .unwrap();
    (a, up)
}

/// #443 (T1), the issue's third leftover: parts received by a controller that then no longer
/// leads go from its disk once the image is deleted under the next leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parts_on_a_former_leader_go_when_the_image_is_deleted() {
    let three = Three::form().await;
    let _recorders = recorders(&three);
    let (a, up) = parts_on_the_leader(&three, "up", b"some parts").await;
    let b = (1..=3).find(|id| *id != a).unwrap();
    hand_to(&three, b).await;
    delete_image(&three, "up").await;
    until(
        "the former leader's parts removed",
        Duration::from_secs(20),
        || holds_nothing(&three, a, up.metadata.uid),
    )
    .await;
}

/// #443 (T2), the issue's second leftover (case 11 above, to its end): the upload a former leader
/// finished goes from its disk once the import under the next leader failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_on_a_former_leader_goes_when_the_import_fails() {
    use torngat_api::image::ImagePhase;
    let three = Three::form().await;
    let _recorders = recorders(&three);
    let (dir, root) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let _a = storage_node(
        &three,
        dir.path(),
        root.path(),
        torngat_agent::import::FakeImageTool::default(),
    )
    .await;
    let old = three
        .served_by_leader("n1", &[], Duration::from_secs(20))
        .await;
    // Its passes stopped: it does not begin the import before leadership moves.
    three.member(old).tasks[0].abort();
    let disk: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut up = image_of("up", None, &disk);
    three
        .write(&image_key("up"), serde_json::to_vec(&up).unwrap())
        .await;
    let uploads = uploads_of(&three, old);
    uploads
        .put_part(up.metadata.uid, 1, &disk[..])
        .await
        .unwrap();
    let len = uploads
        .finish(up.metadata.uid, &up.spec.source.checksum, GIB)
        .await
        .unwrap();
    up.status.uploaded = true;
    up.status.download_bytes = Some(len);
    three
        .write(&image_key("up"), serde_json::to_vec(&up).unwrap())
        .await;
    let new = (1..=3).find(|id| *id != old).unwrap();
    hand_to(&three, new).await;
    until("the import failed", Duration::from_secs(30), || async {
        image_now(&three, "up")
            .await
            .is_some_and(|(i, _)| i.status.phase == ImagePhase::Failed)
    })
    .await;
    until(
        "the former leader's upload removed",
        Duration::from_secs(20),
        || holds_nothing(&three, old, up.metadata.uid),
    )
    .await;
}

/// A control for member `id`'s clean-up: a part of image `name` on its disk, the image deleted,
/// then waits until `id` removed the part (its clean-up ran and read past the delete).
async fn a_control_goes(three: &Three, id: NodeId, name: &str) {
    let control = image_of(name, None, b"control");
    three
        .write(&image_key(name), serde_json::to_vec(&control).unwrap())
        .await;
    uploads_of(three, id)
        .put_part(control.metadata.uid, 1, &b"control"[..])
        .await
        .unwrap();
    delete_image(three, name).await;
    until(
        &format!("m{id} removed the control {name}"),
        Duration::from_secs(20),
        || holds_nothing(three, id, control.metadata.uid),
    )
    .await;
}

/// #443 (T3), the safety rule (owner's decision Q373 a): the parts of a pending image stay on the
/// controller that took them while another leads, through several clean-ups on every member; when
/// the lead comes back, the rest is sent there, the upload is finished and the image imported. In
/// each direction a control upload on the same member, of an image deleted meanwhile, is removed
/// first: its clean-up ran (and read) while the pending one stayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_upload_survives_a_change_of_leader_both_ways() {
    use torngat_api::image::ImagePhase;
    let three = Three::form().await;
    let _recorders = recorders(&three);
    let (dir, root) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let _n = storage_node(
        &three,
        dir.path(),
        root.path(),
        torngat_agent::import::FakeImageTool::default(),
    )
    .await;
    let disk: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let (a, mut up) = parts_on_the_leader(&three, "up", &disk).await;
    let uid = up.metadata.uid;
    let b = (1..=3).find(|id| *id != a).unwrap();
    hand_to(&three, b).await;
    // Several clean-ups on every member (each every `UPLOADS_EVERY`), all of them reading.
    tokio::time::sleep(UPLOADS_EVERY * 10).await;
    a_control_goes(&three, a, "control-1").await;
    assert_eq!(
        uploads_of(&three, a).parts(uid).await.unwrap().len(),
        1,
        "the part left on the former leader"
    );
    hand_to(&three, a).await;
    tokio::time::sleep(UPLOADS_EVERY * 5).await;
    a_control_goes(&three, a, "control-2").await;
    assert_eq!(
        uploads_of(&three, a).parts(uid).await.unwrap().len(),
        1,
        "the part kept once it leads again"
    );
    // The rest of the upload, sent to the leader again, and finished there.
    let uploads = uploads_of(&three, a);
    uploads
        .put_part(uid, 2, &disk[disk.len() / 2..])
        .await
        .unwrap();
    let len = uploads
        .finish(uid, &up.spec.source.checksum, GIB)
        .await
        .unwrap();
    assert_eq!(len, disk.len() as u64);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (now, revision) = image_now(&three, "up").await.unwrap();
        up = now;
        up.status.uploaded = true;
        up.status.download_bytes = Some(len);
        if write_image_at(&three, &up, revision).await {
            break;
        }
        assert!(Instant::now() < deadline, "the upload not recorded");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    until("imported", Duration::from_secs(30), || async {
        image_now(&three, "up")
            .await
            .is_some_and(|(i, _)| i.status.phase == ImagePhase::Ready)
    })
    .await;
    until(
        "its upload removed once imported",
        Duration::from_secs(20),
        || holds_nothing(&three, a, uid),
    )
    .await;
}

/// #443 (T4): a controller cut off from the leader removes nothing (it cannot read behind the
/// leader), and removes what is no longer wanted once it can again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_controller_removes_nothing_then_cleans_up() {
    let three = Three::form().await;
    let _recorders = recorders(&three);
    let (a, up) = parts_on_the_leader(&three, "up", b"some parts").await;
    let b = (1..=3).find(|id| *id != a).unwrap();
    hand_to(&three, b).await;
    three.net.isolate(a);
    delete_image(&three, "up").await;
    tokio::time::sleep(UPLOADS_EVERY * 10).await;
    assert!(
        holds(&three, a, up.metadata.uid).await,
        "a cut-off controller removed an upload"
    );
    three.net.heal();
    until(
        "its parts removed once it reads again",
        Duration::from_secs(30),
        || holds_nothing(&three, a, up.metadata.uid),
    )
    .await;
}

/// A controller that does not lead reads the suspensions behind the leader too (#552): an unfinished
/// upload that it holds, long untouched, stays while its image's organization is suspended, and goes
/// once it is untouched for as long after the suspension ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_on_a_controller_that_does_not_lead_outlasts_a_suspension() {
    let three = Three::form().await;
    let _recorders = recorders(&three);
    let web = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let suspension = torngat_store::Key::new("holds", ["orgs", "acme"]).unwrap();
    three.write(&suspension, b"no record".to_vec()).await;
    let mut up = image_of("up", None, b"some parts");
    up.metadata.scope = web.clone();
    let uid = up.metadata.uid;
    let at = keys::image(&web, &n("up")).unwrap();
    three.write(&at, serde_json::to_vec(&up).unwrap()).await;
    let a = three.leader_id_but(&[]).await;
    hand_to(&three, (1..=3).find(|id| *id != a).unwrap()).await;
    let uploads = uploads_of(&three, a);
    uploads.put_part(uid, 1, &b"some"[..]).await.unwrap();
    let days_pass = || {
        let old = std::time::SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        let of = three.uploads.path().join(format!("m{a}"));
        let of = of.join(uid.to_string());
        for path in [of.join("part-00001"), of] {
            // Gone once it is cleaned up.
            if let Ok(file) = std::fs::File::open(path) {
                file.set_modified(old).unwrap();
            }
        }
    };
    days_pass();
    a_control_goes(&three, a, "control").await;
    assert!(holds(&three, a, uid).await, "removed while suspended");
    let leader = three.leader().await;
    leader.delete(suspension, Precondition::None).await.unwrap();
    until(
        "removed after the suspension ends",
        Duration::from_secs(20),
        || {
            days_pass();
            holds_nothing(&three, a, uid)
        },
    )
    .await;
}

/// #443 (T5): a controller that was down while the image of the parts it holds was deleted
/// removes them once it runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_was_down_cleans_up_at_its_start() {
    let mut three = Three::form().await;
    let (a, up) = parts_on_the_leader(&three, "up", b"some parts").await;
    // Its controller stopped (its store's replica goes on).
    for t in &three.member(a).tasks {
        t.abort();
    }
    let b = (1..=3).find(|id| *id != a).unwrap();
    hand_to(&three, b).await;
    delete_image(&three, "up").await;
    tokio::time::sleep(UPLOADS_EVERY * 5).await;
    assert!(holds(&three, a, up.metadata.uid).await);
    three.restart(a).await;
    let _recorder = recorder(&three, a);
    until(
        "its parts removed once it runs again",
        Duration::from_secs(20),
        || holds_nothing(&three, a, up.metadata.uid),
    )
    .await;
}

// ---------- #144 7d-2: the node takes its stream from a voter ----------

/// Sets where nodes take their stream (`leader` or `voters`) through the API's route, at the
/// leader, again while leadership moves.
async fn put_node_streams(three: &Three, streams: &str) {
    use axum::http::StatusCode;
    use tower::ServiceExt;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let leader = three.leader_id_but(&[]).await;
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri("/v1/platform/settings/nodestreams")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "streams": streams }).to_string(),
            ))
            .unwrap();
        let status = api_app(three, leader).oneshot(req).await.unwrap().status();
        if status == StatusCode::OK {
            return;
        }
        assert!(
            status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED,
            "the setting's route answers {status}"
        );
        assert!(Instant::now() < deadline, "the setting not taken: {status}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Node names whose choice among the three voters marked in the list (in Raft id order) is
/// member `id` (`start_of`, as the node chooses).
fn choosing(id: NodeId) -> impl Iterator<Item = String> {
    (0..)
        .map(|i| format!("v{i}"))
        .filter(move |name| torngat_agent::controllers::start_of(name, 3) + 1 == id as usize)
}

/// Whether the list kept in `dir` marks a controller that serves streams.
fn kept_marks(dir: &std::path::Path) -> bool {
    std::fs::read(dir.join(torngat_agent::controllers::LIST_FILE))
        .ok()
        .and_then(|j| serde_json::from_slice::<ControllerList>(&j).ok())
        .is_some_and(|l| l.controllers.iter().any(|c| c.streams))
}

/// The setting `voters`, set through the API, with every member's follower half recorded; the
/// leader, and a follower that serves streams (a probe node's heartbeat is answered there).
struct Voters {
    leader: NodeId,
    follower: NodeId,
    _recorders: Vec<AbortOnDrop>,
    _probe: TempDir,
}

async fn voters(three: &Three) -> Voters {
    let recorders = recorders(three);
    // The API's administrator ([`api_app`]'s requests) is one whose key the store holds.
    torngat_apiserver::testing::write_admin_key(&three.leader().await).await;
    put_node_streams(three, "voters").await;
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let probe = TempDir::new().unwrap();
    raw_client(three, "probe", follower, probe.path()).await;
    Voters {
        leader,
        follower,
        _recorders: recorders,
        _probe: probe,
    }
}

impl Three {
    /// Whether member `id` serves `node`'s `Sync` stream now.
    fn streams(&self, id: NodeId, node: &str) -> bool {
        self.member(id).ctl.sync_stream_of(&n(node)).is_some()
    }

    /// The session of `node` with member `id` (its `Requests` link, a new one per session).
    fn session_of(&self, id: NodeId, node: &str) -> Option<u64> {
        self.member(id).ctl.links.stream_of(common::node_uid(node))
    }
}

/// Node `name`'s agent, keeping its list and fence in `dir`, its ready marker at `ready`.
fn run_node(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
    ready: Option<std::path::PathBuf>,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    tokio::spawn(torngat_agent::run_with(
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
        ready,
    ))
}

/// Node `name`'s agent, first dialing the leader: once it keeps the list that marks the voters
/// (sent in its first comparison, whose session chose with no list yet), its session is cut once,
/// so that the next one chooses from the list.
async fn node_on_voters(
    three: &Three,
    v: &Voters,
    name: &str,
    dir: &std::path::Path,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    let cfg = three.node(name, v.leader, dir).await;
    on_voters(three, v, name, cfg, dir, runtime).await
}

/// [`node_on_voters`], with node `name` enrolled already (its configuration `cfg`).
async fn on_voters(
    three: &Three,
    v: &Voters,
    name: &str,
    cfg: AgentConfig,
    dir: &std::path::Path,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    let a = run_node(cfg, runtime, None);
    until(
        "the kept list marks the voters",
        Duration::from_secs(20),
        || async { kept_marks(dir) },
    )
    .await;
    // The session that took the list ends; the next one (a new link at the leader) chooses.
    let before = three.session_of(v.leader, name);
    three.member(v.leader).gate.cut();
    until(
        "a new session at the leader",
        Duration::from_secs(20),
        || async {
            let now = three.session_of(v.leader, name);
            now.is_some() && now != before
        },
    )
    .await;
    a
}

/// Waits until member `id` holds a session of `node` (its `Requests` link, opened after its
/// stream), and gives it.
async fn session_at(three: &Three, id: NodeId, node: &str) -> Option<u64> {
    until(
        &format!("{node}'s session at m{id}"),
        Duration::from_secs(20),
        || async { three.session_of(id, node).is_some() },
    )
    .await;
    three.session_of(id, node)
}

/// Waits until member `id` serves `node`'s stream.
async fn streamed_by(three: &Three, id: NodeId, node: &str, within: Duration) {
    until(&format!("{node}'s stream on m{id}"), within, || async {
        three.streams(id, node)
    })
    .await;
}

/// A node's stream on the voter its name chooses: that voter serves it, the leader holds its
/// session and no stream of it; an instance placed on it reaches its runtime (served through the
/// voter's stream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_takes_its_stream_from_its_voter() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    assert!(
        !three.streams(v.leader, &name),
        "the leader holds no stream"
    );
    assert!(three.session_of(v.leader, &name).is_some(), "its session");
    let uid = three.instance("i1", &name).await;
    until("the instance runs", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    assert!(three.streams(v.follower, &name));
    a.abort();
}

/// Case 38: while its stream is on a voter, the leader still counts the node live from its
/// heartbeats (which carry no stream there), and the voter never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_keeps_a_node_live_whose_stream_is_elsewhere() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    let session = three.session_of(v.leader, &name);
    // Longer than liveness lasts without a heartbeat.
    let until_t = Instant::now() + torngat_controller::LIVENESS_TIMEOUT + Duration::from_secs(2);
    while Instant::now() < until_t {
        assert!(
            three
                .member(v.leader)
                .ctl
                .live
                .is_live(common::node_uid(&name))
        );
        assert!(
            !three
                .member(v.follower)
                .ctl
                .live
                .is_live(common::node_uid(&name))
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(three.streams(v.follower, &name), "the stream stayed");
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    a.abort();
}

/// Cases 39 and 28: a node started again with a kept list that marks the voters takes its
/// stream from its voter in its first session; that comparison counts as served: the ready marker
/// is written, and the node runs what it is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_served_by_a_comparison_on_a_follower() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let cfg = three.node(&name, v.leader, dir.path()).await;
    let a = on_voters(&three, &v, &name, cfg.clone(), dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    a.abort();
    until(
        "the stream ends with the node",
        Duration::from_secs(20),
        || async { !three.streams(v.follower, &name) },
    )
    .await;
    let uid = three.instance("i1", &name).await;
    let marked = TempDir::new().unwrap();
    let marker = marked.path().join("ready");
    let a = run_node(cfg, &runtime, Some(marker.clone()));
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    until("the ready marker", Duration::from_secs(20), || async {
        marker.exists()
    })
    .await;
    until("the instance runs", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    assert!(!three.streams(v.leader, &name));
    a.abort();
}

/// Case 28: a node restarted takes its stream from its voter again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_node_takes_its_stream_from_its_controller() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let cfg = three.node(&name, v.leader, dir.path()).await;
    let a = on_voters(&three, &v, &name, cfg.clone(), dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    a.abort();
    let a = run_node(cfg, &runtime, None);
    until(
        "a new session at the leader",
        Duration::from_secs(20),
        || async { three.session_of(v.leader, &name).is_some() },
    )
    .await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    assert!(!three.streams(v.leader, &name));
    a.abort();
}

/// A control service that answers every call with what `status` gives (a fake controller, as
/// [`torngat_controller::serve_pointing`] is one), counting the `Sync` calls it got.
#[derive(Clone)]
struct Answering {
    status: Arc<std::sync::Mutex<tonic::Status>>,
    syncs: Arc<std::sync::atomic::AtomicU64>,
    /// `Sync` is never answered (its connection and TLS are).
    hangs: Arc<std::sync::atomic::AtomicBool>,
    /// `Sync` is accepted (its answer's headers sent) and then sends nothing, ever.
    stalls: Arc<std::sync::atomic::AtomicBool>,
}

impl tonic::server::NamedService for Answering {
    const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
}

impl tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for Answering {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        if req.uri().path().ends_with("/Sync") {
            self.syncs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.hangs.load(std::sync::atomic::Ordering::SeqCst) {
                return Box::pin(std::future::pending());
            }
            if self.stalls.load(std::sync::atomic::Ordering::SeqCst) {
                let body = axum::body::Body::from_stream(futures::stream::pending::<
                    Result<tonic::codegen::Bytes, std::io::Error>,
                >());
                let accepted = tonic::codegen::http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(tonic::body::Body::new(body))
                    .unwrap();
                return Box::pin(std::future::ready(Ok(accepted)));
            }
        }
        let status = self.status.lock().unwrap().clone();
        Box::pin(std::future::ready(Ok(status.into_http())))
    }
}

impl Answering {
    fn syncs(&self) -> u64 {
        self.syncs.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn answer(&self, status: tonic::Status) {
        *self.status.lock().unwrap() = status;
    }
}

/// A fake controller in member `id`'s place: its gate relays new connections to an
/// [`Answering`] service, with the controllers' TLS.
async fn answering_at(three: &Three, id: NodeId) -> Answering {
    let fake = Answering {
        status: Arc::new(std::sync::Mutex::new(tonic::Status::unavailable("retry"))),
        syncs: Arc::default(),
        hangs: Arc::default(),
        stalls: Arc::default(),
    };
    let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), 0))
        .await
        .unwrap();
    let back = l.local_addr().unwrap();
    let config = torngat_controller::tls::server_config(
        three.tls.cert.clone(),
        Some(&three.tls.client_ca_pem),
    )
    .unwrap();
    let incoming =
        torngat_controller::tls::incoming(l, config, torngat_controller::CONTROL_HANDSHAKES);
    let service = fake.clone();
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(incoming)
            .await;
    });
    three.member(id).gate.retarget(back);
    three.member(id).gate.cut();
    fake
}

/// `status` marked `key: 1`.
fn marked(mut status: tonic::Status, key: &'static str) -> tonic::Status {
    status
        .metadata_mut()
        .insert(key, tonic::metadata::MetadataValue::from_static("1"));
    status
}

/// Waits until `node`'s stream is on member `leader` after the fake follower `fake` got its
/// `Sync` call: the session that asked there goes on (the same `Requests` link at the leader,
/// for 3 s), and the next session does not dial that follower again (held back).
async fn taken_from_the_leader(
    three: &Three,
    leader: NodeId,
    node: &str,
    fake: &Answering,
    what: &str,
) {
    until(
        &format!("{what}: a Sync at the follower"),
        Duration::from_secs(20),
        || async { fake.syncs() > 0 },
    )
    .await;
    // Its `Requests` link at the leader opens after its stream.
    let session = session_at(three, leader, node).await;
    streamed_by(three, leader, node, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        three.session_of(leader, node),
        session,
        "{what}: the session goes on"
    );
    assert!(three.streams(leader, node), "{what}");
    // A new session: the follower is held back, the stream stays on the leader.
    let syncs = fake.syncs();
    three.member(leader).gate.cut();
    until(
        &format!("{what}: a new session"),
        Duration::from_secs(20),
        || async {
            three
                .session_of(leader, node)
                .is_some_and(|s| Some(s) != session)
                && three.streams(leader, node)
        },
    )
    .await;
    assert_eq!(fake.syncs(), syncs, "{what}: the follower is held back");
}

/// Cases 34, 24 and 12 (Q33 a): a follower that gives no stream, whatever it answers to `Sync`,
/// costs the node only that stream: it is taken from the leader at once in the same session, no
/// hint is followed, no slow wait, and that follower is not chosen again by the next session.
/// One row per answer, a new node each (the fake follower stands in the place of a real one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_that_gives_no_stream_costs_only_that_stream() {
    use torngat_proto::leader::{NOT_CURRENT, RETRY_AFTER};
    let three = Three::form().await;
    let v = voters(&three).await;
    let fake = answering_at(&three, v.follower).await;
    let hinted = hinted_to_the_third(&three, &v);
    let mut busy = tonic::Status::resource_exhausted("too many streams");
    busy.metadata_mut()
        .insert(RETRY_AFTER, "1000".parse().unwrap());
    let rows: Vec<(&str, tonic::Status)> = vec![
        (
            "not current",
            marked(tonic::Status::unavailable("not current"), NOT_CURRENT),
        ),
        ("not the leader, with a hint", hinted),
        (
            "register first",
            tonic::Status::failed_precondition("register first"),
        ),
        ("retry, unmarked", tonic::Status::unavailable("retry")),
        ("its limit", busy),
        (
            "refused",
            tonic::Status::permission_denied("not this node's key"),
        ),
        (
            "no protocol number in common",
            torngat_proto::protocol::refusal(
                Speaks::checked(900, 900).unwrap(),
                Speaks::THIS_RELEASE,
            ),
        ),
    ];
    for ((what, status), name) in rows.into_iter().zip(choosing(v.follower)) {
        fake.answer(status);
        fake.syncs.store(0, std::sync::atomic::Ordering::SeqCst);
        let dir = TempDir::new().unwrap();
        let runtime = FakeRuntime::default();
        let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
        taken_from_the_leader(&three, v.leader, &name, &fake, what).await;
        a.abort();
    }
    // A follower that refuses the connection.
    let name = choosing(v.follower).nth(7).unwrap();
    three.member(v.follower).gate.set(Mode::Closed);
    let accepted = three.member(v.follower).gate.accepted();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    until("the follower dialed", Duration::from_secs(20), || async {
        three.member(v.follower).gate.accepted() > accepted
    })
    .await;
    streamed_by(&three, v.leader, &name, Duration::from_secs(10)).await;
    a.abort();
}

/// The refusal of a controller that does not lead, naming the member of `three` that is neither
/// `v`'s leader nor its follower.
fn hinted_to_the_third(three: &Three, v: &Voters) -> tonic::Status {
    let third = (1..=3)
        .find(|id| *id != v.leader && *id != v.follower)
        .unwrap();
    let mut hinted = tonic::Status::unavailable("not the leader");
    hinted
        .metadata_mut()
        .insert(NOT_LEADER, "1".parse().unwrap());
    hinted
        .metadata_mut()
        .insert(LEADER, format!("m{third}").parse().unwrap());
    hinted.metadata_mut().insert(
        LEADER_ADDRESS,
        three.front(third).to_string().parse().unwrap(),
    );
    hinted
}

/// Round 1, S3 (cases 35 and 36 on a compared stream): a voter's stream, compared and serving an
/// instance, that ends with a refusal naming another leader (not followed), `PERMISSION_DENIED`
/// or a plain `UNAVAILABLE` is taken from the leader at once in the same session; the instance
/// keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compared_voter_stream_that_ends_is_taken_from_the_leader() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let rows: Vec<(&str, tonic::Status)> = vec![
        (
            "not the leader, with a hint",
            hinted_to_the_third(&three, &v),
        ),
        (
            "refused",
            tonic::Status::permission_denied("not this node's key"),
        ),
        ("retry, unmarked", tonic::Status::unavailable("retry")),
    ];
    for ((row, status), name) in rows.into_iter().zip(choosing(v.follower)) {
        let dir = TempDir::new().unwrap();
        let runtime = FakeRuntime::default();
        let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
        streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
        let uid = three.instance(&format!("i-{name}"), &name).await;
        until("the instance runs", Duration::from_secs(20), || {
            running(&runtime, uid)
        })
        .await;
        let session = session_at(&three, v.leader, &name).await;
        assert!(
            three
                .member(v.follower)
                .ctl
                .end_sync_stream_of(&n(&name), status),
            "{row}"
        );
        streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
        assert_eq!(
            three.session_of(v.leader, &name),
            session,
            "{row}: one session"
        );
        assert!(running(&runtime, uid).await, "{row}: still running");
        a.abort();
    }
}

/// Round 1, S3 (case 40 on a compared stream, Q173 a): a voter that asks for a new comparison
/// gets a new stream at once, there, in the same session; a second request within 15 s finds the
/// node's one allowance spent: the stream is taken from the leader. The instance keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_compare_again_reopens_there_once_per_allowance() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    let uid = three.instance("i1", &name).await;
    until("the instance runs", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    let session = session_at(&three, v.leader, &name).await;
    let voter = &three.member(v.follower).ctl;
    let first = voter.sync_stream_of(&n(&name));
    let asked = Instant::now();
    let compare_again = || tonic::Status::aborted("compare again");
    assert!(voter.end_sync_stream_of(&n(&name), compare_again()));
    until(
        "a new stream on the same voter",
        Duration::from_secs(10),
        || async {
            let now = voter.sync_stream_of(&n(&name));
            now.is_some() && now != first
        },
    )
    .await;
    assert!(!three.streams(v.leader, &name), "not on the leader");
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    // The second, within the 15 s of the first: the leader.
    assert!(voter.end_sync_stream_of(&n(&name), compare_again()));
    streamed_by(&three, v.leader, &name, Duration::from_secs(10)).await;
    assert!(
        asked.elapsed() < Duration::from_secs(15),
        "within the allowance's spacing: {:?}",
        asked.elapsed()
    );
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    assert!(running(&runtime, uid).await, "still running");
    a.abort();
}

/// Round 1, S2: a voter that takes the connection and its TLS but never answers `Sync` holds the
/// session back no longer than [`torngat_agent::controllers::VOTER_OPEN`]. The node's first
/// session has no list yet, so chooses no voter; it is cut once the list is kept, and the next
/// session, the first to choose the voter, has its `Requests` link and its stream at the leader
/// within `VOTER_OPEN` and a 3 s margin of the voter's `Sync` call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_that_never_answers_its_sync_does_not_hold_the_session() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let fake = answering_at(&three, v.follower).await;
    fake.hangs.store(true, std::sync::atomic::Ordering::SeqCst);
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let cfg = three.node(&name, v.leader, dir.path()).await;
    let a = run_node(cfg, &runtime, None);
    until(
        "the kept list marks the voters",
        Duration::from_secs(20),
        || async { kept_marks(dir.path()) },
    )
    .await;
    let before = three.session_of(v.leader, &name);
    three.member(v.leader).gate.cut();
    until("a Sync at the voter", Duration::from_secs(20), || async {
        fake.syncs() > 0
    })
    .await;
    let bound = torngat_agent::controllers::VOTER_OPEN + Duration::from_secs(3);
    until(
        "its next session and stream at the leader",
        bound,
        || async {
            let now = three.session_of(v.leader, &name);
            now.is_some() && now != before && three.streams(v.leader, &name)
        },
    )
    .await;
    a.abort();
}

/// Q218 a: a voter that accepts the node's `Sync` and then sends nothing (no `Start`, no
/// comparison) holds the node's stream no longer than
/// [`torngat_agent::controllers::VOTER_COMPARE`]: within it and a 5 s margin of the voter's
/// `Sync` call the stream is at the leader, in the same session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_that_never_completes_its_comparison_sends_the_stream_to_the_leader() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let fake = answering_at(&three, v.follower).await;
    fake.stalls.store(true, std::sync::atomic::Ordering::SeqCst);
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let cfg = three.node(&name, v.leader, dir.path()).await;
    let a = run_node(cfg, &runtime, None);
    until(
        "the kept list marks the voters",
        Duration::from_secs(20),
        || async { kept_marks(dir.path()) },
    )
    .await;
    let before = three.session_of(v.leader, &name);
    three.member(v.leader).gate.cut();
    until("a Sync at the voter", Duration::from_secs(20), || async {
        fake.syncs() > 0
    })
    .await;
    until("its new session", Duration::from_secs(20), || async {
        let now = three.session_of(v.leader, &name);
        now.is_some() && now != before
    })
    .await;
    let session = three.session_of(v.leader, &name);
    assert!(
        !three.streams(v.leader, &name),
        "its stream is at the voter first"
    );
    let bound = torngat_agent::controllers::VOTER_COMPARE + Duration::from_secs(5);
    until("its stream at the leader", bound, || async {
        three.streams(v.leader, &name)
    })
    .await;
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    assert_eq!(fake.syncs(), 1, "the voter held back");
    a.abort();
}

/// Case 12: a follower of the release before (it refuses every call as a controller that does
/// not lead, naming the leader) costs the node only that stream; the hint is not followed and
/// the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_of_the_earlier_release_sends_the_stream_to_the_leader() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let fake = answering_at(&three, v.follower).await;
    let mut old = tonic::Status::unavailable("not the leader");
    old.metadata_mut().insert(NOT_LEADER, "1".parse().unwrap());
    old.metadata_mut()
        .insert(LEADER, format!("m{}", v.leader).parse().unwrap());
    old.metadata_mut().insert(
        LEADER_ADDRESS,
        three.front(v.leader).to_string().parse().unwrap(),
    );
    fake.answer(old);
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    taken_from_the_leader(&three, v.leader, &name, &fake, "an earlier release").await;
    a.abort();
}

/// Cases 35, 36 and 4: a follower's stream that ends after its comparison, whatever the reason
/// (its connection lost, a follower that goes silent), is taken from the leader in the same
/// session; what the node runs keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followers_stream_that_ends_is_taken_from_the_leader() {
    let three = Three::form().await;
    let v = voters(&three).await;
    for (row, name) in ["cut", "silent"].into_iter().zip(choosing(v.follower)) {
        let dir = TempDir::new().unwrap();
        let runtime = FakeRuntime::default();
        let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
        streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
        let uid = three.instance(&format!("i-{row}"), &name).await;
        until("the instance runs", Duration::from_secs(20), || {
            running(&runtime, uid)
        })
        .await;
        let session = three.session_of(v.leader, &name);
        match row {
            "cut" => three.member(v.follower).gate.cut(),
            _ => three.member(v.follower).gate.set(Mode::Suspended),
        }
        streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
        assert_eq!(
            three.session_of(v.leader, &name),
            session,
            "{row}: one session"
        );
        assert!(running(&runtime, uid).await, "{row}: still running");
        three.member(v.follower).gate.set(Mode::Open);
        a.abort();
    }
}

/// Case 37: heartbeats the follower refuses (it knows no leader: not current) drop nothing: the
/// stream stays there while the follower waits, and is taken from the leader only once the
/// follower ends it (its copy lost, 10 s); no hint is followed, the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followers_refused_heartbeat_drops_nothing_and_gives_no_hint() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    let session = three.session_of(v.leader, &name);
    // The follower ends its streams once its last complete read of the identities is 10 s old,
    // and it reads them every 5 s: the window is measured from that read, so the cut comes right
    // after a new one (#139: measured from the cut, a read made 2 s or more before it ended the
    // stream inside the window on a slow machine).
    let ctl = &three.member(v.follower).ctl;
    let before = ctl.index_identities_read();
    let fresh = Instant::now() + Duration::from_secs(20);
    let read = loop {
        match ctl.index_identities_read() {
            Some(read) if Some(read) != before => break read,
            _ => assert!(Instant::now() < fresh, "no identity read within 20 s"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    // Cut from the others: past 3 s its copy is not fresh, its heartbeats are refused as not
    // current, and its stream waits until 10 s after the read.
    three.net.isolate(v.follower);
    while read.elapsed() < Duration::from_secs(8) {
        assert!(
            !three.streams(v.leader, &name),
            "taken from the leader {:?} after the identity read",
            read.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    a.abort();
}

/// Case 5: the follower's stream ends with the node's session at the leader, and none is opened
/// there while the node reaches the follower only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_its_leader_takes_no_stream() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    three.member(v.leader).gate.set(Mode::Closed);
    until(
        "the stream ends with the session",
        Duration::from_secs(20),
        || async { !three.streams(v.follower, &name) },
    )
    .await;
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(5) {
        assert!(
            !three.streams(v.follower, &name),
            "a stream without a leader"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    three.member(v.leader).gate.set(Mode::Open);
    streamed_by(&three, v.follower, &name, Duration::from_secs(30)).await;
    a.abort();
}

/// Case 8: the setting turned back to `leader` through the API: the follower ends the stream it
/// served, the node takes it from the leader in the same session, and the list it keeps loses
/// its marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_the_setting_off_brings_streams_back() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    let session = three.session_of(v.leader, &name);
    put_node_streams(&three, "leader").await;
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    until(
        "the marks gone from the kept list",
        Duration::from_secs(20),
        || async { !kept_marks(dir.path()) },
    )
    .await;
    a.abort();
}

/// Case 42: a node started with a kept list that marks a voter that no longer serves streams (the
/// setting turned off while it was down) falls back once: refused with a hint it does not
/// follow, it takes its stream from the leader, whose comparison sends a list with no mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_mark_costs_one_fall_back() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let cfg = three.node(&name, v.leader, dir.path()).await;
    let a = on_voters(&three, &v, &name, cfg.clone(), dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    a.abort();
    put_node_streams(&three, "leader").await;
    assert!(kept_marks(dir.path()), "the stale mark kept");
    // The follower refuses as before 7d once its copy has the setting.
    let probe = TempDir::new().unwrap();
    let c = torngat_agent::Connector::new(&three.node("probe2", v.leader, probe.path()).await)
        .unwrap()
        .at(&three.front(v.follower).to_string())
        .connect()
        .await
        .unwrap();
    until(
        "the follower refuses as before 7d",
        Duration::from_secs(20),
        || {
            let mut c = c.clone();
            async move {
                c.heartbeat(torngat_proto::v1::HeartbeatRequest::default())
                    .await
                    .is_err_and(|s| s.metadata().get(NOT_LEADER).is_some())
            }
        },
    )
    .await;
    let a = run_node(cfg, &runtime, None);
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    let session = session_at(&three, v.leader, &name).await;
    until(
        "the marks gone from the kept list",
        Duration::from_secs(20),
        || async { !kept_marks(dir.path()) },
    )
    .await;
    assert!(!three.streams(v.follower, &name));
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    a.abort();
}

/// Q206 b: a standby's node (its agent told it is a member, as `torngatd` tells it from the
/// member section, and given no own endpoint, so its list keeps every entry) dials no voter for
/// its stream, though its list marks the one its name chooses: its stream is at the leader from
/// its first session on, and its voter never sees a connection of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standbys_node_takes_its_stream_from_the_leader_and_dials_no_voter() {
    a_members_node_dials_no_voter(true).await;
}

/// Q206 b, the leader's word: a node the daemon did not start as a member (no member section),
/// that the leader tells to join the store while it runs (its member record written before its
/// first session, the instruction in that session's comparison), dials no voter in its next
/// session either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_told_to_join_takes_its_stream_from_the_leader_and_dials_no_voter() {
    a_members_node_dials_no_voter(false).await;
}

/// A non-voting member record of node `name`, and the members' pinned peer keys: the leader's
/// comparisons then carry an instruction to join, which names the leader's key.
async fn write_learner(three: &Three, name: &str) {
    three
        .write(
            &member_key(9),
            torngat_members::encode(&torngat_members::Record {
                node: n(name),
                kind: MemberKind::NonVoting,
                state: MemberState::Learner,
                address: Some(peer(9)),
                spki_sha256: "cd".repeat(32),
                since: OffsetDateTime::now_utc(),
                keys_sent: None,
            })
            .unwrap(),
        )
        .await;
    for id in 1..=3 {
        three
            .write(
                &torngat_members::pin_key(id).unwrap(),
                torngat_members::peerkeys::encode_pin(&"ab".repeat(32)).unwrap(),
            )
            .await;
    }
}

/// #503 PR 1: an instruction to join that arrives while a pass holds the node (a start held) is
/// taken for its streams when it is read, not when the pass ends. Its stream at the leader then
/// reopened in the session (the leader asks for a new comparison) stays at the leader: no voter
/// is dialed, though its kept list marks the one its name chooses; the hook acts once the pass
/// ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_read_during_a_pass_keeps_a_reopened_stream_at_the_leader() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    runtime.hold_starts(hold.clone());
    let mut cfg = three.node(&name, v.leader, dir.path()).await;
    let told = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t = told.clone();
    cfg.member = Some(Arc::new(move |json: Option<Vec<u8>>| {
        if torngat_agent::controllers::told_to_join(json.as_deref()) {
            t.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }));
    // Its first session has no list, so its stream is at the leader; the list is kept there.
    // What its heartbeats say of its stream: how far it applied the leader's messages.
    let kept = torngat_agent::Kept::default();
    let beat = kept.heartbeats().unwrap();
    let a = tokio::spawn(torngat_agent::run_kept(
        kept,
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    ));
    until(
        "the kept list marks the voters",
        Duration::from_secs(20),
        || async { kept_marks(dir.path()) },
    )
    .await;
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    let session = session_at(&three, v.leader, &name).await;
    three.instance("i1", &name).await;
    until("the start held", Duration::from_secs(20), || async {
        runtime.holding() == 1
    })
    .await;
    let accepted = three.member(v.follower).gate.accepted();
    let leader = &three.member(v.leader).ctl;
    let quiet = || leader.sync_quiet_seq_of(&n(&name));
    let sent = quiet().expect("its stream at the leader, nothing queued on it");
    write_learner(&three, &name).await;
    // The instruction sent on the leader's stream (nothing else moves while the pass is held),
    // then read: the node applied every message sent.
    until("the instruction sent", Duration::from_secs(20), || async {
        quiet().is_some_and(|q| q > sent)
    })
    .await;
    until("the instruction read", Duration::from_secs(20), || async {
        let b = beat();
        leader.sync_stream_of(&n(&name)) == Some(b.stream) && quiet().is_some_and(|q| b.seq >= q)
    })
    .await;
    let first = leader.sync_stream_of(&n(&name));
    assert!(leader.end_sync_stream_of(&n(&name), tonic::Status::aborted("compare again")));
    until(
        "a new stream at the leader",
        Duration::from_secs(10),
        || async {
            let now = leader.sync_stream_of(&n(&name));
            now.is_some() && now != first
        },
    )
    .await;
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(3) {
        assert!(!three.streams(v.follower, &name), "a stream on its voter");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        three.member(v.follower).gate.accepted(),
        accepted,
        "its voter was dialed"
    );
    assert_eq!(runtime.holding(), 1, "the start is still held");
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    assert!(
        !told.load(std::sync::atomic::Ordering::SeqCst),
        "the hook acted during the pass"
    );
    hold.add_permits(100);
    until("the hook told to join", Duration::from_secs(20), || async {
        told.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    a.abort();
}

/// The node of a non-voting member record, started as a member (`member`) or not: its next
/// session after its list is kept takes its stream from the leader, and its voter never sees a
/// connection of it.
async fn a_members_node_dials_no_voter(member: bool) {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    write_learner(&three, &name).await;
    let accepted = three.member(v.follower).gate.accepted();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let mut cfg = three.node(&name, v.leader, dir.path()).await;
    cfg.follow.as_mut().unwrap().member = member;
    let told = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t = told.clone();
    cfg.member = Some(Arc::new(move |json: Option<Vec<u8>>| {
        if torngat_agent::controllers::told_to_join(json.as_deref()) {
            t.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }));
    let a = on_voters(&three, &v, &name, cfg, dir.path(), &runtime).await;
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    let session = session_at(&three, v.leader, &name).await;
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(3) {
        assert!(!three.streams(v.follower, &name), "a stream on its voter");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        three.member(v.follower).gate.accepted(),
        accepted,
        "its voter was dialed"
    );
    assert!(three.streams(v.leader, &name), "its stream at the leader");
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    assert!(
        told.load(std::sync::atomic::Ordering::SeqCst),
        "the leader told it to join"
    );
    a.abort();
}

/// A controller in member `id`'s place that leads a store of its own (one member) with the
/// cluster's CA and controller certificate: a voter gone wrong, as a compromised controller would
/// be. Node `name` (enrolled with `identity`) is known there and has a non-voting member record
/// there, so this controller's comparisons carry an instruction to join, with this controller as
/// the leader to follow. Its own record is `ready`, not `voter`: it sends no list of controllers,
/// and the node keeps the cluster's.
struct Rogue {
    ctl: Controller,
    _store: Store,
    _net: TestNet,
    _dir: TempDir,
    _serve: tokio::task::JoinHandle<()>,
}

impl Rogue {
    async fn at(
        three: &Three,
        id: NodeId,
        name: &str,
        identity: &torngat_pki::NodeIdentity,
    ) -> Self {
        const ROGUE: NodeId = 7;
        let net = TestNet::default();
        let dir = TempDir::new().unwrap();
        let store = Store::open(
            dir.path(),
            ROGUE,
            torngat_store::default_config(),
            net.factory(ROGUE),
        )
        .await
        .unwrap();
        net.register(ROGUE, store.raft().clone());
        store
            .initialize([(ROGUE, Node::default())].into_iter().collect())
            .await
            .unwrap();
        let put = |key: torngat_store::Key, value: Vec<u8>| {
            let store = store.clone();
            async move {
                let deadline = Instant::now() + Duration::from_secs(20);
                while let Err(e) = store
                    .put(key.clone(), value.clone(), Precondition::None)
                    .await
                {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        put(
            keys::tpm_policy().unwrap(),
            serde_json::to_vec(&torngat_pki::TpmPolicy { required: false }).unwrap(),
        )
        .await;
        torngat_controller::sync_history::ensure_history(&store)
            .await
            .unwrap();
        torngat_controller::identity::enroll(&store, &n(name), identity)
            .await
            .unwrap();
        let o = json!({
            "metadata": {"name": name, "scope": torngat_api::Scope::Platform,
                         "uid": identity.node_uid, "generation": 1},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
        put(
            keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
        )
        .await;
        let record = |node: String, kind, state, k: NodeId| torngat_members::Record {
            node: n(&node),
            kind,
            state,
            address: Some(peer(k)),
            spki_sha256: "ab".repeat(32),
            since: OffsetDateTime::now_utc(),
            keys_sent: None,
        };
        let own = record(
            format!("m{ROGUE}"),
            MemberKind::Controller,
            MemberState::Ready,
            ROGUE,
        );
        put(member_key(ROGUE), torngat_members::encode(&own).unwrap()).await;
        put(
            torngat_members::pin_key(ROGUE).unwrap(),
            torngat_members::peerkeys::encode_pin(&"ab".repeat(32)).unwrap(),
        )
        .await;
        let joining = record(
            name.to_owned(),
            MemberKind::NonVoting,
            MemberState::Learner,
            9,
        );
        put(member_key(9), torngat_members::encode(&joining).unwrap()).await;
        let leader = Leader::new(store.clone(), records()).with_ports(three.port, 8443);
        let ctl = Controller::new(store.clone(), three.platform.clone())
            .with_leader(leader)
            .with_cluster(torngat_store::ClusterUid::from_bytes([9; 16]));
        let l = tokio::net::TcpListener::bind(SocketAddr::new(ip(ROGUE), 0))
            .await
            .unwrap();
        let back = l.local_addr().unwrap();
        let c = ctl.clone();
        let tls = three.tls.clone();
        let serve = tokio::spawn(async move {
            let _ = torngat_controller::serve(c, l, tls, Stop::never()).await;
        });
        three.member(id).gate.retarget(back);
        three.member(id).gate.cut();
        Self {
            ctl,
            _store: store,
            _net: net,
            _dir: dir,
            _serve: serve,
        }
    }

    fn stream_of(&self, node: &str) -> Option<u64> {
        self.ctl.sync_stream_of(&n(node))
    }
}

/// Only an instruction on a stream from the leader counts (Q175 a, Q206 b): a voter whose stream
/// carries an instruction to join (here a controller of a store of its own, as a compromised one
/// would be) reaches neither the node's member hook (the controller program, which would act on
/// it) nor its choice of a voter: the node keeps that voter for its stream, and chooses it again
/// in its next session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_instruction_to_join_is_not_taken() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let (mut cfg, identity) = three.node_and_identity(&name, v.leader, dir.path()).await;
    let rogue = Rogue::at(&three, v.follower, &name, &identity).await;
    let joins = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let j = joins.clone();
    cfg.member = Some(Arc::new(move |json: Option<Vec<u8>>| {
        if torngat_agent::controllers::told_to_join(json.as_deref()) {
            j.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }));
    let a = on_voters(&three, &v, &name, cfg, dir.path(), &runtime).await;
    until(
        "its stream at the rogue voter",
        Duration::from_secs(20),
        || async { rogue.stream_of(&name).is_some() },
    )
    .await;
    let stream = rogue.stream_of(&name);
    let session = three.session_of(v.leader, &name);
    // Its comparison there (a store of a few objects) is complete well within this.
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(3) {
        assert_eq!(rogue.stream_of(&name), stream, "its voter kept");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    assert_eq!(
        joins.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the voter's instruction reached the member hook"
    );
    // Not told either: its next session chooses that voter again.
    three.member(v.leader).gate.cut();
    until(
        "a new stream at the rogue voter",
        Duration::from_secs(20),
        || async {
            let now = rogue.stream_of(&name);
            now.is_some() && now != stream
        },
    )
    .await;
    assert_eq!(joins.load(std::sync::atomic::Ordering::SeqCst), 0);
    a.abort();
}

/// Q203 b: a node one number older than its voter (the node at "none", the release before
/// numbers, through the agent's seam; the voter at 2, which also speaks 1; the leader of this
/// release, which serves it) is refused its `Sync` there for the protocol, and takes its stream
/// from the leader at once in the same session: no 60 s wait, no hang, no stream on the voter.
/// The voter's refusal is for the numbers (its marker, seen by another node at "none" first).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_that_shares_no_number_with_the_node_sends_its_stream_to_the_leader() {
    let mut three = Three::form().await;
    // The voter restarted before the setting is turned on, so that it is current by the time the
    // node dials it (`voters` waits until it serves): its refusal is then for the numbers alone.
    let leader = three.leader_id_but(&[]).await;
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let next = Speaks { own: 2, oldest: 1 };
    three.restart_speaking(follower, next).await;
    let v = voters(&three).await;
    assert_eq!(v.follower, follower, "the leader moved");
    // The voter judges the numbers: another node at "none" is refused there for them alone (the
    // refusal's marker names the voter's numbers), not for being behind or not leading.
    let probe = TempDir::new().unwrap();
    let other = three.node("probe-none", v.leader, probe.path()).await;
    let refused = sync_at(&three, v.follower, &other, Speaks::NONE).await;
    assert_eq!(
        torngat_proto::protocol::refused_by(&refused),
        Some(next),
        "{refused:?}"
    );
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let mut cfg = three.node(&name, v.leader, dir.path()).await;
    cfg.follow.as_mut().unwrap().speaks = Speaks::NONE;
    let accepted = three.member(v.follower).gate.accepted();
    let a = on_voters(&three, &v, &name, cfg.clone(), dir.path(), &runtime).await;
    streamed_by(&three, v.leader, &name, Duration::from_secs(20)).await;
    assert!(
        three.member(v.follower).gate.accepted() > accepted,
        "its voter was dialed"
    );
    let session = session_at(&three, v.leader, &name).await;
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(3) {
        assert!(!three.streams(v.follower, &name), "a stream on its voter");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(three.session_of(v.leader, &name), session, "one session");
    // Its voter's door is now shut to it for a while: it refused this node's stream (a refused
    // `Sync` holds the node back there), and served it nothing.
    let held = sync_at(&three, v.follower, &cfg, Speaks::NONE).await;
    assert_eq!(held.code(), tonic::Code::ResourceExhausted, "{held:?}");
    a.abort();
}

/// What member `id` answers a `Sync` opened by the node of `cfg` speaking `speaks`: its refusal
/// (the test fails if it serves a stream). Asked once the member serves: one that a loaded machine
/// held up for longer than its copy stays fresh (3 s) refuses every node as not current, before it
/// looks at the node (#139).
async fn sync_at(three: &Three, id: NodeId, cfg: &AgentConfig, speaks: Speaks) -> tonic::Status {
    let mut c = torngat_agent::Connector::new(cfg)
        .unwrap()
        .at(&three.front(id).to_string())
        .connect()
        .await
        .unwrap();
    until_serves(&c).await;
    let mut synced = torngat_agent::Synced::new();
    synced.set_speaks(speaks);
    async {
        c.sync(tokio_stream::iter(synced.open()))
            .await?
            .into_inner()
            .message()
            .await
    }
    .await
    .expect_err("a stream served")
}

/// Case 2, the node's half: the follower that serves a node's stream takes over, and the node's
/// next session is with it, its stream there too: one connection. What ends the session with the
/// old leader today: its `Requests` stream's enrollment check reads the store, which that replica
/// no longer leads, and ends the stream as "retry" with no hint, within one enrollment tick (5 s)
/// plus the store's read bound: about 5 s after a hand-over, up to about 10 s for a leader cut
/// off that still takes itself for the leader. The node's next round dials the old leader first,
/// is refused with the new leader's name, and follows it. This test checks the hand-over case
/// only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followers_node_is_served_by_it_alone_once_it_takes_over() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    hand_to(&three, v.follower).await;
    // The bound SECURITY-NOTES states for a hand-over: one enrollment tick (5 s) of the old
    // leader's `Requests` stream, and 2 s for its read and the scheduler.
    until(
        "its session at the old leader ends",
        Duration::from_secs(5 + 2),
        || async { three.session_of(v.leader, &name).is_none() },
    )
    .await;
    until(
        "its session and stream at the new leader",
        Duration::from_secs(30),
        || async {
            three.session_of(v.follower, &name).is_some() && three.streams(v.follower, &name)
        },
    )
    .await;
    assert!(!three.streams(v.leader, &name));
    a.abort();
}

/// Case 7: what the node reports to the leader comes back to it through the follower's stream
/// once replicated: its instance, started, is reported running and keeps running (nothing is
/// stopped or started again while the report comes back).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_is_read_back_through_a_follower() {
    let three = Three::form().await;
    let v = voters(&three).await;
    let name = choosing(v.follower).next().unwrap();
    let dir = TempDir::new().unwrap();
    let runtime = FakeRuntime::default();
    let a = node_on_voters(&three, &v, &name, dir.path(), &runtime).await;
    streamed_by(&three, v.follower, &name, Duration::from_secs(20)).await;
    let uid = three.instance("i1", &name).await;
    until("the instance runs", Duration::from_secs(20), || {
        running(&runtime, uid)
    })
    .await;
    let key = keys::instance(&scope(), &n("i1")).unwrap();
    until("reported running", Duration::from_secs(20), || async {
        let Ok(Some(v)) = three.leader().await.get(&key).await else {
            return false;
        };
        let o: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
        o["status"]["phase"] == "running"
    })
    .await;
    let starts = runtime.starts(uid);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(runtime.starts(uid), starts, "not started again");
    assert!(running(&runtime, uid).await);
    assert!(three.streams(v.follower, &name));
    a.abort();
}

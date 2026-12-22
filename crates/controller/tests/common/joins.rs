//! Joins through any controller (spec PR 8b, edge cases of section 5): three controllers `m1..m3`,
//! voters of one store on the in-process Raft network, each serving the join endpoint on its own
//! loopback address (`127.0.0.11..13`) at the same port, each with a controller certificate of its
//! own, and passing connections on to the leader as `torngatd run` does. A joining node connects
//! from `127.0.0.1`, which is no member's address. Used by `join_pass.rs` and `join_tpm.rs`
//! (`#[path]`). Waits are bounded and on conditions.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::time::Instant;
use torngat_api::Name;
use torngat_controller::join_pass::{JoinPass, PASS_BOUNDS, PassBounds};
use torngat_controller::leader::{Leader, Records};
use torngat_controller::{CertSlot, JoinService, Stop, keys};
use torngat_pki::{Ca, JoinToken, TpmPolicy};
use torngat_store::testnet::TestNet;
use torngat_store::{Node, NodeId, Precondition, Store, StoreError, default_config};

/// The address of member `id`: `127.0.0.1<id>`.
pub fn ip(id: NodeId) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10 + u8::try_from(id).unwrap()))
}

/// The peer address member `id`'s record holds.
pub fn peer(id: NodeId) -> SocketAddr {
    SocketAddr::new(ip(id), torngat_api::node::PEER_PORT)
}

/// Where member `id` is found: its name and peer address, as the peer roster gives them.
fn records() -> Records {
    Arc::new(|id| {
        Some((
            Name::new(format!("m{id}")).unwrap(),
            SocketAddr::new(ip(id), torngat_api::node::PEER_PORT),
        ))
    })
}

/// Whether `a` is a member's address.
fn is_member(a: IpAddr) -> bool {
    (1..=3).any(|id| ip(id) == a)
}

pub struct Member {
    pub store: Store,
    /// The leaf of the controller certificate it presents (DER).
    pub cert: Vec<u8>,
    serve: tokio::task::JoinHandle<()>,
    _dir: TempDir,
}

pub struct Joins {
    pub net: TestNet,
    pub ca: Arc<Ca>,
    pub port: u16,
    pub members: BTreeMap<NodeId, Member>,
}

/// How [`Joins`] is made.
pub struct Options {
    /// The TPM vendor roots the store holds.
    pub anchors: Vec<Vec<u8>>,
    /// The bounds of each member's pass.
    pub bounds: PassBounds,
    /// Whether member `id`'s endpoint passes connections on (`false`: as the version before).
    pub passes: fn(NodeId) -> bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            anchors: Vec::new(),
            bounds: PASS_BOUNDS,
            passes: |_| true,
        }
    }
}

/// Binds `127.0.0.11..13` at one port, free on all three.
async fn fronts() -> (u16, BTreeMap<NodeId, tokio::net::TcpListener>) {
    for _ in 0..32 {
        let first = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
            .await
            .unwrap();
        let port = first.local_addr().unwrap().port();
        let mut all = BTreeMap::from([(1, first)]);
        for id in [2, 3] {
            if let Ok(l) = tokio::net::TcpListener::bind(SocketAddr::new(ip(id), port)).await {
                all.insert(id, l);
            }
        }
        if all.len() == 3 {
            return (port, all);
        }
    }
    panic!("no port free on 127.0.0.11, 127.0.0.12 and 127.0.0.13");
}

impl Joins {
    pub async fn form() -> Self {
        Self::form_with(Options::default()).await
    }

    pub async fn form_with(options: Options) -> Self {
        let net = TestNet::default();
        let ca = Arc::new(Ca::generate().unwrap());
        let (port, fronts) = fronts().await;
        let mut stores = BTreeMap::new();
        for id in 1..=3 {
            let dir = TempDir::new().unwrap();
            let store = Store::open(dir.path(), id, default_config(), net.factory(id))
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
        let mut members = BTreeMap::new();
        for ((id, (store, dir)), listener) in stores.into_iter().zip(fronts.into_values()) {
            let c = ca.issue_controller().unwrap();
            let slot = Arc::new(
                CertSlot::from_pem(c.chain_pem.as_bytes(), c.key_pem.unwrap().as_bytes()).unwrap(),
            );
            let leader = Leader::new(store.clone(), records()).with_join_port(port);
            let pass = (options.passes)(id).then(|| {
                JoinPass::with_bounds(leader, Arc::new(is_member), options.bounds)
                    .from(move || Some(ip(id)))
            });
            let svc = JoinService::new(
                torngat_seam::Seam::serving(store.clone(), None).with_operations(Arc::new(
                    torngat_controller::signing::Signing::new(store.clone(), ca.clone()),
                )),
            );
            let serve = tokio::spawn(async move {
                let _ =
                    torngat_controller::serve_join(svc, listener, slot, pass, Stop::never()).await;
            });
            members.insert(
                id,
                Member {
                    store,
                    cert: c.cert_der,
                    serve,
                    _dir: dir,
                },
            );
        }
        let joins = Self {
            net,
            ca,
            port,
            members,
        };
        let policy = serde_json::to_vec(&TpmPolicy { required: false }).unwrap();
        joins.write(&keys::tpm_policy().unwrap(), policy).await;
        let anchors = options.anchors;
        joins
            .at_leader(|s| {
                let anchors = anchors.clone();
                async move {
                    torngat_controller::tpm_roots::write(&s, &anchors)
                        .await
                        .map_err(|e| e.to_string())
                }
            })
            .await;
        joins
    }

    pub fn store(&self, id: NodeId) -> &Store {
        &self.members[&id].store
    }

    /// The join endpoint of member `id`, as `host:port`.
    pub fn addr(&self, id: NodeId) -> String {
        SocketAddr::new(ip(id), self.port).to_string()
    }

    /// The other members than `id`.
    pub fn others(&self, id: NodeId) -> Vec<NodeId> {
        self.members.keys().copied().filter(|m| *m != id).collect()
    }

    /// The id of the member that takes itself for the leader, once there is one (within 20 s) and
    /// every member that is not cut off names it.
    pub async fn leader_id(&self) -> NodeId {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some((id, _)) = self.members.iter().find(|(_, m)| m.store.believes_leader())
                && self
                    .members
                    .values()
                    .all(|m| m.store.known_leader() == Some(*id))
            {
                return *id;
            }
            assert!(Instant::now() < deadline, "no leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// `f` at the leader, again while leadership moves (within 20 s).
    pub async fn at_leader<T, F, Fut>(&self, f: F) -> T
    where
        F: Fn(Store) -> Fut,
        Fut: Future<Output = Result<T, String>>,
    {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let id = self.leader_id().await;
            match f(self.store(id).clone()).await {
                Ok(t) => return t,
                Err(e) => {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    pub async fn write(&self, key: &torngat_store::Key, value: Vec<u8>) {
        self.at_leader(|s| {
            let (key, value) = (key.clone(), value.clone());
            async move {
                s.put(key, value, Precondition::None)
                    .await
                    .map_err(|e| e.to_string())
            }
        })
        .await;
    }

    /// A join token for `node` (any node: `None`), written at the leader; its text.
    pub async fn token(&self, node: Option<&str>) -> String {
        let t = JoinToken::generate().unwrap();
        let rec = t.record(
            node.map(|n| Name::new(n).unwrap()),
            time::Duration::hours(1),
            String::new(),
        );
        self.write(
            &keys::join_token(t.id()).unwrap(),
            serde_json::to_vec(&rec).unwrap(),
        )
        .await;
        t.encode(&self.ca.hash())
    }

    /// The revision of the token `text` at the leader, if it is there.
    pub async fn token_revision(&self, text: &str) -> Option<u64> {
        let (t, _) = JoinToken::parse(text).unwrap();
        let key = keys::join_token(t.id()).unwrap();
        self.at_leader(|s| {
            let key = key.clone();
            async move {
                s.get(&key)
                    .await
                    .map(|v| v.map(|v| v.revision))
                    .map_err(|e| e.to_string())
            }
        })
        .await
    }

    /// The revision of `node`'s identity at the leader, if it has one.
    pub async fn identity_revision(&self, node: &str) -> Option<u64> {
        let key = keys::node_identity(&Name::new(node).unwrap()).unwrap();
        self.at_leader(|s| {
            let key = key.clone();
            async move {
                s.get(&key)
                    .await
                    .map(|v| v.map(|v| v.revision))
                    .map_err(|e| e.to_string())
            }
        })
        .await
    }

    /// Hands leadership from `from`, which leads, to `to`, and waits until every member names
    /// `to` (within 30 s). A hand-over can fail by design: `to` ignores it while its log misses
    /// the leader's last entry (a write just asked), and an election then picks any member. So it
    /// is asked again, of whichever member leads by then (#139).
    pub async fn hand(&self, from: NodeId, to: NodeId) {
        // Past the longest election timeout (1.2 s): a hand-over that failed was followed by its
        // election.
        const EACH: Duration = Duration::from_secs(2);
        let moved = async {
            let mut leader = from;
            while leader != to {
                match self.store(leader).transfer_leader(to, EACH).await {
                    Ok(()) | Err(StoreError::Unavailable | StoreError::NotLeader { .. }) => {}
                    Err(e) => panic!("{e}"),
                }
                leader = self.leader_id().await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(30), moved)
                .await
                .is_ok(),
            "leadership did not move to m{to}"
        );
    }

    /// Stops member `id`'s join endpoint (its port closed), and waits until it refuses.
    pub async fn stop_endpoint(&self, id: NodeId) {
        self.members[&id].serve.abort();
        let addr: SocketAddr = self.addr(id).parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while tokio::net::TcpStream::connect(addr).await.is_ok() {
            assert!(
                Instant::now() < deadline,
                "m{id}'s join endpoint still listens"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The leaf certificate (DER) presented by whoever answers TLS at member `id`'s join
    /// endpoint, checked as a joining node checks it (the cluster CA, `controller.torngat`).
    pub async fn certificate_at(&self, id: NodeId) -> Vec<u8> {
        use rustls::pki_types::ServerName;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca.cert_der().to_vec().into()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(self.addr(id)).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    }

    /// Heals the network and stops every member.
    pub async fn shutdown(self) {
        self.net.heal();
        for m in self.members.values() {
            m.serve.abort();
            m.store.shutdown().await.unwrap();
        }
    }
}

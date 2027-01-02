//! Shared test cluster for the enrollment tests: a single-node store, the control endpoint and
//! the join endpoint on loopback.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use torngat_api::Name;
use torngat_controller::local_channel::FinishedUploads;
use torngat_controller::{CertSlot, Controller, JoinService, TlsConfig, keys};
use torngat_pki::{Ca, JoinToken, NodeIdentity, TpmPolicy};
use torngat_seam::channel::UPLOADS_SOCKET;
use torngat_seam::channel::uploads::{Reader, Server};
use torngat_seam::testing::ChannelDir;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Precondition, Store, default_config};

/// Serves the finished ones of `kept` as a program of the API does (#571), and what reads them there.
/// The socket is in the directory given, which its caller keeps.
pub fn served(kept: &torngat_uploads::Uploads) -> (ChannelDir, Reader) {
    let dir = ChannelDir::default();
    let socket = dir.bind(UPLOADS_SOCKET, None);
    tokio::spawn(Server::new(kept.clone()).serve(socket, std::future::pending()));
    let reader = Reader::new(&dir.config(UPLOADS_SOCKET));
    (dir, reader)
}

pub struct Env {
    pub store: Store,
    pub ca: Arc<Ca>,
    /// The controller's certificate, on both endpoints.
    pub cert: Arc<CertSlot>,
    pub control: String,
    pub join: String,
    /// The image uploads the controller reads, of whichever side ([`served`]).
    pub uploads: torngat_uploads::Uploads,
    pub _uploads_socket: ChannelDir,
    /// The nodes connected to the controller (a stream id per session).
    pub links: torngat_controller::links::Links,
    /// The controller, for a test that starts its passes itself (`env_with(.., false)`).
    pub ctl: Controller,
    /// The store's Raft network: another replica registered on it is reached by the store.
    pub net: TestNet,
    _dir: TempDir,
}

/// A cluster trusting `tpm_anchors` for TPM endorsement certificates, with the given policy.
pub async fn env(tpm_anchors: Vec<Vec<u8>>, tpm_required: bool) -> Env {
    env_with(tpm_anchors, tpm_required, true).await
}

/// Without the controller's background passes if `passes` is false: for tests that set states by hand.
pub async fn env_with(tpm_anchors: Vec<Vec<u8>>, tpm_required: bool, passes: bool) -> Env {
    env_full(tpm_anchors, tpm_required, passes, true, None, None).await
}

/// As [`env()`], its store given a minute for each read and write: on a busy disk a call takes
/// longer, and does not fail. For a test that counts the writes: an agent sends a report that
/// failed again.
pub async fn env_with_time() -> Env {
    let bound = Some(Duration::from_secs(60));
    env_full(Vec::new(), false, true, true, None, bound).await
}

/// A controller that refuses a node's writes past a write budget of `burst`, refilled at one a
/// `every` (#158), with no background passes.
pub async fn env_enforcing(burst: u32, every: Duration) -> Env {
    let budget = Some((burst, every));
    env_full(Vec::new(), false, false, true, budget, None).await
}

/// A controller that does not renew certificates (no CA given to it).
pub async fn env_without_ca() -> Env {
    env_full(Vec::new(), false, true, false, None, None).await
}

async fn env_full(
    tpm_anchors: Vec<Vec<u8>>,
    tpm_required: bool,
    passes: bool,
    renews: bool,
    budget: Option<(u32, Duration)>,
    bound: Option<Duration>,
) -> Env {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let mut store = Store::open(dir.path(), 1, default_config(), net.factory(1))
        .await
        .unwrap();
    if let Some(bound) = bound {
        store = store.with_timeouts(bound, bound);
    }
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    set_policy(&store, tpm_required).await;
    // As `torngatd init` makes it: the store's history, so that the controller makes no write of
    // its own for it while a test counts writes.
    torngat_controller::sync_history::ensure_history(&store)
        .await
        .unwrap();
    // As `torngatd init` writes them: the administrator key (for the API's tests), and the TPM
    // vendor roots.
    torngat_apiserver::testing::write_admin_key(&store).await;
    torngat_apiserver::testing::write_project(&store, "acme", "web").await;
    torngat_controller::tpm_roots::write(&store, &tpm_anchors)
        .await
        .unwrap();
    let ca = Arc::new(Ca::generate().unwrap());
    let c = ca.issue_controller().unwrap();
    let cert = Arc::new(
        CertSlot::from_pem(c.chain_pem.as_bytes(), c.key_pem.unwrap().as_bytes()).unwrap(),
    );
    let tls = TlsConfig {
        cert: cert.clone(),
        client_ca_pem: ca.cert_pem().as_bytes().to_vec(),
    };
    let uploads = torngat_uploads::Uploads::new(dir.path().join("uploads"));
    // One program for both sides.
    let (uploads_socket, reader) = served(&uploads);
    let mut ctl = Controller::new(
        store.clone(),
        std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    )
    .with_uploads(FinishedUploads::new(reader.clone(), reader));
    if renews {
        ctl = ctl.with_ca(ca.clone());
    }
    if let Some((burst, every)) = budget {
        ctl = ctl.with_enforced_write_budget(burst, every);
    }
    let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = cl.local_addr().unwrap().to_string();
    let join = jl.local_addr().unwrap().to_string();
    let links = ctl.links.clone();
    tokio::spawn(torngat_controller::serve(
        ctl.clone(),
        cl,
        tls.clone(),
        torngat_controller::Stop::never(),
    ));
    // The controller's own handle when it has the operations (one table of TPM challenges, as
    // in the daemon); without them, a handle of its own that has them, so that joins still work.
    let joins = if renews {
        ctl.seam.clone()
    } else {
        torngat_seam::Seam::serving(store.clone(), None).with_operations(Arc::new(
            torngat_controller::signing::Signing::new(store.clone(), ca.clone()),
        ))
    };
    tokio::spawn(torngat_controller::serve_join(
        JoinService::new(joins),
        jl,
        tls.cert,
        None,
        torngat_controller::Stop::never(),
    ));
    if passes {
        tokio::spawn(ctl.clone().run_scheduler(Duration::from_millis(100)));
        // The clean-up of its uploads, as `torngatd` runs it beside the services (#443).
        tokio::spawn(torngat_controller::uploads::run(
            ctl.seam.clone(),
            ctl.current.clone(),
            uploads.clone(),
            Duration::from_millis(100),
        ));
    }
    Env {
        store,
        ca,
        cert,
        control,
        join,
        uploads,
        _uploads_socket: uploads_socket,
        links,
        ctl,
        net,
        _dir: dir,
    }
}

pub async fn set_policy(store: &Store, required: bool) {
    store
        .put(
            keys::tpm_policy().unwrap(),
            serde_json::to_vec(&TpmPolicy { required }).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// A join endpoint client from source address `source`, trusting `ca_pem` alone, with the TLS of
/// the workspace (`torngat_pki::tls`) done here as the agent does it (ALPN `h2` required). A copy:
/// the agent's own channel cannot choose its source address.
pub async fn join_client(
    addr: &str,
    ca_pem: &[u8],
    source: std::net::Ipv4Addr,
) -> torngat_proto::v1::join_client::JoinClient<tonic::transport::Channel> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let addr: std::net::SocketAddr = addr.parse().unwrap();
    let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let tls = tls.clone();
        async move {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind((source, 0).into())?;
            let tcp = socket.connect(addr).await?;
            let name = ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap();
            let stream = tls.connect(name, tcp).await?;
            // As the agent's join channel (`torngat_agent::join`): HTTP/2 by ALPN or nothing.
            if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(std::io::Error::other("HTTP/2 was not negotiated"));
            }
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    let channel = tonic::transport::Endpoint::from_static("http://join.invalid")
        .connect_with_connector(connector)
        .await
        .unwrap();
    torngat_proto::v1::join_client::JoinClient::new(channel)
}

/// Where the key record of the project that has the name `scope` now is: by its uid.
pub async fn project_key(store: &Store, scope: &torngat_api::Scope) -> torngat_store::Key {
    use torngat_api::tenancy::{StateKey, TenancyKind};
    let at = torngat_seam::tenancy_state_key(scope).unwrap();
    let state = store.get(&at).await.unwrap().unwrap();
    let state = StateKey::decode(TenancyKind::Project, &state.value).unwrap();
    keys::project_key(state.uid).unwrap()
}

pub fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// Changes the stored instance at `key` with `f`, again if something else wrote it meanwhile.
pub async fn change_instance(
    store: &Store,
    key: &torngat_store::Key,
    f: impl Fn(&mut serde_json::Value),
) {
    loop {
        let cur = store.get(key).await.unwrap().unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&cur.value).unwrap();
        f(&mut v);
        let pre = Precondition::Revision(cur.revision);
        match store
            .put(key.clone(), serde_json::to_vec(&v).unwrap(), pre)
            .await
        {
            Ok(_) => return,
            Err(torngat_store::StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => panic!("{e}"),
        }
    }
}

/// Marks the instance at `key` for deletion as the API does: `delete_time` and a new generation.
pub async fn mark_deleting(store: &Store, key: &torngat_store::Key) {
    change_instance(store, key, |v| {
        v["metadata"]["delete_time"] = serde_json::json!("2026-12-04T00:00:00Z");
        let g = v["metadata"]["generation"].as_u64().unwrap();
        v["metadata"]["generation"] = serde_json::json!(g + 1);
    })
    .await;
}

/// What the instance's node reported, as `ReportInstance` stores it.
pub async fn reported(store: &Store, key: &torngat_store::Key, phase: &str, observed: u64) {
    change_instance(store, key, |v| {
        v["status"]["phase"] = serde_json::json!(phase);
        v["status"]["observed_generation"] = serde_json::json!(observed);
    })
    .await;
}

impl Env {
    /// Creates a token as the API would, returning its text.
    pub async fn token(
        &self,
        node: Option<&str>,
        ttl: time::Duration,
        ek_pin: Option<String>,
    ) -> String {
        let t = JoinToken::generate().unwrap();
        let mut rec = t.record(node.map(n), ttl, String::new());
        rec.ek_sha256 = ek_pin;
        self.store
            .put(
                keys::join_token(t.id()).unwrap(),
                serde_json::to_vec(&rec).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        t.encode(&self.ca.hash())
    }

    pub async fn token_exists(&self, text: &str) -> bool {
        let (t, _) = JoinToken::parse(text).unwrap();
        self.store
            .get(&keys::join_token(t.id()).unwrap())
            .await
            .unwrap()
            .is_some()
    }

    pub async fn identity(&self, node: &str) -> NodeIdentity {
        let v = self
            .store
            .get(&keys::node_identity(&n(node)).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&v.value).unwrap()
    }

    /// The id of `node` (its identity's, #181): what the controller keeps its liveness and its
    /// link by.
    #[allow(dead_code)]
    pub async fn uid(&self, node: &str) -> uuid::Uuid {
        self.identity(node).await.node_uid.unwrap()
    }

    /// Waits until `node` is registered and active.
    pub async fn wait_active(&self, node: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(v) = self
                .store
                .get(&keys::node(&n(node)).unwrap())
                .await
                .unwrap()
            {
                let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
                if node.status.phase == torngat_api::node::NodePhase::Active {
                    return;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{node} never became active"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Marks `name` a compute node in `phase`.
pub async fn set_phase(e: &Env, name: &str, phase: &str) {
    let o = serde_json::json!({
        "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": node_uid(name),
                     "generation": 1},
        "spec": {"roles": ["compute"]}, "status": {"phase": phase}});
    e.store
        .put(
            keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// `cfg` for node `name` as `torngatd` runs its agent: it keeps its roles (and its list of
/// controllers and its fence) in a directory of its own, under the test's. Only such an agent
/// reports its compute side, and a node's `compute` takes instances only once the node reports it
/// `active` (#167 PR 6).
#[allow(dead_code)]
pub fn keeping(e: &Env, cfg: torngat_agent::AgentConfig, name: &str) -> torngat_agent::AgentConfig {
    let dir = tempfile::tempdir_in(e._dir.path()).unwrap().keep();
    torngat_agent::AgentConfig {
        follow: Some(torngat_agent::controllers::Follow {
            node: name.into(),
            dir,
            own: None,
            loopback: true,
            member: false,
            speaks: torngat_proto::protocol::Speaks::THIS_RELEASE,
        }),
        ..cfg
    }
}

/// The host root of the agent of `cfg` under test: `host` in the directory it keeps its roles in
/// ([`keeping`]), holding an empty `dev/kvm`, so that the agent finds hardware acceleration
/// whether or not the machine running the test has it (#167 PR 6); nothing else of a host is
/// there (not a host image). `/` for an agent that keeps no roles: it reports no compute side.
#[allow(dead_code)]
pub fn host_root(cfg: &torngat_agent::AgentConfig) -> std::path::PathBuf {
    let Some(f) = &cfg.follow else {
        return "/".into();
    };
    let root = f.dir.join("host");
    std::fs::create_dir_all(root.join("dev")).unwrap();
    std::fs::write(root.join("dev/kvm"), b"").unwrap();
    root
}

/// The agent of `cfg`, as `torngat_agent::run` runs it, on its [`host_root`].
#[allow(dead_code)]
pub async fn run_on<
    R: torngat_agent::Runtime,
    D: torngat_agent::storage::Drivers,
    C: torngat_agent::storage::Crypt,
>(
    cfg: torngat_agent::AgentConfig,
    runtime: R,
    drivers: D,
    crypt: C,
) -> torngat_agent::Stopped {
    torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(host_root(&cfg)),
        cfg,
        runtime,
        drivers,
        crypt,
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
    )
    .await
}

/// The unique id of test node `name`: its identity and its record hold the same one (#181), and
/// what a test places on it copies it.
#[allow(dead_code)]
pub fn node_uid(name: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes())
}

/// The grants of a volume that the instance `user` uses on `node`, at epoch 1: what the disks pass
/// makes, for a test that runs none. None without a user.
#[allow(dead_code)]
pub fn grants(node: &str, user: Option<uuid::Uuid>) -> serde_json::Value {
    let grant = |user| {
        serde_json::json!({"node_uid": node_uid(node), "mode": "writer", "epoch": 1,
                           "for": {"instance": user}})
    };
    user.map(grant).into_iter().collect()
}

/// What a volume is granted for, as a node's report says it.
#[allow(dead_code)]
pub fn said(used_for: torngat_api::storage::VolumeUse) -> torngat_proto::v1::VolumeUse {
    use torngat_api::storage::VolumeUse as Use;
    use torngat_proto::v1::volume_use::For;
    let of = match used_for {
        Use::Instance(u) => For::Instance(u.to_string()),
        Use::Import(u) => For::Import(u.to_string()),
        Use::Read(u) => For::Read(u.to_string()),
    };
    torngat_proto::v1::VolumeUse { r#for: Some(of) }
}

/// `v` used by the instance `user` on `node`, or by none: attached, and with its [`grants`].
#[allow(dead_code)]
pub fn use_on(v: &mut torngat_api::storage::Volume, node: &str, user: Option<uuid::Uuid>) {
    v.status.attached_to = user;
    v.status.epoch = 1;
    v.status.grants = serde_json::from_value(grants(node, user)).unwrap();
}

/// An enrolled node in `phase`: its credentials.
pub async fn node_cfg(e: &Env, name: &str, phase: &str) -> torngat_agent::AgentConfig {
    let issued = e.ca.issue_node(&n(name)).unwrap();
    torngat_controller::identity::enroll(
        &e.store,
        &n(name),
        &issued
            .identity(torngat_pki::KeyStorage::File, node_uid(name))
            .unwrap(),
    )
    .await
    .unwrap();
    set_phase(e, name, phase).await;
    torngat_agent::AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    }
}

/// An enrolled node in `phase` whose certificate is valid for `v`: its credentials.
pub async fn node_cfg_valid(
    e: &Env,
    name: &str,
    phase: &str,
    v: torngat_pki::Validity,
) -> torngat_agent::AgentConfig {
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let issued = e.ca.sign_node_csr_with(&csr, &n(name), v).unwrap();
    torngat_controller::identity::enroll(
        &e.store,
        &n(name),
        &issued
            .identity(torngat_pki::KeyStorage::File, node_uid(name))
            .unwrap(),
    )
    .await
    .unwrap();
    set_phase(e, name, phase).await;
    torngat_agent::AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(key.serialize_pem().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    }
}

/// What a node holds from its `Sync` stream, as the lists its handlers take
/// (`torngat_agent::synced::Lists`).
#[derive(Debug, Default, Clone)]
pub struct SyncSet {
    pub instances_json: Vec<Vec<u8>>,
    pub pools_json: Vec<Vec<u8>>,
    pub volumes_json: Vec<Vec<u8>>,
    pub volume_types_json: Vec<Vec<u8>>,
    pub images_json: Vec<Vec<u8>>,
    pub image_settings_json: Vec<u8>,
    pub networks_json: Vec<u8>,
    /// The node holds no storage from the controller (it leaves its own as it is).
    pub storage_unavailable: bool,
    /// The node holds no networks from the controller.
    pub networks_unavailable: bool,
}

/// A node's `Sync` stream, opened as the agent opens it and followed message by message.
pub struct SyncStream {
    pub synced: torngat_agent::Synced,
    down: tonic::Streaming<torngat_proto::v1::SyncDown>,
    /// How the stream ended, seen while reading the messages of a change.
    ended: Option<tonic::Status>,
}

/// Opens a `Sync` stream for the node of `client`, holding nothing.
pub async fn sync(
    client: &mut torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
) -> Result<SyncStream, tonic::Status> {
    sync_with(client, torngat_agent::Synced::new()).await
}

/// Opens a `Sync` stream for the node of `client`, holding what `synced` holds.
pub async fn sync_with(
    client: &mut torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
    mut synced: torngat_agent::Synced,
) -> Result<SyncStream, tonic::Status> {
    let pages = synced.open();
    let down = client.sync(tokio_stream::iter(pages)).await?.into_inner();
    Ok(SyncStream {
        synced,
        down,
        ended: None,
    })
}

impl SyncStream {
    /// What the node holds after the comparison (the first call) or after the next change and
    /// those that come with it (within 100 ms); `None` once the stream ended without an error.
    pub async fn message(&mut self) -> Result<Option<SyncSet>, tonic::Status> {
        if let Some(s) = self.ended.take() {
            return Err(s);
        }
        let compared = self.synced.state().compared();
        loop {
            let Some(d) = self.down.message().await? else {
                return Ok(None);
            };
            self.synced
                .apply(d)
                .expect("the controller sends what the node takes");
            if self.synced.state().compared() {
                break;
            }
        }
        if compared {
            // The messages of one change come together.
            loop {
                match tokio::time::timeout(Duration::from_millis(100), self.down.message()).await {
                    Ok(Ok(Some(d))) => {
                        self.synced
                            .apply(d)
                            .expect("the controller sends what the node takes");
                    }
                    Ok(Err(s)) => {
                        self.ended = Some(s);
                        break;
                    }
                    _ => break,
                }
            }
        }
        Ok(Some(self.set()))
    }

    /// What the node holds now.
    pub fn set(&self) -> SyncSet {
        let lists = self.synced.lists().unwrap_or_default();
        let storage = lists.storage.clone().unwrap_or_default();
        SyncSet {
            instances_json: lists.instances,
            pools_json: storage.pools_json,
            volumes_json: storage.volumes_json,
            volume_types_json: storage.volume_types_json,
            images_json: storage.images_json,
            image_settings_json: storage.image_settings_json,
            networks_json: lists.networks.clone().unwrap_or_default(),
            storage_unavailable: lists.storage.is_none(),
            networks_unavailable: lists.networks.is_none(),
        }
    }
}

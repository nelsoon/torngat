//! Tests of the peer transport: decisions without a network ([`unit`]), and real TLS between
//! stores on loopback sockets ([`sockets`]), with software keys. Members listen on addresses of
//! their own ([`Cluster::ip`]), so that the listener's check of source addresses is real.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod api_cert;
mod append;
mod cluster;
mod customers;
mod hand_over;
mod handshakes;
mod keys;
mod known_answers;
mod leader;
mod places;
mod recovered;
mod renew;
mod roles;
mod sockets;
mod stored;
mod trust;
mod unit;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::{KeyPair, PublicKeyData};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::SigningKey;
use tempfile::TempDir;
use time::OffsetDateTime;
use tonic::transport::{Channel, Endpoint};
use torngat_api::Name;
use torngat_pki::{Ca, Issued, PeerCert};
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::{Envelope, ReadIndexReply, ReadIndexRequest};
use torngat_store::{ClusterUid, Node, NodeId, Store};

use crate::auth::{Authority, Bootstrap};
use crate::dial::Dialer;
use crate::listen::{PeerListener, Stats};
use crate::members::{Kind, Member, StaticRoster};
use crate::network::PeerNetwork;
use crate::{Limits, PEER_PROTOCOL, Protocol};

pub(crate) fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The loopback address of member `k` where nothing of a [`Cluster`] listens or dials.
pub(crate) fn ip(k: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, k))
}

/// A file key as rustls signs with it.
pub(crate) fn tls_key(key: &KeyPair) -> Arc<dyn SigningKey> {
    torngat_pki::tls::provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap()
}

pub(crate) fn chain(ca: &Ca, issued: &Issued) -> Vec<CertificateDer<'static>> {
    vec![
        CertificateDer::from(issued.cert_der.clone()),
        CertificateDer::from(ca.cert_der().to_vec()),
    ]
}

/// How slowly a [`Counting`] key signs: while a [`Held`] is there, a signature sleeps (its thread
/// with it, as with a TPM's) and ends once it is dropped, or after 30 s, so that a test that fails
/// ends.
#[derive(Debug, Default)]
pub(crate) struct Slow {
    held: AtomicBool,
    signing: AtomicUsize,
}

impl Slow {
    /// Signatures sleep from now on, until what this returns is dropped.
    pub fn hold(self: &Arc<Self>) -> Held {
        self.held.store(true, Ordering::SeqCst);
        Held(self.clone())
    }

    /// Signatures asleep now.
    pub fn signing(&self) -> usize {
        self.signing.load(Ordering::SeqCst)
    }

    fn sleep(&self) {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        self.signing.fetch_add(1, Ordering::SeqCst);
        while self.held.load(Ordering::SeqCst) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.signing.fetch_sub(1, Ordering::SeqCst);
    }
}

/// See [`Slow::hold`].
#[derive(Debug)]
pub(crate) struct Held(Arc<Slow>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.held.store(false, Ordering::SeqCst);
    }
}

/// A signing key that counts its signatures (the TPM signs slowly, and only after the source
/// address check), and signs as [`Slow`] says.
#[derive(Debug)]
pub(crate) struct Counting {
    inner: Arc<dyn SigningKey>,
    signed: Arc<AtomicUsize>,
    slow: Arc<Slow>,
}

impl SigningKey for Counting {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        let inner = self.inner.choose_scheme(offered)?;
        Some(Box::new(CountingSigner {
            inner,
            signed: self.signed.clone(),
            slow: self.slow.clone(),
        }))
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct CountingSigner {
    inner: Box<dyn rustls::sign::Signer>,
    signed: Arc<AtomicUsize>,
    slow: Arc<Slow>,
}

impl rustls::sign::Signer for CountingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signed.fetch_add(1, Ordering::SeqCst);
        self.slow.sleep();
        self.inner.sign(message)
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.inner.scheme()
    }
}

/// A member's key and peer certificate.
pub(crate) struct Cred {
    pub node: Name,
    pub key: KeyPair,
    pub issued: Issued,
}

impl Cred {
    /// A new key and its peer certificate from `ca`, issued at `at`.
    pub fn new(ca: &Ca, node: &str, at: OffsetDateTime) -> Self {
        let key = torngat_pki::ca::node_key().unwrap();
        let issued = ca
            .sign_peer(&name(node), &key.subject_public_key_info(), at)
            .unwrap();
        Self {
            node: name(node),
            key,
            issued,
        }
    }

    pub fn spki(&self) -> String {
        torngat_pki::spki_sha256(&self.issued.cert_der).unwrap()
    }

    pub fn cert(&self, ca: &Ca) -> Arc<PeerCert> {
        Arc::new(PeerCert::new(chain(ca, &self.issued), tls_key(&self.key)).unwrap())
    }

    /// Its peer certificate, with a key that counts its signatures.
    pub fn counting_cert(&self, ca: &Ca) -> (Arc<PeerCert>, Arc<AtomicUsize>) {
        let signed = Arc::new(AtomicUsize::new(0));
        (self.cert_with(ca, signed.clone(), Arc::default()), signed)
    }

    /// Its peer certificate, with a key that signs as `slow` says.
    pub fn slow_cert(&self, ca: &Ca, slow: &Arc<Slow>) -> Arc<PeerCert> {
        self.cert_with(ca, Arc::default(), slow.clone())
    }

    fn cert_with(&self, ca: &Ca, signed: Arc<AtomicUsize>, slow: Arc<Slow>) -> Arc<PeerCert> {
        let key = Arc::new(Counting {
            inner: tls_key(&self.key),
            signed,
            slow,
        });
        Arc::new(PeerCert::new(chain(ca, &self.issued), key).unwrap())
    }
}

/// A clock that tests move: the system's, plus an offset.
#[derive(Debug, Clone, Default)]
pub(crate) struct Skew(Arc<AtomicI64>);

impl Skew {
    pub fn set(&self, by: time::Duration) {
        self.0.store(by.whole_seconds(), Ordering::SeqCst);
    }

    pub fn clock(&self) -> crate::Clock {
        let s = self.0.clone();
        Arc::new(move || {
            OffsetDateTime::now_utc() + time::Duration::seconds(s.load(Ordering::SeqCst))
        })
    }
}

/// One member: its store, its listener and its dialer.
pub(crate) struct Running {
    pub store: Store,
    pub dialer: Arc<Dialer>,
    pub stats: Arc<Stats>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    _dir: TempDir,
}

impl Running {
    /// Stops its listener and its store.
    pub async fn stop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
        let _ = self.store.shutdown().await;
    }
}

/// A cluster of members on loopback, all of one CA and one uid, sharing one roster.
pub(crate) struct Cluster {
    pub ca: Ca,
    pub uid: ClusterUid,
    pub roster: Arc<StaticRoster>,
    pub creds: BTreeMap<NodeId, Cred>,
    pub skew: Skew,
    pub limits: Limits,
    /// How slowly the listeners' keys sign ([`Cluster::start`]).
    pub slow: Arc<Slow>,
    /// Each member's protocol numbers (this release's when not set), shared by its listener and
    /// its dialers.
    pub protocols: BTreeMap<NodeId, Protocol>,
    pub config: openraft::Config,
    pub nodes: BTreeMap<NodeId, Running>,
    listeners: BTreeMap<NodeId, tokio::net::TcpListener>,
    /// The network of its members' addresses ([`Cluster::ip`]).
    net: [u8; 2],
    /// The meeting rule's answer of the listeners started from now on (none: they refuse it).
    pub meeting: Option<crate::recovered::Meeting>,
    /// The renewal signer of the listeners started from now on (none: they refuse the call).
    pub renewal: Option<crate::renew::Signer>,
    /// The giver of the keys a leader needs of the listeners started from now on (none: they
    /// refuse the call).
    pub keys: Option<crate::keys::Giver>,
    /// The API certificate signer of the listeners started from now on (none: they refuse the
    /// call).
    pub api: Option<crate::api_cert::Signer>,
    /// The listeners started from now on are voters' (`Wired::controller_listener`'s authority):
    /// they also take a former member's address (Q10-2 a′).
    pub formers: bool,
    /// The leader introduced to the listeners started from now on, and to [`Cluster::authority`]
    /// (#141): one slot shared by them.
    pub introductions: Arc<crate::leader::Introductions>,
    /// The answer to `Cluster.Leader` of the listeners started from now on (none: they refuse it).
    pub leader: Option<crate::leader::Naming>,
    /// What each member's listener, started from now on, answers customers' calls with (without one
    /// it refuses them).
    pub customers: BTreeMap<NodeId, crate::customers::Answerer>,
}

impl Cluster {
    pub fn new() -> Self {
        Self {
            ca: Ca::generate().unwrap(),
            uid: ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap()),
            roster: StaticRoster::new(Vec::new()),
            creds: BTreeMap::new(),
            skew: Skew::default(),
            limits: Limits::DEFAULT,
            slow: Arc::default(),
            protocols: BTreeMap::new(),
            config: torngat_store::default_config(),
            nodes: BTreeMap::new(),
            listeners: BTreeMap::new(),
            net: torngat_pki::random().unwrap(),
            meeting: None,
            renewal: None,
            keys: None,
            api: None,
            formers: false,
            introductions: Arc::default(),
            leader: None,
            customers: BTreeMap::new(),
        }
    }

    /// The loopback address of its member `k`, in a network of this cluster's own (never
    /// `127.0.0.k`): a test beside it may still dial a member it stopped, whose port the kernel can
    /// have given to a listener of this cluster. At one `127.0.0.k` for all, such a call came here,
    /// from a member's address, and took places or was shed (#139).
    pub fn ip(&self, k: u8) -> IpAddr {
        let [a, b] = self.net;
        IpAddr::V4(Ipv4Addr::new(127, a.max(1), b, k))
    }

    /// Makes member `id` (named `m<id>`, at [`Cluster::ip`]) known: its key, its certificate and
    /// its record, and binds its listening socket.
    pub async fn add(&mut self, id: NodeId, kind: Kind) -> Member {
        let cred = Cred::new(&self.ca, &format!("m{id}"), OffsetDateTime::now_utc());
        let tcp = tokio::net::TcpListener::bind(SocketAddr::new(self.ip(id as u8), 0))
            .await
            .unwrap();
        let member = Member {
            id,
            node: cred.node.clone(),
            address: tcp.local_addr().unwrap(),
            spki_sha256: cred.spki(),
            kind,
            removed: false,
            learns: false,
            removing: false,
        };
        self.roster.update(|m| m.push(member.clone()));
        self.creds.insert(id, cred);
        self.listeners.insert(id, tcp);
        member
    }

    /// Its listeners also take calls from `127.0.0.1`, by one more record there: where a dial bound
    /// to no address leaves from, as a removed member's is, or one of a member whose stored record
    /// has that address.
    pub fn take_localhost(&self) {
        let there = Member {
            id: 250,
            node: name("localhost"),
            address: SocketAddr::new(ip(1), 7445),
            spki_sha256: "55".repeat(32),
            kind: Kind::Standby,
            removed: false,
            learns: false,
            removing: false,
        };
        self.roster.update(|m| m.push(there));
    }

    pub fn record(&self, id: NodeId) -> Member {
        use crate::members::{Records, Roster};
        self.roster.members().unwrap().by_id(id).unwrap().clone()
    }

    /// Changes member `id`'s record.
    pub fn change(&self, id: NodeId, change: impl FnOnce(&mut Member)) {
        self.roster.update(|ms| {
            if let Some(m) = ms.iter_mut().find(|m| m.id == id) {
                change(m);
            }
        });
    }

    /// Member `id`'s protocol numbers.
    pub fn protocol(&mut self, id: NodeId) -> Protocol {
        self.protocols
            .entry(id)
            .or_insert_with(Protocol::current)
            .clone()
    }

    /// The authority of a replica of this cluster.
    pub fn authority(&mut self, store: &Store) -> Authority {
        let protocol = self.protocol(store.id());
        Authority::new(store.clone(), self.uid, self.roster.clone())
            .with_clock(self.skew.clock())
            .with_protocol(protocol)
            .with_introductions(self.introductions.clone())
    }

    /// Starts member `id` (added before): its store, opened in a new directory, and its listener.
    pub async fn start(&mut self, id: NodeId, bootstrap: Option<Bootstrap>) {
        let cert = self.creds[&id].slow_cert(&self.ca, &self.slow);
        self.start_with_cert(id, bootstrap, cert).await;
    }

    /// [`Cluster::start`], its listener presenting `cert`.
    pub async fn start_with_cert(
        &mut self,
        id: NodeId,
        bootstrap: Option<Bootstrap>,
        listener_cert: Arc<PeerCert>,
    ) {
        let dialer = Arc::new(self.dialer(id));
        let dir = TempDir::new().unwrap();
        let store = Store::open(
            dir.path(),
            id,
            self.config.clone(),
            PeerNetwork::new(dialer.clone()),
        )
        .await
        .unwrap();
        // The replica's noted hand-overs, its dialer's: as `Wired::authority` gives them.
        let mut authority = self
            .authority(&store)
            .with_hand_overs(dialer.hand_overs().clone());
        if let Some(b) = bootstrap {
            authority = authority.with_bootstrap(b);
        }
        if self.formers {
            authority = authority.with_formers();
        }
        let mut listener =
            PeerListener::new(Arc::new(authority), self.ca.cert_der(), listener_cert)
                .with_limits(self.limits);
        if let Some(m) = self.meeting.clone() {
            listener = listener.with_meeting(m);
        }
        if let Some(r) = self.renewal.clone() {
            listener = listener.with_renewal(r);
        }
        if let Some(k) = self.keys.clone() {
            listener = listener.with_keys(k);
        }
        if let Some(a) = self.api.clone() {
            listener = listener.with_api_certificates(a);
        }
        if let Some(n) = self.leader.clone() {
            listener = listener.with_leader(n);
        }
        if let Some(a) = self.customers.get(&id) {
            listener = listener.with_customers(a.clone());
        }
        let stats = listener.stats();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let tcp = self.listeners.remove(&id).unwrap();
        let task = tokio::spawn(async move {
            listener
                .serve(tcp, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        self.nodes.insert(
            id,
            Running {
                store,
                dialer,
                stats,
                stop: Some(stop),
                task: Some(task),
                _dir: dir,
            },
        );
    }

    pub fn store(&self, id: NodeId) -> &Store {
        &self.nodes[&id].store
    }

    pub fn stats(&self, id: NodeId) -> &Stats {
        &self.nodes[&id].stats
    }

    pub async fn stop_all(&mut self) {
        for n in self.nodes.values_mut() {
            n.stop().await;
        }
    }

    /// A dialer of member `id`, with its protocol numbers (another than the one its store uses:
    /// connections of its own) and the term bound of [`Cluster::limits`].
    pub fn dialer(&mut self, id: NodeId) -> Dialer {
        let protocol = self.protocol(id);
        Dialer::new(
            id,
            self.uid,
            self.ca.cert_der(),
            self.creds[&id].cert(&self.ca),
            self.roster.clone(),
        )
        .with_protocol(protocol)
        .with_limits(&self.limits)
    }

    /// Member `id`'s listening socket (added, not started), for a listener of the test's own.
    pub fn take_listener(&mut self, id: NodeId) -> tokio::net::TcpListener {
        self.listeners.remove(&id).unwrap()
    }
}

/// The voters `ids`, for `Store::initialize`.
pub(crate) fn voters(ids: &[NodeId]) -> BTreeMap<NodeId, Node> {
    ids.iter().map(|i| (*i, Node::default())).collect()
}

/// Initializes `store` with the voters `ids`, and waits until its Raft metrics, which the
/// authorization reads, show them.
pub(crate) async fn init_voters(store: &Store, ids: &[NodeId]) {
    store.initialize(voters(ids)).await.unwrap();
    let n = ids.len();
    store
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .metrics(
            |m| m.membership_config.membership().voter_ids().count() == n,
            "membership",
        )
        .await
        .unwrap();
}

/// Initializes `store` as the one voter of a new cluster and waits until it leads and has
/// committed an entry of its own term (before that, openraft refuses a membership change).
pub(crate) async fn lead_alone(store: &Store) {
    init_voters(store, &[store.id()]).await;
    leader_of(&[store], None).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while store
        .put(key("first"), vec![], torngat_store::Precondition::None)
        .await
        .is_err()
    {
        assert!(tokio::time::Instant::now() < deadline, "no first write");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits (up to 20 s) for a leader that all of `stores` agree on, other than `not`.
pub(crate) async fn leader_of(stores: &[&Store], not: Option<NodeId>) -> NodeId {
    use openraft::async_runtime::WatchReceiver;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let seen: Vec<Option<NodeId>> = stores
            .iter()
            .map(|s| s.raft().metrics().borrow_watched().current_leader)
            .collect();
        if let Some(Some(l)) = seen.first()
            && seen.iter().all(|s| *s == Some(*l))
            && Some(*l) != not
            && stores.iter().any(|s| s.id() == *l && s.believes_leader())
        {
            return *l;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no leader: {seen:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits (up to 20 s) until `store` has applied `index`.
pub(crate) async fn applied(store: &Store, index: u64) {
    store
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

pub(crate) fn key(k: &str) -> torngat_store::Key {
    torngat_store::Key::new("compute", ["peer", k]).unwrap()
}

/// An envelope from `from` to `to` of `uid`, in this release's protocol.
pub(crate) fn envelope(uid: &ClusterUid, from: NodeId, to: NodeId) -> Envelope {
    Envelope {
        protocol: PEER_PROTOCOL,
        cluster_uid: uid.as_bytes().to_vec(),
        from_id: from,
        to_id: to,
    }
}

/// `config` speaking HTTP/2, shared by the connections made with it (which resume its sessions).
pub(crate) fn h2(mut config: rustls::ClientConfig) -> Arc<rustls::ClientConfig> {
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

/// A connection (made at its first call) to `address` with any client TLS configuration, which
/// verifies the server as `server` (a member's peer name), from `source`.
pub(crate) fn channel(
    config: Arc<rustls::ClientConfig>,
    server: &Name,
    address: SocketAddr,
    source: Option<IpAddr>,
) -> Channel {
    let tls = tokio_rustls::TlsConnector::from(config);
    let sni = rustls::pki_types::ServerName::try_from(torngat_pki::member::peer_dns_name(server))
        .unwrap();
    let connector = tower::service_fn(move |_: http::Uri| {
        let (tls, sni) = (tls.clone(), sni.clone());
        async move {
            let tcp = crate::dial::tcp_connect(address, source).await?;
            let s = tls.connect(sni, tcp).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
        }
    });
    Endpoint::from_static("http://peer.invalid")
        .connect_timeout(Duration::from_secs(2))
        .connect_with_connector_lazy(connector)
}

/// A client configuration that trusts `ca` and presents `client` (a chain and its key), or no
/// certificate: what a member never builds, for refusals.
pub(crate) fn any_client(
    ca: &Ca,
    client: Option<(Vec<CertificateDer<'static>>, &KeyPair)>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    // The members' provider (hybrid key exchange only), as the listener speaks it: the handshake
    // gets as far as the client's certificate.
    let b = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::member_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    match client {
        Some((chain, key)) => b
            .with_client_auth_cert(chain, PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap(),
        None => b.with_no_client_auth(),
    }
}

/// A read index request on `channel` with `envelope` and a nonce of 16 bytes.
pub(crate) async fn ask_read_index(
    channel: Channel,
    envelope: Envelope,
) -> Result<ReadIndexReply, tonic::Status> {
    ClusterClient::new(channel)
        .read_index(ReadIndexRequest {
            envelope: Some(envelope),
            nonce: vec![7; 16],
        })
        .await
        .map(tonic::Response::into_inner)
}

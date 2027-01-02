//! The seam over a real Unix socket, in a temporary directory (#144 S2-5b; spec 10.1 tests 8 and
//! 9, E4, E5, E19, H2 to H4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use torngat_api::Name;
use torngat_members::leader::{Answer as Later, Read};
use torngat_proto::seam::max_bytes;
use torngat_store::{
    Kv, LeadToken, Leadership, MAX_VALUE_LEN, Operation, Precondition, ReadSet, SetRead, Store,
    Transaction,
};

use super::*;
use crate::bounds::{CALLS_IN_FLIGHT, FULL_READINGS, RUNNING, VIEWS, WATCHES};
use crate::client::{Client, Config, ConnectError, Fault};
use crate::tests::open;
use crate::{Fence, OpError, Run};

mod list_within;
mod read_set;
mod serving;

fn key(path: &str) -> Key {
    Key::try_from(path.to_string()).unwrap()
}

fn prefix(path: &str) -> Prefix {
    Prefix::from(&key(path))
}

/// Writes `value` under each of `paths` in one entry.
async fn put_together(store: &Store, paths: impl IntoIterator<Item = String>, value: &[u8]) {
    let put = |path: String| Operation::Put {
        key: key(&path),
        value: value.to_vec(),
    };
    let all = paths.into_iter().map(put).collect();
    store.transact(Transaction::new(vec![], all)).await.unwrap();
}

/// This process's user and group.
fn me() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// A directory for the socket as S2-6's unit will make it: this user's, its group, 2750.
fn socket_dir(root: &Path, name: &str) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
    dir
}

/// The controller program's read index source, as a test gives it: the store's own, counting the
/// calls that reached it, each held while `hold` has no permit.
struct Source {
    store: Store,
    entered: AtomicUsize,
    hold: Option<Arc<Semaphore>>,
}

impl Source {
    async fn enter(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        if let Some(h) = &self.hold {
            drop(h.acquire().await);
        }
    }
}

impl ReadIndexed for Source {
    fn apply_read_index(&self, _: tokio::time::Instant) -> Later<'_, u64> {
        Box::pin(async move {
            self.enter().await;
            Ok(self.store.confirm_leader_index().await?)
        })
    }

    fn read_prefixes(&self, prefixes: Vec<Prefix>, _: tokio::time::Instant) -> Later<'_, Read> {
        Box::pin(async move {
            self.enter().await;
            Ok(self.store.read_prefixes(&prefixes).await?)
        })
    }

    fn read_set(&self, set: ReadSet, _: tokio::time::Instant) -> Later<'_, SetRead> {
        Box::pin(async move {
            self.enter().await;
            Ok(self.store.read_set(&set).await?)
        })
    }
}

/// A server of the serving caller on a store of one node, and what a test needs of it.
struct Served {
    _root: TempDir,
    path: PathBuf,
    store: Store,
    source: Arc<Source>,
    conns: Conns,
    /// The server's places among the running calls ([`RUNNING`]) and the full readings.
    running: Arc<Semaphore>,
    readings: Arc<Semaphore>,
    /// The queue of the server's last backup's answer.
    last_backup: Arc<std::sync::Mutex<std::sync::Weak<operations::Queue>>>,
    /// The handle the server serves (of the first form): its caller's, and its fence's table.
    here: Seam,
    /// The server's relay (the controller program's side) and the serving program's state as it
    /// hears it (protocol 6).
    relay: crate::relay::RelayOverSeam,
    serving: tokio::sync::watch::Receiver<bool>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Served {
    /// A new client, once the server takes its connection, within 10 s: one that was closed or
    /// cut may still hold its place among [`crate::bounds::CONNECTIONS`] for a moment, and a
    /// program tries again then too.
    async fn client(&self) -> Client {
        let config = Config {
            path: self.path.clone(),
            server_uid: me().0,
            caller: self.here.caller(),
        };
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match Client::connect(config.clone()).await {
                Err(ConnectError::Unavailable(_)) if tokio::time::Instant::now() < end => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                connected => return connected.unwrap(),
            }
        }
    }

    fn entered(&self) -> usize {
        self.source.entered.load(Ordering::SeqCst)
    }

    /// Lets every held call of the source go on.
    fn release(&self) {
        if let Some(h) = &self.source.hold {
            h.add_permits(Semaphore::MAX_PERMITS / 2);
        }
    }

    async fn stop(mut self) {
        let _ = self.stop.take().map(|s| s.send(()));
        let _ = tokio::time::timeout(Duration::from_secs(40), &mut self.task).await;
    }
}

/// Options of [`serve`].
#[derive(Default)]
struct With {
    hold: bool,
    calls: Option<&'static [&'static [&'static str]]>,
    client_uid: Option<u32>,
    grace: Option<Duration>,
    call_within: Option<Duration>,
    pause_watch: Option<Arc<Pause>>,
    /// While it holds `true`, each watch's task sends groups only in a mark's drain.
    hold_groups: Option<tokio::sync::watch::Receiver<bool>>,
    /// The controller program's operations, as a test gives them (S2-5c).
    ops: Option<Arc<Fake>>,
    /// A server of the scheduling caller (S2-5d-3), its handle given these answers.
    scheduling: Option<Arc<Questions>>,
    /// What the server's handle knows of the scheduler's state (protocol 16).
    says: Option<crate::SchedulerSays>,
    /// A server of a side of the API's caller (#571).
    api: Option<Caller>,
    /// The release `Describe` gives in place of this build's (protocol 6).
    release: Option<&'static str>,
    /// `Server.Certificate` of a member without the CA (S2-6b).
    member_certificates: Option<Arc<dyn crate::ServerCertificates>>,
    /// The relay the server's relay calls attach to, in place of its own (S2-6b).
    relay: Option<crate::relay::RelayOverSeam>,
}

/// Options of [`serve`]: a server of the operators' caller, whose calls an administrator's are (#571).
fn operators() -> With {
    With {
        api: Some(Caller::Platform),
        ..Default::default()
    }
}

/// The bounds of [`operators`]'s server: a backup is its caller's alone.
mod of_operators {
    use crate::bounds::PLATFORM;
    pub(super) const CALLS_IN_FLIGHT: usize = PLATFORM.calls_in_flight;
    pub(super) const FULL_READINGS: usize = PLATFORM.full_readings;
    pub(super) const RUNNING: usize = PLATFORM.running();
}

/// Options of [`serve`]: a server of the customers' caller.
fn customers() -> With {
    With {
        api: Some(Caller::Tenant),
        ..Default::default()
    }
}

async fn serve(with: With) -> Served {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("store")).unwrap();
    let store = open(&root.path().join("store")).await;
    let dir = socket_dir(root.path(), "serve");
    let (uid, gid) = me();
    let socket = Socket::bind(&dir, gid, with.client_uid.unwrap_or(uid)).unwrap();
    let path = socket.path().to_owned();
    let source = Arc::new(Source {
        store: store.clone(),
        entered: AtomicUsize::new(0),
        hold: with.hold.then(|| Arc::new(Semaphore::new(0))),
    });
    let records: Records = Arc::new(|id| {
        (id == 1).then(|| (Name::new("n1").unwrap(), "127.0.0.1:7000".parse().unwrap()))
    });
    let mut seam = match with.scheduling {
        Some(q) => Seam::scheduling(store.clone()).with_scheduling_questions(q),
        None => Seam::serving(store.clone(), Some(Name::new("n1").unwrap())),
    };
    if let Some(caller) = with.api {
        seam = seam.of_caller(caller);
    }
    if let Some(says) = with.says {
        seam = seam.with_scheduler_says(says);
    }
    if let Some(f) = with.ops {
        seam = seam
            .with_operations(f.clone())
            .with_platform_key_operations(f.clone())
            .with_provider_secret_operations(f.clone())
            .with_backup_operations(f);
    }
    if let Some(m) = with.member_certificates {
        seam = seam.with_server_certificates(m);
    }
    let here = seam.clone();
    let mut server = Server::new(
        seam,
        source.clone(),
        records,
        ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
        harness_program(),
    )
    .unwrap();
    if let Some(calls) = with.calls {
        server = server.with_calls(calls);
    }
    if let Some(grace) = with.grace {
        server = server.with_grace(grace);
    }
    if let Some(within) = with.call_within {
        server = server.with_call_within(within);
    }
    if let Some(pause) = with.pause_watch {
        server = server.with_pause_watch(pause);
    }
    if let Some(hold) = with.hold_groups {
        server = server.with_hold_groups(hold);
    }
    if let Some(release) = with.release {
        server = server.with_release(release);
    }
    if let Some(relay) = with.relay {
        server = server.with_relay(relay);
    }
    let (relay, serving) = (server.relay(), server.serving());
    let conns = server.conns();
    let (running, readings) = server.places();
    let last_backup = server.last_backup();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(server.serve(socket, async {
        let _ = stopped.await;
    }));
    Served {
        _root: root,
        path,
        store,
        source,
        conns,
        running,
        readings,
        last_backup,
        here,
        relay,
        serving,
        stop: Some(stop),
        task,
    }
}

/// A client of the generated code, without the seam's client: its own connection, the protocol
/// number it is given (none: no header), and with a number the store [`serve`] serves
/// ([`harness_store`]).
#[derive(Clone, Copy)]
struct Number(Option<&'static str>);

impl Interceptor for Number {
    fn call(&mut self, mut r: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        if let Some(n) = self.0 {
            r.metadata_mut()
                .insert(SEAM_PROTOCOL_HEADER, n.parse().unwrap());
            r.metadata_mut()
                .insert(SEAM_STORE_HEADER, harness_store().parse().unwrap());
            r.metadata_mut()
                .insert(SEAM_RUN_HEADER, harness_run().parse().unwrap());
        }
        Ok(r)
    }
}

/// The store [`serve`] serves, as a call names it: its cluster uid and the id `open` gives its
/// one replica.
fn harness_store() -> String {
    store_header(&[7; 16], 1)
}

/// The run of the controller program [`serve`]'s server is (protocol 6), in mode services.
fn harness_program() -> Program {
    Program {
        run: uuid::Uuid::from_bytes([6; 16]),
        mode: crate::Mode::Services,
    }
}

/// [`harness_program`]'s run, as a call names it.
fn harness_run() -> String {
    run_header(&[6; 16])
}

fn channel(path: &Path) -> Channel {
    let path = path.to_owned();
    Endpoint::from_static("http://seam.invalid").connect_with_connector_lazy(tower::service_fn(
        move |_: http::Uri| {
            let path = path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
        },
    ))
}

type Raw = v1::store_client::StoreClient<InterceptedService<Channel, Number>>;

/// A client of the generated code on `channel`, sending `number`.
fn numbered(channel: Channel, number: Option<&'static str>) -> Raw {
    v1::store_client::StoreClient::with_interceptor(channel, Number(number))
}

/// The right number, as a string that lives for the test.
fn number() -> &'static str {
    Box::leak(SEAM_PROTOCOL.to_string().into_boxed_str())
}

fn raw(path: &Path) -> Raw {
    numbered(channel(path), Some(number()))
}

/// `Describe`'s request of a client of the serving caller.
fn describe() -> v1::DescribeRequest {
    v1::DescribeRequest {
        caller: Caller::Serving.to_wire(),
    }
}

fn get(k: &str) -> v1::KeyRequest {
    v1::KeyRequest { key: k.into() }
}

/// A put the server would refuse as `INVALID_ARGUMENT` were its body decoded: over its bound.
fn over_bound_put() -> v1::PutRequest {
    v1::PutRequest {
        key: "compute/a".into(),
        value: vec![0; max_bytes::<v1::PutRequest>().unwrap()],
        precondition: Some(Precondition::None.to_wire()),
    }
}

/// A connection the server closed: a transport error in place of any answer (its code depends
/// on when the client saw the close).
fn closed(status: &Status) -> bool {
    std::error::Error::source(status)
        .is_some_and(|e| e.downcast_ref::<tonic::transport::Error>().is_some())
}

/// The free places among the calls in flight of each connection the server has open.
fn free_calls(s: &Served) -> Vec<usize> {
    s.conns
        .lock()
        .unwrap()
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .map(|c| c.calls.available_permits())
        .collect()
}

/// The answer of `call` once the client is connected again: after a cut, a call the client
/// sends before it has seen the cut is an unknown outcome (`Store(Unavailable)`), as any lost
/// connection; anything else, or no answer in 10 s, fails the test.
async fn once_reconnected<T: std::fmt::Debug>(
    mut call: impl AsyncFnMut() -> Result<T, OpError>,
) -> T {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match call().await {
            Ok(answer) => return answer,
            Err(OpError::Store(StoreError::Unavailable)) if tokio::time::Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Retries `f` until it is true, at most 10 s.
async fn eventually(mut f: impl AsyncFnMut() -> bool) {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while !f().await {
        assert!(tokio::time::Instant::now() < until, "not in 10 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Every call of the store's crosses the socket and answers what it answers in one process.
#[tokio::test(flavor = "multi_thread")]
async fn the_store_s_calls_cross_the_socket() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    assert_eq!(c.id(), 1);
    assert_eq!(c.cluster(), ClusterUid::from_bytes([7; 16]));
    assert_eq!(c.node().map(Name::as_str), Some("n1"));
    assert_eq!(c.peer_address(), Some("127.0.0.1:7000".parse().unwrap()));
    assert_eq!(c.ca_certificate_pem(), "the CA's certificate");
    assert!(c.election_timeout_max() > Duration::ZERO);
    assert_eq!(c.known_leader(), Some(1));
    assert!(c.believes_leader() && c.votes() && !c.stopped());
    assert_eq!(c.group().voters.into_iter().collect::<Vec<_>>(), vec![1]);
    assert_eq!(
        (c.records())(1),
        Some((Name::new("n1").unwrap(), "127.0.0.1:7000".parse().unwrap()))
    );
    assert_eq!((c.records())(2), None);

    let r1 = c
        .put(key("compute/a/1"), b"one".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert_eq!(
        c.get(&key("compute/a/1")).await.unwrap().unwrap().value,
        b"one"
    );
    assert!(matches!(
        c.put(key("compute/a/1"), b"two".to_vec(), Precondition::Absent).await,
        Err(StoreError::PreconditionFailed { current: Some(r) }) if r == r1
    ));
    // Values large enough for a listing of several pages.
    for i in 0..6 {
        c.put(
            key(&format!("compute/big/{i}")),
            vec![i; 900 << 10],
            Precondition::None,
        )
        .await
        .unwrap();
    }
    let listed = c.list(&prefix("compute/big"), None, 100).await.unwrap();
    assert_eq!(
        listed,
        s.store
            .list(&prefix("compute/big"), None, 100)
            .await
            .unwrap()
    );
    assert_eq!(listed.len(), 6);
    assert_eq!(wire::pages(listed.clone(), None).len(), 2);
    assert!(
        c.list(&prefix("compute/big"), None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    let after = c
        .list(&prefix("compute/big"), Some(&key("compute/big/4")), 100)
        .await
        .unwrap();
    assert_eq!(after.len(), 1);
    let (rows, index) = Kv::read_prefixes(&c, &[prefix("compute/a"), prefix("compute/big")])
        .await
        .unwrap();
    assert_eq!(
        (rows, index),
        s.store
            .read_prefixes(&[prefix("compute/a"), prefix("compute/big")])
            .await
            .unwrap()
    );
    let txn = Transaction::new(
        vec![],
        vec![
            Operation::Put {
                key: key("compute/a/2"),
                value: b"2".to_vec(),
            },
            Operation::Delete {
                key: key("compute/a/1"),
            },
        ],
    );
    let r2 = c.transact(txn).await.unwrap();
    assert!(r2 > r1);
    assert_eq!(c.get(&key("compute/a/1")).await.unwrap(), None);
    c.delete(key("compute/a/2"), Precondition::Revision(r2))
        .await
        .unwrap();

    c.confirm_leader().await.unwrap();
    let index = c.confirm_leader_index().await.unwrap();
    assert!(
        c.confirm_leader_index_within(Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap()
            >= index
    );
    assert!(
        c.applied_up_to(index, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
    );
    assert!(
        !c.applied_up_to(index + 1000, tokio::time::Instant::now())
            .await
    );
    // The read of this replica's copy is the API's alone (#571).
    let api = serve(operators()).await;
    let a = api.client().await;
    // This store is a new one: until it has applied its first entry, its copy has no index.
    let first = a.confirm_leader_index().await.unwrap();
    assert!(
        a.applied_up_to(first, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
    );
    let local = a
        .local_get(&key("platform/settings/adminkeys"))
        .await
        .unwrap();
    assert!(local.applied_index().is_some());
    assert_eq!(local.into_stale_value(), None);
    api.stop().await;
    assert!(
        ReadIndexed::apply_read_index(&c, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap()
            >= index
    );
    let behind = ReadIndexed::read_prefixes(
        &c,
        vec![prefix("compute/big")],
        tokio::time::Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(behind.0.len(), 6);
    s.stop().await;
}

/// Spec test 9: a listener told another user than the connecting one closes the connection
/// before a byte is read; told the test's own, it serves. (Both users in one test: the lab's.) A
/// client told another server user refuses the socket before it sends anything.
#[tokio::test(flavor = "multi_thread")]
async fn each_seam_socket_serves_its_own_user_only() {
    let other = serve(With {
        client_uid: Some(me().0 + 1),
        ..Default::default()
    })
    .await;
    let refused = Client::connect(Config {
        path: other.path.clone(),
        server_uid: me().0,
        caller: Caller::Serving,
    })
    .await;
    assert!(
        matches!(refused, Err(ConnectError::Unavailable(_))),
        "{refused:?}"
    );
    let status = raw(&other.path).get(get("compute/a")).await.unwrap_err();
    assert!(closed(&status), "{status:?}");
    other.stop().await;

    let mine = serve(With::default()).await;
    assert!(raw(&mine.path).get(get("compute/a")).await.is_ok());
    let wrong_server = Client::connect(Config {
        path: mine.path.clone(),
        server_uid: me().0 + 1,
        caller: Caller::Serving,
    })
    .await;
    assert!(
        matches!(wrong_server, Err(ConnectError::Fault(Fault::WrongServer))),
        "{wrong_server:?}"
    );
    mine.stop().await;
}

/// The socket is served only in a directory of this user, of the client's group, mode 2750, not
/// a link; never for root; a socket someone listens on is not replaced; a stale one is.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_in_a_directory_of_another_group_or_mode_is_not_served() {
    let root = tempfile::tempdir().unwrap();
    let (uid, gid) = me();
    let other = uid + 1;
    let good = socket_dir(root.path(), "good");
    // Another group than the directory's.
    assert!(Socket::bind(&good, gid + 1, other).is_err());
    // Root as the client.
    assert!(Socket::bind(&good, gid, 0).is_err());
    for mode in [0o750, 0o2770, 0o2755, 0o3750, 0o2700] {
        let dir = root.path().join(format!("mode{mode:o}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(Socket::bind(&dir, gid, other).is_err(), "{mode:o}");
    }
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    assert!(Socket::bind(&link, gid, other).is_err());
    let file = root.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(Socket::bind(&file, gid, other).is_err());

    let socket = Socket::bind(&good, gid, other).unwrap();
    let meta = std::fs::symlink_metadata(socket.path()).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, SOCKET_MODE);
    assert_eq!(std::os::unix::fs::MetadataExt::gid(&meta), gid);
    // Someone listens on it: not replaced.
    assert!(Socket::bind(&good, gid, other).is_err());
    drop(socket);
    // A leftover nobody listens on: replaced.
    assert!(good.join(SOCKET_NAME).exists());
    assert!(Socket::bind(&good, gid, other).is_ok());
}

/// Spec test 8: across the socket, a write's change is in the watch's queue when the write
/// returns: 1,000 writes, each followed at once by `try_next`.
#[tokio::test(flavor = "multi_thread")]
async fn a_watch_shows_a_write_before_the_write_returns() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    let mut watch = c.watch_any(vec![prefix("compute/w")]).await.unwrap();
    for i in 0..1000 {
        let k = key(&format!("compute/w/k{i}"));
        let revision = c
            .put(k.clone(), b"v".to_vec(), Precondition::None)
            .await
            .unwrap();
        let event = watch
            .try_next()
            .unwrap_or_else(|| panic!("write {i} not in the watch's queue when it returned"))
            .unwrap();
        assert_eq!((event.key, event.revision), (k, revision));
    }
    s.stop().await;
}

/// Spec 5.3: a read sent after `subscribed` is served after the subscription, so "subscribe,
/// then read" misses no change, with writes racing both. While the server's store watch is not
/// made yet (its making held at a pause), the client has no `subscribed`: no read can come
/// before it.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_after_subscribed_misses_no_change() {
    let pause = Arc::new(Pause::default());
    let s = serve(With {
        pause_watch: Some(pause.clone()),
        ..Default::default()
    })
    .await;
    let c = s.client().await;
    // Another writer than this client: its writes wait for no mark of this client's watches.
    let writer = {
        let store = s.store.clone();
        tokio::spawn(async move {
            for i in 0u32..300 {
                store
                    .put(
                        // One key each: a change missed is never hidden by a later one.
                        key(&format!("compute/r/k{i}")),
                        i.to_be_bytes().to_vec(),
                        Precondition::None,
                    )
                    .await
                    .unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut subscribing = {
        let c = c.clone();
        tokio::spawn(async move { c.watch_any(vec![prefix("compute/r")]).await })
    };
    pause.reached.notified().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut subscribing)
            .await
            .is_err(),
        "`subscribed` came before the store's watch was made"
    );
    pause.go.add_permits(1);
    let mut watch = subscribing.await.unwrap().unwrap();
    let (rows, index) = Kv::read_prefixes(&c, &[prefix("compute/r")]).await.unwrap();
    let index = index.unwrap();
    writer.await.unwrap();
    // A write of this client: its change is queued when it returns, and everything before it.
    c.put(key("compute/r/end"), vec![], Precondition::None)
        .await
        .unwrap();
    let mut seen: BTreeMap<Key, Vec<u8>> = rows.into_iter().map(|(k, v)| (k, v.value)).collect();
    while let Some(e) = watch.try_next() {
        let e = e.unwrap();
        if e.revision > index {
            match e.value {
                Some(v) => seen.insert(e.key, v.to_vec()),
                None => seen.remove(&e.key),
            };
        }
    }
    let now: BTreeMap<Key, Vec<u8>> = s
        .store
        .read_prefixes(&[prefix("compute/r")])
        .await
        .unwrap()
        .0
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect();
    // The keys whose value differs, said alone (the maps are long).
    let differ: Vec<&Key> = now
        .keys()
        .chain(seen.keys())
        .filter(|k| seen.get(*k) != now.get(*k))
        .collect();
    assert!(differ.is_empty(), "changes missed: {differ:?}");
    s.stop().await;
}

/// Spec E19: another protocol number, or none, is refused `FAILED_PRECONDITION` with the
/// server's number, before the body is decoded (a body over its bound would be
/// `INVALID_ARGUMENT`).
#[tokio::test(flavor = "multi_thread")]
async fn another_protocol_number_is_refused_before_the_body() {
    let s = serve(With::default()).await;
    // One connection for every number: a connection per call could meet the bound on
    // connections before the server saw the one before close.
    let one = channel(&s.path);
    for number in [Some("999"), Some("0"), Some("x"), None] {
        let status = numbered(one.clone(), number)
            .put(over_bound_put())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{number:?}");
        assert!(
            status
                .message()
                .contains(&format!("protocol {SEAM_PROTOCOL}")),
            "{status:?}"
        );
    }
    // The right number, the same body: decoded, and refused for its size.
    let status = numbered(one, Some(number()))
        .put(over_bound_put())
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    s.stop().await;
}

/// The calls a socket's caller may not make are refused `PERMISSION_DENIED` before their body is
/// decoded: on a socket of the scheduling program's calls, the serving-only calls of `Store` and
/// every operation. On the operators' program's, an operation passes the check (S2-5c serves it).
#[tokio::test(flavor = "multi_thread")]
async fn a_call_the_caller_may_not_make_is_refused_before_its_body() {
    let s = serve(With {
        calls: Some(SCHEDULING_CALLS),
        ..Default::default()
    })
    .await;
    let mut r = raw(&s.path);
    // A key over the request's bound: `INVALID_ARGUMENT` if it were decoded.
    let long = "k".repeat(max_bytes::<v1::KeyRequest>().unwrap() + 1);
    let denied = |status: Status| {
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
    };
    denied(r.local_get(get(&long)).await.unwrap_err());
    denied(
        r.apply_read_index(v1::ApplyReadIndexRequest { within_ms: 1 })
            .await
            .unwrap_err(),
    );
    denied(
        r.read_behind_leader(v1::ReadBehindLeaderRequest {
            prefixes: vec![long.clone()],
            within_ms: 1,
        })
        .await
        .unwrap_err(),
    );
    let mut ops = v1::operations_client::OperationsClient::with_interceptor(
        channel(&s.path),
        Number(Some(number())),
    );
    denied(
        ops.node_remove(v1::NodeRequest { node: long.clone() })
            .await
            .unwrap_err(),
    );
    // A call both callers make is served.
    assert!(r.get(get("compute/a")).await.is_ok());
    assert_eq!(s.entered(), 0);
    s.stop().await;

    let s = serve(operators()).await;
    let mut ops = v1::operations_client::OperationsClient::with_interceptor(
        channel(&s.path),
        Number(Some(number())),
    );
    // Served (S2-5c): the operation's own answer, done (a node not there is removed already), not
    // a status.
    let answer = ops
        .node_remove(v1::NodeRequest { node: "n2".into() })
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(answer.answer, Some(v1::op_answer::Answer::Done(_))),
        "{answer:?}"
    );
    s.stop().await;
}

/// The server's files hold no list and no rule, and call the store only through the handle: its
/// checks are the handle's (`crates/seam/src/lib.rs`), the same in one process and across the
/// socket. No import from `torngat_store` names `Store` either, also in a list over several lines.
#[test]
fn the_server_holds_no_list_and_no_rule() {
    let (files, found) = crate::tests::scan(
        "src/server",
        &[
            "SERVING_READS",
            "SERVING_WRITES",
            "API_LOCAL_GETS",
            "holds_key",
            "holds_prefix",
            "may_read",
            "may_write",
            "reads()",
            "writes()",
            "local_gets()",
            "torngat_store::Store",
            "Store::",
            ".raft()",
        ],
    );
    assert!(found.is_empty(), "{found:#?}");
    // `mod.rs`, `socket.rs`, `watch.rs`, `operations.rs` (S2-5c) and `relay.rs` (S2-6b).
    assert_eq!(files, 5);
}

/// H2, H3 across the socket: the handle's refusals come back as themselves, and nothing is
/// written or read.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_outside_the_list_is_refused_across_the_socket() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    for k in [
        "keys/platform",
        "platform/raft/members/1",
        "platform/settings/level",
    ] {
        assert!(
            matches!(
                c.put(key(k), b"x".to_vec(), Precondition::None).await,
                Err(StoreError::Refused(_))
            ),
            "{k}"
        );
        assert!(matches!(
            c.delete(key(k), Precondition::None).await,
            Err(StoreError::Refused(_))
        ));
        assert_eq!(s.store.get(&key(k)).await.unwrap(), None);
    }
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_of_a_key_record_is_refused_across_the_socket() {
    // The operators' caller: the local read is among its calls, so that the key alone refuses it.
    let s = serve(operators()).await;
    s.store
        .put(key("keys/platform"), b"secret".to_vec(), Precondition::None)
        .await
        .unwrap();
    let c = s.client().await;
    assert!(matches!(
        c.get(&key("keys/platform")).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        c.list(&prefix("keys"), None, 10).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        Kv::read_prefixes(&c, &[prefix("platform")]).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        c.watch_any(vec![prefix("keys")]).await,
        Err(StoreError::Refused(_))
    ));
    assert!(matches!(
        c.local_get(&key("keys/platform")).await,
        Err(StoreError::Refused(_))
    ));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mixed_transaction_writes_nothing_across_the_socket() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    let txn = Transaction::new(
        vec![],
        vec![
            Operation::Put {
                key: key("compute/a"),
                value: b"1".to_vec(),
            },
            Operation::Put {
                key: key("keys/platform"),
                value: b"2".to_vec(),
            },
        ],
    );
    assert!(matches!(c.transact(txn).await, Err(StoreError::Refused(_))));
    assert_eq!(s.store.get(&key("compute/a")).await.unwrap(), None);
    assert_eq!(s.store.get(&key("keys/platform")).await.unwrap(), None);
    s.stop().await;
}

/// `ReadBehindLeader` checks each prefix against the read list before the source is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_behind_the_leader_off_the_list_is_refused_across_the_socket() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    for p in ["keys", "platform", "platform/raft/recovery"] {
        assert!(
            ReadIndexed::read_prefixes(&c, vec![prefix("compute"), prefix(p)], deadline())
                .await
                .is_err()
        );
    }
    assert_eq!(s.entered(), 0);
    assert!(
        ReadIndexed::read_prefixes(&c, vec![prefix("compute")], deadline())
            .await
            .is_ok()
    );
    assert_eq!(s.entered(), 1);
    s.stop().await;
}

/// A put, a delete or a transaction whose precondition or transaction is unset is refused
/// (`wire::required`), never taken as "always".
#[tokio::test(flavor = "multi_thread")]
async fn an_unset_precondition_is_refused_across_the_socket() {
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let invalid = |status: Status| {
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    };
    invalid(
        r.put(v1::PutRequest {
            key: "compute/a".into(),
            value: b"x".to_vec(),
            precondition: None,
        })
        .await
        .unwrap_err(),
    );
    invalid(
        r.delete(v1::DeleteRequest {
            key: "compute/a".into(),
            precondition: None,
        })
        .await
        .unwrap_err(),
    );
    invalid(
        r.transact(v1::TransactRequest { transaction: None })
            .await
            .unwrap_err(),
    );
    assert_eq!(s.store.get(&key("compute/a")).await.unwrap(), None);
    s.stop().await;
}

/// H4: the calls in flight on one connection, at n and n + 1; after the refusal the server still
/// answers.
#[tokio::test(flavor = "multi_thread")]
async fn the_calls_in_flight_are_bounded() {
    let s = serve(With {
        hold: true,
        ..Default::default()
    })
    .await;
    let r = raw(&s.path);
    let hold = |n: usize| {
        (0..n)
            .map(|_| {
                let mut r = r.clone();
                tokio::spawn(async move {
                    r.apply_read_index(v1::ApplyReadIndexRequest { within_ms: 30_000 })
                        .await
                })
            })
            .collect::<Vec<_>>()
    };
    let mut held = hold(CALLS_IN_FLIGHT - 1);
    eventually(async || s.entered() == CALLS_IN_FLIGHT - 1).await;
    // The last place. The client can have the answer a moment before the server gives its place
    // back: a call sent in that moment is refused (#139).
    assert!(r.clone().get(get("compute/a")).await.is_ok());
    eventually(async || free_calls(&s) == [1]).await;
    held.extend(hold(1));
    eventually(async || s.entered() == CALLS_IN_FLIGHT).await;
    let status = r.clone().get(get("compute/a")).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
    eventually(async || free_calls(&s) == [CALLS_IN_FLIGHT]).await;
    assert!(r.clone().get(get("compute/a")).await.is_ok());
    s.stop().await;
}

/// H4: full readings on one socket, at n and n + 1, `ReadPrefixes` and `ReadBehindLeader`
/// together.
#[tokio::test(flavor = "multi_thread")]
async fn the_full_readings_are_bounded() {
    let s = serve(With {
        hold: true,
        ..Default::default()
    })
    .await;
    let read_behind = |r: &Raw| {
        let mut r = r.clone();
        tokio::spawn(async move {
            r.read_behind_leader(v1::ReadBehindLeaderRequest {
                prefixes: vec!["compute".into()],
                within_ms: 30_000,
            })
            .await
            .map(drop)
        })
    };
    // Each on a connection of its own: the bound is the socket's.
    let (a, b) = (raw(&s.path), raw(&s.path));
    let mut held: Vec<_> = (0..FULL_READINGS - 1)
        .map(|i| read_behind(if i % 2 == 0 { &a } else { &b }))
        .collect();
    eventually(async || s.entered() == FULL_READINGS - 1).await;
    let read = |r: &Raw| {
        let mut r = r.clone();
        async move {
            r.read_prefixes(v1::PrefixesRequest {
                prefixes: vec!["compute".into()],
            })
            .await
            .map(drop)
        }
    };
    assert!(read(&b).await.is_ok());
    // As in `the_calls_in_flight_are_bounded`: its place comes back a moment later.
    eventually(async || s.readings.available_permits() == 1).await;
    held.extend([read_behind(&a)]);
    eventually(async || s.entered() == FULL_READINGS).await;
    let status = read(&b).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
    eventually(async || s.readings.available_permits() == FULL_READINGS).await;
    assert!(read(&b).await.is_ok());
    s.stop().await;
}

fn subscribe(p: &str) -> v1::WatchRequest {
    v1::WatchRequest {
        request: Some(v1::watch_request::Request::Subscribe(v1::PrefixesRequest {
            prefixes: vec![p.into()],
        })),
    }
}

/// H4: watches and views on one connection, at n and n + 1; one closed gives its place back.
#[tokio::test(flavor = "multi_thread")]
async fn the_watches_and_views_are_bounded() {
    let s = serve(With::default()).await;
    let r = raw(&s.path);
    let watch = || {
        let mut r = r.clone();
        async move {
            let mut w = r
                .watch(tokio_stream::once(subscribe("compute")))
                .await?
                .into_inner();
            let first = w.message().await?;
            assert!(matches!(
                first.and_then(|m| m.message),
                Some(v1::watch_message::Message::Subscribed(_))
            ));
            Ok::<_, Status>(w)
        }
    };
    let mut open = vec![];
    for _ in 0..WATCHES {
        open.extend([watch().await.unwrap()]);
    }
    let status = watch().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    drop(open.pop());
    eventually(async || watch().await.map(|w| open.extend([w])).is_ok()).await;

    let view = || {
        let mut r = r.clone();
        async move { r.view(v1::ViewRequest {}).await.map(Response::into_inner) }
    };
    let mut views = vec![];
    for _ in 0..VIEWS {
        let mut v = view().await.unwrap();
        assert!(v.message().await.unwrap().is_some());
        views.extend([v]);
    }
    let status = view().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    // Still served.
    assert!(r.clone().get(get("compute/a")).await.is_ok());
    s.stop().await;
}

/// H4: connections of the one user at once, at n and n + 1; a closed one gives its place back.
#[tokio::test(flavor = "multi_thread")]
async fn the_connections_are_bounded() {
    let s = serve(With::default()).await;
    let mut held = vec![];
    for _ in 0..crate::bounds::CONNECTIONS {
        let mut r = raw(&s.path);
        assert!(r.describe(describe()).await.is_ok());
        held.extend([r]);
    }
    let status = raw(&s.path).describe(describe()).await.unwrap_err();
    assert!(closed(&status), "{status:?}");
    drop(held.pop());
    eventually(async || raw(&s.path).describe(describe()).await.is_ok()).await;
    s.stop().await;
}

/// H4: a message over its bound is refused before it is decoded; one within it is decoded and
/// answered as the store answers it.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_over_its_bound_is_refused() {
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let status = r.put(over_bound_put()).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    let answer = r
        .put(v1::PutRequest {
            key: "compute/a".into(),
            value: vec![0; MAX_VALUE_LEN + 1],
            precondition: Some(Precondition::None.to_wire()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        answer.answer,
        Some(v1::write_answer::Answer::Failed(v1::StoreFailure {
            kind: Some(v1::store_failure::Kind::ValueTooLarge(_))
        }))
    ));
    // The seam's client refuses it as the store does, without sending it.
    let c = s.client().await;
    assert!(matches!(
        c.put(
            key("compute/a"),
            over_bound_put().value.clone(),
            Precondition::None
        )
        .await,
        Err(StoreError::ValueTooLarge)
    ));
    assert!(r.get(get("compute/a")).await.is_ok());
    s.stop().await;
}

/// Spec E4: a write whose connection is cut after it was applied and before its answer came is an
/// unknown outcome (`Unavailable`), never a refusal; it was applied.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_cut_by_a_lost_connection_is_an_unknown_outcome() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    let (reached, release) = s.store.pause_after_next_put(key("compute/cut"));
    let put = {
        let c = c.clone();
        tokio::spawn(async move {
            c.put(key("compute/cut"), b"v".to_vec(), Precondition::Absent)
                .await
        })
    };
    reached.await.unwrap();
    cut_all(&s.conns);
    assert!(matches!(put.await.unwrap(), Err(StoreError::Unavailable)));
    drop(release);
    assert_eq!(
        s.store
            .get(&key("compute/cut"))
            .await
            .unwrap()
            .unwrap()
            .value,
        b"v"
    );
    s.stop().await;
}

/// Spec E5, Q413 a: a transaction whose caller went away while it waited is applied whole (or
/// not at all), and it holds its place among the calls in flight until it ends: with the other
/// places taken, one more call is refused until then. (A caller of the generated code: the
/// seam's client never goes away from a write.)
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_whose_caller_went_away_is_applied_whole_or_not() {
    let s = serve(With {
        hold: true,
        ..Default::default()
    })
    .await;
    let r = raw(&s.path);
    let stalled_until = tokio::time::Instant::now() + Duration::from_secs(6);
    s.store.stall_apply_until(stalled_until).unwrap();
    let txn = Transaction::new(
        vec![],
        vec![
            Operation::Put {
                key: key("compute/t/1"),
                value: b"1".to_vec(),
            },
            Operation::Put {
                key: key("compute/t/2"),
                value: b"2".to_vec(),
            },
        ],
    );
    let gone = {
        let mut r = r.clone();
        tokio::spawn(async move {
            r.transact(v1::TransactRequest {
                transaction: Some(txn.to_wire()),
            })
            .await
        })
    };
    eventually(async || free_calls(&s) == [CALLS_IN_FLIGHT - 1]).await;
    gone.abort();
    let _ = gone.await;
    // Every other place, on the same connection.
    let held: Vec<_> = (0..CALLS_IN_FLIGHT - 1)
        .map(|_| {
            let mut r = r.clone();
            tokio::spawn(async move {
                r.apply_read_index(v1::ApplyReadIndexRequest { within_ms: 30_000 })
                    .await
            })
        })
        .collect();
    eventually(async || s.entered() == CALLS_IN_FLIGHT - 1).await;
    let status = r.clone().get(get("compute/a")).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    assert!(
        tokio::time::Instant::now() < stalled_until,
        "the write ended before the check"
    );
    // The write ends: its place comes back.
    eventually(async || r.clone().get(get("compute/a")).await.is_ok()).await;
    let one = |k: &'static str| {
        let store = s.store.clone();
        async move { store.get(&key(k)).await.unwrap() }
    };
    let (a, b) = (
        one("compute/t/1").await.unwrap(),
        one("compute/t/2").await.unwrap(),
    );
    assert_eq!(a.revision, b.revision);
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
    s.stop().await;
}

/// Without a connection the client's view fails closed: no leader known, not the leader, not a
/// voter.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_connection_the_view_knows_no_leader() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    assert_eq!(c.known_leader(), Some(1));
    assert!(c.votes());
    s.stop().await;
    eventually(async || c.known_leader().is_none()).await;
    assert!(!c.believes_leader());
    assert!(!c.votes());
    assert_eq!((c.records())(1), None);
    assert!(matches!(
        c.get(&key("compute/a")).await,
        Err(StoreError::Unavailable)
    ));
}

/// Writes `n` values of 64 KiB under `compute/<dir>/`, one write each.
async fn burst(s: &Served, dir: &str, n: usize) {
    for i in 0..n {
        s.store
            .put(
                key(&format!("compute/{dir}/{i}")),
                vec![1; 64 << 10],
                Precondition::None,
            )
            .await
            .unwrap();
    }
}

/// H4: an answer the client does not read keeps its place while HTTP/2 has not taken all of it:
/// with every full reading left unread (each more than HTTP/2 holds unread), one more is refused;
/// once they are dropped, one is served. A connection that is cut gives the places of its unread
/// answers back.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_not_read_keeps_its_place() {
    let s = serve(With::default()).await;
    burst(&s, "big", 120).await;
    let r = raw(&s.path);
    let read = || {
        let mut r = r.clone();
        async move {
            r.read_prefixes(v1::PrefixesRequest {
                prefixes: vec!["compute".into()],
            })
            .await
        }
    };
    let mut unread = vec![];
    for _ in 0..FULL_READINGS {
        unread.extend([read().await.unwrap().into_inner()]);
    }
    let status = read().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    drop(unread);
    eventually(async || read().await.is_ok()).await;

    eventually(async || s.readings.available_permits() == FULL_READINGS).await;
    let _unread = read().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(s.readings.available_permits(), FULL_READINGS - 1);
    cut_all(&s.conns);
    eventually(async || s.readings.available_permits() == FULL_READINGS).await;
    s.stop().await;
}

/// The frames of an answer, given one by one.
struct Frames(std::collections::VecDeque<http_body::Frame<Bytes>>);

impl http_body::Body for Frames {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Status>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

/// An answer's place is held while its data is given, and is free once its trailers are: before they
/// can reach the client (fails first: it was held until the answer was dropped, after that). One that
/// is dropped before its end gives it back too.
#[tokio::test]
async fn an_answer_s_place_is_free_before_its_end_is_sent() {
    let places = Arc::new(Semaphore::new(1));
    let answer = || {
        let data = http_body::Frame::data(Bytes::from_static(b"x"));
        let trailers = http_body::Frame::trailers(http::HeaderMap::new());
        let held = place(&places, "calls").unwrap();
        Held {
            body: tonic::body::Body::new(Frames([data, trailers].into())),
            place: holding((), held).extensions_mut().remove(),
        }
    };
    let next = async |held: &mut Held| {
        let frame =
            std::future::poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut *held), cx));
        frame.await.unwrap().unwrap()
    };
    let mut held = answer();
    assert!(next(&mut held).await.is_data());
    assert_eq!(places.available_permits(), 0);
    assert!(next(&mut held).await.is_trailers());
    assert_eq!(places.available_permits(), 1);
    drop(held);

    let mut held = answer();
    assert!(next(&mut held).await.is_data());
    assert_eq!(places.available_permits(), 0);
    drop(held);
    assert_eq!(places.available_permits(), 1);
}

fn subscribed(m: Result<Option<v1::WatchMessage>, Status>) -> bool {
    matches!(
        m.unwrap().and_then(|m| m.message),
        Some(v1::watch_message::Message::Subscribed(_))
    )
}

/// A burst of groups over the server's queue, to a client that does not read meanwhile (more
/// than HTTP/2 holds unread too), does not end the watch: the groups wait in the store's watch,
/// whose buffer is the bound, and all come once the client reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_over_the_watch_queue_does_not_lag() {
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let mut w = r
        .watch(tokio_stream::once(subscribe("compute/burst")))
        .await
        .unwrap()
        .into_inner();
    assert!(subscribed(w.message().await));
    let groups = 4 * crate::bounds::WATCH_QUEUE;
    burst(&s, "burst", groups).await;
    for i in 0..groups {
        match w.message().await.unwrap().and_then(|m| m.message) {
            Some(v1::watch_message::Message::Group(_)) => {}
            other => panic!("after {i} groups: {:?}", other.map(|_| "not a group")),
        }
    }
    s.stop().await;
}

/// Spec 4.5: a server that stops ends its watches with `watch_lagged` (list again, maybe from
/// another server), not `closed`; the client's watch says `WatchLagged`.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_ends_its_watches_with_watch_lagged() {
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let mut w = r
        .watch(tokio_stream::once(subscribe("compute")))
        .await
        .unwrap()
        .into_inner();
    assert!(subscribed(w.message().await));
    let c = s.client().await;
    let mut cw = c.watch_any(vec![prefix("compute")]).await.unwrap();
    s.stop().await;
    let last = w.message().await.unwrap().and_then(|m| m.message);
    assert!(
        matches!(
            last.clone(),
            Some(v1::watch_message::Message::Ended(f))
                if matches!(StoreError::from_wire(f.clone()), Ok(StoreError::WatchLagged))
        ),
        "{last:?}"
    );
    assert!(matches!(cw.next().await, Err(StoreError::WatchLagged)));
}

/// A watch holds at most `WATCH_QUEUE` progress requests unanswered; one more ends it
/// (`RESOURCE_EXHAUSTED`).
#[tokio::test(flavor = "multi_thread")]
async fn progress_requests_past_the_queue_end_the_watch() {
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let (tx, rx) = mpsc::channel(crate::bounds::WATCH_QUEUE + 2);
    tx.send(subscribe("compute")).await.unwrap();
    let mut w = r.watch(ReceiverStream::new(rx)).await.unwrap().into_inner();
    assert!(subscribed(w.message().await));
    // An entry far ahead: none is answered.
    for _ in 0..=crate::bounds::WATCH_QUEUE {
        tx.send(v1::WatchRequest {
            request: Some(v1::watch_request::Request::Progress(u64::MAX / 2)),
        })
        .await
        .unwrap();
    }
    let end = tokio::time::timeout(Duration::from_secs(5), w.message())
        .await
        .expect("the watch did not end");
    assert_eq!(
        end.unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "a progress request over the bound"
    );
    s.stop().await;
}

/// A progress request that crosses, on its way, the mark that covers it is answered by that mark and
/// is not held as unanswered (fails first: `RESOURCE_EXHAUSTED`). The client is sure to have the
/// mark or to get it: the server puts a mark on the watch's answer stream before it reads the next
/// request, and that stream keeps its order and loses nothing unless it ends, which ends the watch.
/// So the client counts the request as answered, and may ask as many again. Here one request far
/// ahead stays unanswered, a write makes a mark, a full count of requests asks for that mark or for
/// the entry before it, and then come as many far ahead as the bound still leaves. No waiting: the
/// server reads requests in order, so how it refuses the one after them, which no watch may send,
/// says that it took all.
#[tokio::test(flavor = "multi_thread")]
async fn a_progress_request_a_sent_mark_covers_is_not_held() {
    const FULL: usize = crate::bounds::WATCH_QUEUE;
    const FAR: u64 = u64::MAX / 2;
    let s = serve(With::default()).await;
    let mut r = raw(&s.path);
    let (tx, rx) = mpsc::channel(2 * FULL + 2);
    let ask = async |i| {
        let request = Some(v1::watch_request::Request::Progress(i));
        tx.send(v1::WatchRequest { request }).await.unwrap();
    };
    tx.send(subscribe("compute")).await.unwrap();
    let mut w = r.watch(ReceiverStream::new(rx)).await.unwrap().into_inner();
    assert!(subscribed(w.message().await));
    ask(FAR).await;
    r.put(v1::PutRequest {
        key: "compute/a".into(),
        value: b"x".to_vec(),
        precondition: Some(Precondition::None.to_wire()),
    })
    .await
    .unwrap();
    let marked = loop {
        match w.message().await.unwrap().and_then(|m| m.message) {
            Some(v1::watch_message::Message::Progress(at)) => break at,
            Some(v1::watch_message::Message::Group(_)) => {}
            other => panic!("{other:?}"),
        }
    };
    for n in 0..FULL as u64 {
        ask(marked - n % 2).await;
    }
    for _ in 1..FULL {
        ask(FAR).await;
    }
    tx.send(subscribe("compute")).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), w.message()).await;
    let end = end.expect("the watch did not end").unwrap_err();
    assert_eq!(end.code(), tonic::Code::InvalidArgument, "{end:?}");
    s.stop().await;
}

/// The seam's client holds a write's place until the write ends, also after its caller went away
/// (as the server does): it never has more calls in flight than the server's bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_s_write_holds_its_place_until_it_ends() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    s.store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .unwrap();
    let put = {
        let c = c.clone();
        tokio::spawn(async move {
            c.put(key("compute/held"), b"v".to_vec(), Precondition::None)
                .await
        })
    };
    eventually(async || c.free_calls() == CALLS_IN_FLIGHT - 1).await;
    put.abort();
    let _ = put.await;
    assert_eq!(
        c.free_calls(),
        CALLS_IN_FLIGHT - 1,
        "the place went with its caller"
    );
    eventually(async || s.store.get(&key("compute/held")).await.unwrap().is_some()).await;
    eventually(async || c.free_calls() == CALLS_IN_FLIGHT).await;
    s.stop().await;
}

/// The seam's client queues where its server would refuse: a call that waited for a place finds one,
/// also when many end together and as many wait. Full readings and calls in flight, each at many
/// times or twice its bound. It passes on the code before too, unless the server gives its places
/// back late (30 ms): the guard is `an_answer_s_place_is_free_before_its_end_is_sent`.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_waited_for_a_place_is_not_refused() {
    let s = serve(With::default()).await;
    let c = Seam::connected(s.client().await);
    let readings = (0..10 * FULL_READINGS).map(|_| {
        let c = c.clone();
        tokio::spawn(async move { c.read_prefixes(&[prefix("compute")]).await.map(drop) })
    });
    let gets = (0..2 * CALLS_IN_FLIGHT).map(|_| {
        let c = c.clone();
        tokio::spawn(async move { c.get(&key("compute/a")).await.map(drop) })
    });
    let (readings, gets): (Vec<_>, Vec<_>) = (readings.collect(), gets.collect());
    for (what, asked) in [("full readings", readings), ("calls", gets)] {
        let mut refused = 0;
        for a in asked {
            refused += usize::from(a.await.unwrap().is_err());
        }
        assert_eq!(refused, 0, "{what} refused");
    }
    s.stop().await;
}

/// A server that stops lets the calls in flight end for its grace, then returns: a call still
/// held is cut (an unknown outcome to its client), and the socket's file is removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_cuts_what_its_grace_did_not_end() {
    let grace = Duration::from_secs(1);
    let mut s = serve(With {
        grace: Some(grace),
        ..Default::default()
    })
    .await;
    let c = s.client().await;
    s.store
        .stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(20))
        .unwrap();
    let put = {
        let c = c.clone();
        tokio::spawn(async move {
            c.put(key("compute/cut"), b"v".to_vec(), Precondition::None)
                .await
        })
    };
    eventually(async || free_calls(&s).contains(&(CALLS_IN_FLIGHT - 1))).await;
    let stopped_at = tokio::time::Instant::now();
    let _ = s.stop.take().map(|s| s.send(()));
    // Serving still, within the grace.
    assert!(
        tokio::time::timeout(grace / 2, &mut s.task).await.is_err(),
        "serve returned before its grace"
    );
    tokio::time::timeout(Duration::from_secs(5), &mut s.task)
        .await
        .expect("serve did not return after its grace")
        .unwrap()
        .unwrap();
    assert!(stopped_at.elapsed() >= grace);
    let cut = tokio::time::timeout(Duration::from_secs(5), put)
        .await
        .expect("the held write was not cut")
        .unwrap();
    assert!(matches!(cut, Err(StoreError::Unavailable)), "{cut:?}");
    assert!(!s.path.exists(), "the socket's file is still there");
}

/// #144 S2-6e (fails first: they held the stop for the whole of `CALL_WITHIN`, 30 s): a client
/// that keeps its connections open and does nothing on them, not even HTTP/2's own first bytes,
/// does not hold a server that stops, while a write in flight on another keeps its connection
/// until it ended and is answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_with_no_call_does_not_hold_the_stop() {
    let mut s = serve(With::default()).await;
    let c = s.client().await;
    let _silent = UnixStream::connect(&s.path).await.unwrap();
    eventually(async || {
        s.conns
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.strong_count() > 0)
            .count()
            == 2
    })
    .await;
    let held = Duration::from_secs(4);
    s.store
        .stall_apply_until(tokio::time::Instant::now() + held)
        .unwrap();
    let put = tokio::spawn(async move {
        c.put(key("compute/kept"), b"v".to_vec(), Precondition::None)
            .await
    });
    eventually(async || free_calls(&s).contains(&(CALLS_IN_FLIGHT - 1))).await;
    let stopped_at = tokio::time::Instant::now();
    let _ = s.stop.take().map(|s| s.send(()));
    tokio::time::timeout(Duration::from_secs(12), &mut s.task)
        .await
        .expect("a silent connection held the stop")
        .unwrap()
        .unwrap();
    assert!(
        stopped_at.elapsed() >= Duration::from_secs(2),
        "the write was not waited for"
    );
    assert!(put.await.unwrap().is_ok(), "the write's answer was cut");
}

/// A server that stops removes its socket's file only if it is still the one it bound: a new
/// socket that took the path meanwhile (another server's) stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_leaves_a_socket_that_took_its_place() {
    use std::os::unix::fs::MetadataExt;
    let mut s = serve(With::default()).await;
    let path = s.path.clone();
    std::fs::remove_file(&path).unwrap();
    let newer = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let ino = std::fs::symlink_metadata(&path).unwrap().ino();
    // Stopped by hand: `Served::stop` drops the test's directory, the socket's with it.
    let _ = s.stop.take().map(|s| s.send(()));
    tokio::time::timeout(Duration::from_secs(40), &mut s.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let left = std::fs::symlink_metadata(&path).expect("the newer socket was removed");
    assert_eq!(left.ino(), ino);
    drop(newer);
}

/// R5: once the server said Raft stopped, the client says so, also without a connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_view_stays_stopped() {
    let s = serve(With::default()).await;
    let c = s.client().await;
    assert!(!c.stopped());
    s.store.shutdown().await.unwrap();
    eventually(async || c.stopped()).await;
    eventually(async || !c.viewing()).await;
    assert!(c.stopped());
    s.stop().await;
}

/// Forwards `from` to `to` until `hung`; then holds both open and forwards nothing.
async fn forward(
    mut from: tokio::net::unix::OwnedReadHalf,
    mut to: tokio::net::unix::OwnedWriteHalf,
    mut hung: tokio::sync::watch::Receiver<bool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0; 64 << 10];
    loop {
        tokio::select! {
            n = from.read(&mut buf) => match n {
                Ok(0) | Err(_) => return,
                Ok(n) => if to.write_all(&buf[..n]).await.is_err() { return },
            },
            () = async { let _ = hung.wait_for(|h| *h).await; } => std::future::pending::<()>().await,
        }
    }
}

/// A proxy in front of `s`'s socket, which stops forwarding (and keeps both connections open)
/// once `true` is sent on the sender it gives: its socket's path, and its directory.
fn hanging_proxy(
    s: &Served,
) -> (
    std::path::PathBuf,
    tokio::sync::watch::Sender<bool>,
    tempfile::TempDir,
) {
    let proxy_dir = tempfile::tempdir().unwrap();
    let proxy = proxy_dir.path().join("proxy.sock");
    let listener = tokio::net::UnixListener::bind(&proxy).unwrap();
    let (hang, hung) = tokio::sync::watch::channel(false);
    let server = s.path.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(upstream) = UnixStream::connect(&server).await else {
                return;
            };
            let (cr, cw) = client.into_split();
            let (ur, uw) = upstream.into_split();
            tokio::spawn(forward(cr, uw, hung.clone()));
            tokio::spawn(forward(ur, cw, hung.clone()));
        }
    });
    (proxy, hang, proxy_dir)
}

/// F10: a server that hangs (here, a proxy in front of it that stops forwarding and keeps the
/// connection open) ends the client's view by HTTP/2's keepalive: it fails closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_hung_server_ends_the_client_s_view() {
    let s = serve(With::default()).await;
    let (proxy, hang, _dir) = hanging_proxy(&s);
    let c = Client::connect(Config {
        path: proxy,
        server_uid: me().0,
        caller: Caller::Serving,
    })
    .await
    .unwrap();
    assert_eq!(c.known_leader(), Some(1));
    hang.send_replace(true);
    eventually(async || c.known_leader().is_none()).await;
    assert!(!c.believes_leader());
    s.stop().await;
}

/// A point where a server's watch waits, just before its store's watch is made, until the test
/// lets it go.
pub(super) struct Pause {
    reached: tokio::sync::Notify,
    go: Semaphore,
}

impl Default for Pause {
    fn default() -> Self {
        Self {
            reached: tokio::sync::Notify::new(),
            go: Semaphore::new(0),
        }
    }
}

impl Pause {
    pub(super) async fn wait(&self) {
        self.reached.notify_one();
        drop(self.go.acquire().await);
    }
}
// ---- The operations across the socket (#144 S2-5c) ----

/// The controller program's operations as a test gives them: each records what it was asked (a
/// secret's bytes too: a test's), waits at `hold` when there is one, counts its end, and answers
/// `refuse`'s error when set, else a fixed answer; the backup is `backup`.
#[derive(Default)]
struct Fake {
    asked: std::sync::Mutex<Vec<String>>,
    refuse: std::sync::Mutex<Option<fn() -> OpError>>,
    hold: Option<Arc<Pause>>,
    ended: AtomicUsize,
    backup: std::sync::Mutex<Option<Vec<u8>>>,
    /// The next backup's making panics.
    backup_panics: std::sync::atomic::AtomicBool,
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn certificate() -> crate::Certificate {
    crate::Certificate {
        chain_pem: "chain".into(),
        not_after: time::OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap(),
    }
}

impl Fake {
    async fn answer<T>(&self, asked: String, ok: T) -> Result<T, OpError> {
        self.asked.lock().unwrap().push(asked);
        if let Some(h) = &self.hold {
            h.wait().await;
        }
        self.ended.fetch_add(1, Ordering::SeqCst);
        match *self.refuse.lock().unwrap() {
            Some(e) => Err(e()),
            None => Ok(ok),
        }
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    fn refuse(&self, e: Option<fn() -> OpError>) {
        *self.refuse.lock().unwrap() = e;
    }
}

impl crate::Operations for Fake {
    fn renew_certificate(
        &self,
        node: Name,
        caller: uuid::Uuid,
        csr_der: Vec<u8>,
    ) -> crate::OpFuture<'_, crate::Certificate> {
        Box::pin(self.answer(format!("renew {node} {caller} {csr_der:?}"), certificate()))
    }

    fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> crate::OpFuture<'_, crate::FirstCertificates> {
        let first = crate::FirstCertificates {
            member: 7,
            peer: certificate(),
            controller: (!controller_csr_der.is_empty()).then(certificate),
        };
        let asked = format!("first {node} {cert_der:?} {peer_csr_der:?} {controller_csr_der:?}");
        Box::pin(self.answer(asked, first))
    }

    fn join_file_key(&self, j: crate::FileKeyJoin) -> crate::OpFuture<'_, crate::Certificate> {
        let asked = format!(
            "file {} {} {:?} {:?} {:?}",
            j.node,
            j.token_id,
            j.token_secret.expose(),
            j.csr_der,
            j.peer
        );
        Box::pin(self.answer(asked, certificate()))
    }

    fn join_begin(&self, j: crate::TpmJoin) -> crate::OpFuture<'_, crate::Challenge> {
        let asked = format!(
            "begin {} {} {:?} {:?} {:?} {:?} {:?} {}",
            j.node,
            j.token_id,
            j.token_secret.expose(),
            j.csr_der,
            j.ek_cert_der,
            j.ak_public,
            j.node_key_public,
            j.root_disk
        );
        let challenge = crate::Challenge {
            challenge_id: "c1".into(),
            id_object: vec![1],
            encrypted_secret: vec![2],
            nonce: vec![3],
        };
        Box::pin(self.answer(asked, challenge))
    }

    fn join_finish(&self, a: crate::TpmAnswer) -> crate::OpFuture<'_, crate::Certificate> {
        let boot = a
            .boot
            .map(|b| (b.quote, b.signature, b.pcr7, b.pcr11, b.event_log));
        let asked = format!(
            "finish {} {:?} {:?} {:?} {boot:?} {:?}",
            a.challenge_id,
            a.activated_secret.expose(),
            a.certify_attest,
            a.certify_signature,
            a.peer
        );
        Box::pin(self.answer(asked, certificate()))
    }

    fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> crate::OpFuture<'_, crate::Certificate> {
        Box::pin(self.answer(format!("resume {node} {csr_der:?} {peer:?}"), certificate()))
    }

    fn join_renew_with_token(
        &self,
        token: crate::Secret,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> crate::OpFuture<'_, crate::Certificate> {
        let asked = format!("token {:?} {csr_der:?} {peer:?}", token.expose());
        Box::pin(self.answer(asked, certificate()))
    }

    fn server_certificate(
        &self,
        role: torngat_pki::ServerRole,
        csr_der: Vec<u8>,
    ) -> crate::OpFuture<'_, crate::Certificate> {
        Box::pin(self.answer(format!("server {role:?} {csr_der:?}"), certificate()))
    }
}

/// The key a test's `Volume.Key` gives.
const KEY: [u8; 32] = [9; 32];

impl crate::PlatformKeyOperations for Fake {
    fn volume_key(
        &self,
        node: Name,
        caller: uuid::Uuid,
        scope: torngat_api::Scope,
        name: Name,
        uid: uuid::Uuid,
        epoch: u64,
    ) -> crate::KeyFuture<'_> {
        let asked = format!("key {node} {caller} {scope:?} {name} {uid} {epoch}");
        Box::pin(async move {
            crate::VolumeKeyAnswer {
                writes: 1,
                key: self
                    .answer(asked, ())
                    .await
                    .map(|()| torngat_keys::Secret::received(zeroize::Zeroizing::new(KEY))),
            }
        })
    }
}

/// The secret a test's `Provider.OpenSecret` gives.
const CLIENT_SECRET: &str = "a+secret/é ";

fn client_secret(text: &str) -> torngat_keys::Text {
    torngat_keys::Text::new(zeroize::Zeroizing::new(text.to_owned())).unwrap()
}

impl crate::ProviderSecretOperations for Fake {
    fn seal_provider_secret(
        &self,
        at: crate::ProviderAt,
        secret: Arc<torngat_keys::Text>,
        by: String,
        proof: crate::Proof,
    ) -> crate::OpFuture<'_, ()> {
        let asked = format!("seal {at:?} {} {by} {proof:?}", secret.expose());
        Box::pin(self.answer(asked, ()))
    }

    fn open_provider_secret(
        &self,
        at: crate::ProviderAt,
    ) -> crate::OpFuture<'_, torngat_keys::Text> {
        Box::pin(self.answer(format!("open {at:?}"), client_secret(CLIENT_SECRET)))
    }
}

impl crate::BackupOperations for Fake {
    fn make_backup(&self) -> crate::BackupFuture<'_> {
        let backup = self
            .backup
            .lock()
            .unwrap()
            .clone()
            .map(crate::SealedBackup::new);
        if self.backup_panics.swap(false, Ordering::SeqCst) {
            return Box::pin(async { panic!("a backup's making panics (a test's)") });
        }
        Box::pin(self.answer("backup".into(), backup))
    }
}

/// A handle of `s`'s caller with `f`'s operations on `s`'s store: what the same call gives in one
/// process.
fn handle(s: &Served, f: &Arc<Fake>) -> Seam {
    Seam::serving(s.store.clone(), Some(n("n1")))
        .of_caller(s.here.caller())
        .with_operations(f.clone())
        .with_platform_key_operations(f.clone())
        .with_provider_secret_operations(f.clone())
        .with_backup_operations(f.clone())
}

/// A server of `f`'s operations and a client of it.
async fn served_with(f: &Arc<Fake>) -> (Served, Client) {
    served_as(With::default(), f).await
}

/// [`served_with`] of the caller that `with` names.
async fn served_as(with: With, f: &Arc<Fake>) -> (Served, Client) {
    let s = serve(With {
        ops: Some(f.clone()),
        ..with
    })
    .await;
    let c = s.client().await;
    (s, c)
}

/// The client's answer and the handle's are the same, as `Debug` shows them, and when `f` is
/// given, the operation was asked the same both times.
async fn alike<T: std::fmt::Debug>(
    f: Option<&Fake>,
    client: impl Future<Output = T>,
    handle: impl Future<Output = T>,
) -> String {
    let client = format!("{:?}", client.await);
    assert_eq!(client, format!("{:?}", handle.await));
    if let Some(f) = f {
        let asked = f.asked.lock().unwrap();
        assert_eq!(asked[asked.len() - 2], asked[asked.len() - 1]);
    }
    client
}

const PEER: Option<std::net::SocketAddr> = Some(std::net::SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 7)),
    7445,
));

fn file_join() -> crate::FileKeyJoin {
    crate::FileKeyJoin {
        node: n("n2"),
        token_id: "t1".into(),
        token_secret: crate::Secret::new(b"secret".to_vec()),
        csr_der: vec![1, 2],
        peer: PEER,
    }
}

/// Every operation of the signing and joining, the key and the backup, across the socket, asked
/// with what it was given and answering what the handle answers (spec test 18), done and
/// refused: each answer's type carries its failure. Each through a caller that may ask it (#571).
#[tokio::test(flavor = "multi_thread")]
async fn every_operation_crosses_the_socket_with_its_arguments_and_answer() {
    use crate::{BackupOperations as _, Operations as _, PlatformKeyOperations as _};
    use crate::{Proof, ProviderSecretOperations as _};
    let f = Arc::new(Fake {
        backup: std::sync::Mutex::new(Some(vec![5; 3])),
        ..Default::default()
    });
    let (s, c) = served_with(&f).await;
    let h = handle(&s, &f);
    let (operators, oc) = served_as(operators(), &f).await;
    let oh = handle(&operators, &f);
    let (customers, tc) = served_as(customers(), &f).await;
    let th = handle(&customers, &f);
    let uid = uuid::Uuid::from_u128(5);
    let project = torngat_api::Scope::Project {
        org: n("o"),
        project: n("p"),
    };
    for refused in [
        None,
        Some((|| OpError::Refused("no".into())) as fn() -> OpError),
    ] {
        f.refuse(refused);
        let shown = alike(
            Some(&f),
            c.renew_certificate(n("n2"), uid, vec![1]),
            h.renew_certificate(n("n2"), uid, vec![1]),
        )
        .await;
        assert_eq!(shown.starts_with("Ok("), refused.is_none(), "{shown}");
        for controller in [vec![], vec![4]] {
            alike(
                Some(&f),
                c.first_certificates(n("n2"), vec![1], vec![2], controller.clone()),
                h.first_certificates(n("n2"), vec![1], vec![2], controller),
            )
            .await;
        }
        alike(
            Some(&f),
            c.join_file_key(file_join()),
            h.join_file_key(file_join()),
        )
        .await;
        let tpm = || crate::TpmJoin {
            node: n("n3"),
            token_id: "t2".into(),
            token_secret: crate::Secret::new(b"s2".to_vec()),
            csr_der: vec![1],
            ek_cert_der: vec![2],
            ak_public: vec![3],
            node_key_public: vec![4],
            root_disk: 2,
        };
        let challenge = c.join_begin(tpm()).await;
        alike(Some(&f), async { challenge }, h.join_begin(tpm())).await;
        if refused.is_none() {
            let c1 = c.join_begin(tpm()).await.unwrap();
            assert_eq!(
                (c1.challenge_id, c1.id_object, c1.encrypted_secret, c1.nonce),
                ("c1".into(), vec![1], vec![2], vec![3])
            );
        }
        for boot in [true, false] {
            let answer = || crate::TpmAnswer {
                challenge_id: "c1".into(),
                activated_secret: crate::Secret::new(b"act".to_vec()),
                certify_attest: vec![1],
                certify_signature: vec![2],
                boot: boot.then(|| crate::BootQuote {
                    quote: vec![3],
                    signature: vec![4],
                    pcr7: vec![5],
                    pcr11: vec![6],
                    event_log: vec![7; 1000],
                }),
                peer: PEER,
            };
            alike(Some(&f), c.join_finish(answer()), h.join_finish(answer())).await;
        }
        alike(
            Some(&f),
            c.join_resume(n("n2"), vec![1], PEER),
            h.join_resume(n("n2"), vec![1], PEER),
        )
        .await;
        alike(
            Some(&f),
            c.join_renew_with_token(crate::Secret::new(b"tok".to_vec()), vec![1], None),
            h.join_renew_with_token(crate::Secret::new(b"tok".to_vec()), vec![1], None),
        )
        .await;
        for (c, h, role) in [
            (&c, &h, torngat_pki::ServerRole::Controller),
            (&oc, &oh, torngat_pki::ServerRole::Platform),
            (&tc, &th, torngat_pki::ServerRole::Api),
        ] {
            alike(
                Some(&f),
                c.server_certificate(role, vec![1]),
                h.server_certificate(role, vec![1]),
            )
            .await;
        }
        let key = c
            .volume_key(n("n2"), uid, project.clone(), n("v"), uid, 1)
            .await;
        let shown = alike(
            Some(&f),
            async { key },
            h.volume_key(n("n2"), uid, project.clone(), n("v"), uid, 1),
        )
        .await;
        assert!(shown.starts_with("VolumeKeyAnswer { writes: 1"), "{shown}");
        if refused.is_none() {
            let key = c
                .volume_key(n("n2"), uid, project.clone(), n("v"), uid, 1)
                .await;
            assert_eq!(*key.key.unwrap().expose(), KEY);
        }
        let at = || crate::ProviderAt {
            organization: n("o"),
            provider: n("p"),
            revision: 300,
        };
        let secret = Arc::new(client_secret("s ê"));
        let proof = || {
            Proof::new(vec![torngat_store::Condition::Revision {
                key: self::key("iam/orgs/o/a"),
                revision: 4,
            }])
        };
        let shown = alike(
            Some(&f),
            tc.seal_provider_secret(at(), secret.clone(), "b".into(), proof()),
            th.seal_provider_secret(&at(), &secret, "b", proof()),
        )
        .await;
        assert_eq!(shown == "Ok(())", refused.is_none(), "{shown}");
        let opened = tc.open_provider_secret(at()).await;
        if let Ok(opened) = &opened {
            assert_eq!(opened.expose(), CLIENT_SECRET);
        }
        let shown = alike(Some(&f), async { opened }, th.open_provider_secret(at())).await;
        assert!(!shown.contains("secret/"), "{shown}");
        alike(Some(&f), oc.make_backup(), oh.make_backup()).await;
        for c in [&c, &oc, &tc] {
            assert_eq!(c.fault(), None);
        }
    }
    for s in [s, operators, customers] {
        s.stop().await;
    }
}

/// Every error an operation gives crosses the socket as itself, as the handle gives it (spec
/// test 18, each refusal kind; `Volume.Key`'s with its count of writes), and none is a fault the
/// client ends on: no refusal is a `FAILED_PRECONDITION` status, the protocol number's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_of_an_operation_crosses_the_socket_as_itself() {
    use crate::{Operations as _, PlatformKeyOperations as _};
    let f = Arc::new(Fake::default());
    let (s, c) = served_with(&f).await;
    let h = handle(&s, &f);
    let uid = uuid::Uuid::from_u128(5);
    let all: &[fn() -> OpError] = &[
        || OpError::Refused("refused".into()),
        || OpError::Holds(crate::on_node::HOLDS.to_vec()),
        || OpError::Conflict("conflict".into()),
        || OpError::Denied("denied".into()),
        || OpError::Invalid("invalid".into()),
        || OpError::Unavailable("unavailable".into()),
        || OpError::Unimplemented("unimplemented".into()),
        || OpError::Exists("exists".into()),
        || OpError::NotFound("not found".into()),
        || OpError::Exhausted("exhausted".into()),
        || OpError::Member(torngat_members::MemberError::Contended),
        || OpError::Store(StoreError::NotLeader { leader: Some(3) }),
        || OpError::Store(StoreError::Unavailable),
        || OpError::Internal("internal".into()),
        || OpError::Lost("lost".into()),
        || OpError::ProofMoved,
    ];
    for e in all {
        f.refuse(Some(*e));
        let shown = alike(
            Some(&f),
            c.renew_certificate(n("n2"), uid, vec![1]),
            h.renew_certificate(n("n2"), uid, vec![1]),
        )
        .await;
        assert_eq!(shown, format!("{:?}", Err::<(), _>(e())));
        let shown = alike(
            Some(&f),
            c.volume_key(n("n2"), uid, torngat_api::Scope::Platform, n("v"), uid, 1),
            h.volume_key(n("n2"), uid, torngat_api::Scope::Platform, n("v"), uid, 1),
        )
        .await;
        assert_eq!(
            shown,
            format!("VolumeKeyAnswer {{ writes: 1, key: Err({:?}) }}", e())
        );
        assert_eq!(c.fault(), None, "{shown}");
    }
    s.stop().await;
}

/// The three operations of S2-2 across the socket give what the handle gives, on a real store:
/// a controller's own node refused, a node not there, a volume not there (spec test 18).
#[tokio::test(flavor = "multi_thread")]
async fn the_operations_of_s2_2_cross_the_socket_as_the_handle_gives_them() {
    let s = serve(operators()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), Some(n("n1"))).for_operators();
    let record = || torngat_pki::RenewalTokenRecord {
        secret_sha256: "ab".repeat(32),
        create_time: time::OffsetDateTime::from_unix_timestamp(1).unwrap(),
        expire_time: time::OffsetDateTime::from_unix_timestamp(2).unwrap(),
    };
    for node in ["n1", "n2"] {
        let removed = alike(None, c.remove_node(&n(node)), h.remove_node(&n(node))).await;
        let token = alike(
            None,
            c.renewal_token(&n(node), record(), crate::Proof::default()),
            h.renewal_token(&n(node), record(), crate::Proof::default()),
        )
        .await;
        // The controller's own node: both refused.
        if node == "n1" {
            assert!(removed.starts_with("Err(Refused("), "{removed}");
            assert!(token.starts_with("Err(Refused("), "{token}");
        }
    }
    let project = torngat_api::Scope::Project {
        org: n("o"),
        project: n("p"),
    };
    let uid = uuid::Uuid::now_v7();
    assert_eq!(c.fault(), None);
    s.stop().await;
    // The third is the serving caller's.
    let s = serve(With::default()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), Some(n("n1")));
    alike(
        None,
        c.destroy_volume_key(&project, &n("v"), uid),
        h.destroy_volume_key(&project, &n("v"), uid),
    )
    .await;
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// An operation's proof crosses the socket and is taken as the handle takes it, by each of the two
/// that have one (#556): refused when it does not hold, when it names a key off the caller's read
/// list (whether the key is there is not told), and when it has more conditions than the write has
/// room for beside the operation's own. With as many as there is room for, all holding, it is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_proof_crosses_the_socket_as_the_handle_takes_it() {
    let s = serve(operators()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), None).for_operators();
    let level = torngat_members::level::Level::new(2026, 1).unwrap();
    torngat_members::level::write_first(&s.store, level)
        .await
        .unwrap();
    crate::tests::members::standby(&s.store, "n2", "file").await;
    let now = time::OffsetDateTime::now_utc();
    let record = || torngat_pki::RenewalTokenRecord {
        secret_sha256: "ab".repeat(32),
        create_time: now,
        expire_time: now + time::Duration::days(1),
    };
    let absent = |keys: &[String]| {
        let absent = |k: &String| torngat_store::Condition::Absent { key: key(k) };
        crate::Proof::new(keys.iter().map(absent).collect())
    };
    let many = |count| -> Vec<_> { (0..count).map(|i| format!("iam/platform/{i}")).collect() };
    let n2 = n("n2");
    for (keys, want) in [
        (vec!["platform/nodes/n2".to_owned()], "Err(ProofMoved)"),
        (vec!["keys/platform".into()], "Err(Store(Refused("),
        (many(16), "Err(Internal(\"a proof of 16 conditions"),
    ] {
        let hold = alike(
            None,
            c.set_level_hold(true, absent(&keys)),
            h.set_level_hold(true, absent(&keys)),
        );
        let token = alike(
            None,
            c.renewal_token(&n2, record(), absent(&keys)),
            h.renewal_token(&n2, record(), absent(&keys)),
        );
        for shown in [hold.await, token.await] {
            assert!(shown.starts_with(want), "{shown}");
        }
    }
    let most = absent(&many(15));
    let held = c.set_level_hold(true, most.clone()).await;
    assert!(held.unwrap().hold);
    assert!(!c.renewal_token(&n2, record(), most).await.unwrap());
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// The same for the two operations on a member that have a proof (#556): the renewal and the end of a
/// wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_operation_s_proof_crosses_the_socket_as_the_handle_takes_it() {
    let s = serve(operators()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), None).for_operators();
    m::prepare(&s.store).await;
    m::standby(&s.store, "n1", "file").await;
    let ready = m::record(&s.store, "n1", MemberKind::NonVoting, MemberState::Ready).await;
    m::standby(&s.store, "n2", "file").await;
    let gone = m::record(&s.store, "n2", MemberKind::NonVoting, MemberState::Removed).await;
    let ending = || crate::EndWait {
        how: How::Forgotten,
        kind: None,
        by: None,
        drop_report_time: false,
    };
    let absent = |keys: &[String]| {
        let absent = |k: &String| torngat_store::Condition::Absent { key: key(k) };
        crate::Proof::new(keys.iter().map(absent).collect())
    };
    let many = |count| -> Vec<_> { (0..count).map(|i| format!("iam/platform/{i}")).collect() };
    let (n1, n2) = (n("n1"), n("n2"));
    for (keys, want) in [
        (vec!["platform/nodes/n1".to_owned()], "Err(ProofMoved)"),
        (vec!["keys/platform".into()], "Err(Store(Refused("),
        (many(16), "Err(Internal(\"a proof of 16 conditions"),
    ] {
        let renewed = alike(
            None,
            c.member_renew(&n1, absent(&keys)),
            h.member_renew(&n1, absent(&keys)),
        );
        let ended = alike(
            None,
            c.member_end_wait(&n2, gone, ending(), absent(&keys)),
            h.member_end_wait(&n2, gone, ending(), absent(&keys)),
        );
        for shown in [renewed.await, ended.await] {
            assert!(shown.starts_with(want), "{shown}");
        }
    }
    let most = absent(&many(15));
    let (id, record) = c.member_renew(&n1, most.clone()).await.unwrap();
    assert_eq!((id, record.state), (ready, MemberState::Removing));
    let (_, mark) = c.member_end_wait(&n2, gone, ending(), most).await.unwrap();
    assert_eq!(mark.how, How::Forgotten);
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// The same for the four operations that make a member record follow its node's roles (#556).
#[tokio::test(flavor = "multi_thread")]
async fn a_following_operation_s_proof_crosses_the_socket_as_the_handle_takes_it() {
    let s = serve(operators()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), None).for_operators();
    m::prepare(&s.store).await;
    m::standby(&s.store, "n1", "file").await;
    m::standby(&s.store, "n2", "file").await;
    m::set_node(
        &s.store,
        "n4",
        json!(["controller"]),
        "active",
        Some(m::ADDRESS),
    )
    .await;
    m::enroll(&s.store, "n4", "tpm").await;
    let standby = MemberKind::NonVoting;
    let adding = m::record(&s.store, "n2", standby, MemberState::Adding).await;
    // Its node is gone.
    let unwanted = m::record(&s.store, "n3", standby, MemberState::Ready).await;
    let ready = m::record(&s.store, "n4", standby, MemberState::Ready).await;
    let address = m::ADDRESS.parse().unwrap();
    let absent = |keys: &[String]| {
        let absent = |k: &String| torngat_store::Condition::Absent { key: key(k) };
        crate::Proof::new(keys.iter().map(absent).collect())
    };
    let many = |count| -> Vec<_> { (0..count).map(|i| format!("iam/platform/{i}")).collect() };
    let n1 = n("n1");
    for (keys, want) in [
        (vec!["platform/nodes/n1".to_owned()], "Err(ProofMoved)"),
        (vec!["keys/platform".into()], "Err(Store(Refused("),
        (many(16), "Err(Internal(\"a proof of 16 conditions"),
    ] {
        let created = alike(
            None,
            c.member_create(&n1, standby, absent(&keys)),
            h.member_create(&n1, standby, absent(&keys)),
        );
        let marked = alike(
            None,
            c.member_mark_removing(unwanted, standby, absent(&keys)),
            h.member_mark_removing(unwanted, standby, absent(&keys)),
        );
        let addressed = alike(
            None,
            c.member_set_address(adding, address, absent(&keys)),
            h.member_set_address(adding, address, absent(&keys)),
        );
        let made = alike(
            None,
            c.member_make_controller(ready, absent(&keys)),
            h.member_make_controller(ready, absent(&keys)),
        );
        for shown in [created.await, marked.await, addressed.await, made.await] {
            assert!(shown.starts_with(want), "{shown}");
        }
    }
    let most = || absent(&many(15));
    c.member_create(&n1, standby, most()).await.unwrap();
    let r = c.member_mark_removing(unwanted, standby, most()).await;
    assert_eq!(r.unwrap().state, MemberState::Removing);
    let r = c.member_set_address(adding, address, most()).await;
    assert_eq!(r.unwrap().address, Some(address));
    let r = c.member_make_controller(ready, most()).await;
    assert_eq!(r.unwrap().kind, MemberKind::Controller);
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// `Project.End` across the socket gives what the handle gives (a project not there, one that is
/// none, one ended), and is one at a time on the server: a second, of another project, asked while
/// one runs is answered `conflict` and writes nothing, also once the first one's caller went away;
/// the first runs to its end (#555 R3-3c).
#[tokio::test(flavor = "multi_thread")]
async fn one_project_ends_at_a_time_and_to_its_end() {
    use torngat_api::tenancy::{State, StateKey};
    let s = serve(customers()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), Some(n("n1"))).for_customers();
    let project = |project: &str| torngat_api::Scope::Project {
        org: n("o"),
        project: n(project),
    };
    let uid = uuid::Uuid::now_v7();
    for scope in [project("p"), torngat_api::Scope::Platform] {
        alike(
            None,
            c.end_project(&scope, uid, 1),
            h.end_project(&scope, uid, 1),
        )
        .await;
    }
    let state_at = |p: &str| key(&format!("tenancy/state/orgs/o/projects/{p}"));
    let state = State::Deleting(time::OffsetDateTime::now_utc());
    let value = StateKey { uid, state }.encode().unwrap();
    let mark = async |p: &str| {
        let put = s
            .store
            .put(state_at(p), value.clone(), Precondition::Absent);
        put.await.unwrap()
    };
    let (first, second) = (mark("p").await, mark("q").await);
    let (reached, release) = s.store.pause_next_get(key(&format!("keys/projects/{uid}")));
    let call = tokio::spawn({
        let (c, scope) = (c.clone(), project("p"));
        async move { c.end_project(&scope, uid, first).await }
    });
    reached.await.unwrap();
    let busy = format!("Err(Conflict({:?}))", crate::operations::PROJECT_END_BUSY);
    let r = c.end_project(&project("q"), uid, second).await;
    assert_eq!(format!("{r:?}"), busy);
    cut_all(&s.conns);
    let lost = call.await.unwrap();
    assert!(
        matches!(lost, Err(OpError::Store(StoreError::Unavailable))),
        "{lost:?}"
    );
    let again = async || match c.end_project(&project("q"), uid, second).await {
        Err(OpError::Conflict(why)) => Ok(why),
        r => r.map(|()| "ended".to_owned()),
    };
    assert_eq!(
        once_reconnected(again).await,
        crate::operations::PROJECT_END_BUSY
    );
    assert!(s.store.get(&state_at("q")).await.unwrap().is_some());
    release.send(()).unwrap();
    eventually(async || s.store.get(&state_at("p")).await.unwrap().is_none()).await;
    eventually(async || c.end_project(&project("q"), uid, second).await.is_ok()).await;
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// Spec E2 and Q413 a: a join whose answer is lost (the connection cut while it runs) is an
/// unknown outcome to its caller, never a refusal; the operation runs to its end all the same,
/// and the node's next call, `Join.Resume`, is answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_whose_answer_is_lost_runs_to_its_end_and_is_resumed() {
    use crate::Operations as _;
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        ..Default::default()
    });
    let (s, c) = served_with(&f).await;
    let join = tokio::spawn({
        let c = c.clone();
        async move { c.join_file_key(file_join()).await }
    });
    pause.reached.notified().await;
    cut_all(&s.conns);
    let lost = join.await.unwrap();
    assert!(
        matches!(lost, Err(OpError::Store(StoreError::Unavailable))),
        "{lost:?}"
    );
    assert_eq!(f.ended(), 0);
    pause.go.add_permits(1);
    eventually(async || f.ended() == 1).await;
    once_reconnected(async || c.join_resume(n("n2"), vec![1, 2], PEER).await).await;
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// Q384 a, Q413 a: a `Volume.Key` whose answer is lost counts 2 writes (the most it can have
/// made, charged to the node), its key an unknown outcome; the operation runs to its end.
#[tokio::test(flavor = "multi_thread")]
async fn a_volume_key_whose_answer_is_lost_is_charged_two_writes() {
    use crate::PlatformKeyOperations as _;
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        ..Default::default()
    });
    let (s, c) = served_with(&f).await;
    let uid = uuid::Uuid::from_u128(5);
    let ask = {
        let c = c.clone();
        tokio::spawn(async move {
            c.volume_key(n("n2"), uid, torngat_api::Scope::Platform, n("v"), uid, 1)
                .await
        })
    };
    pause.reached.notified().await;
    cut_all(&s.conns);
    let lost = ask.await.unwrap();
    assert_eq!(lost.writes, 2);
    assert!(
        matches!(lost.key, Err(OpError::Store(StoreError::Unavailable))),
        "{lost:?}"
    );
    pause.go.add_permits(1);
    eventually(async || f.ended() == 1).await;
    // Answered, it counts what the operation counted.
    let given = once_reconnected(async || {
        let given = c
            .volume_key(n("n2"), uid, torngat_api::Scope::Platform, n("v"), uid, 1)
            .await;
        given.key.map(|key| (given.writes, *key.expose()))
    })
    .await;
    assert_eq!(given, (1, KEY));
    s.stop().await;
}

/// Spec test 20: a backup crosses whole (of more than one chunk), as no backup without a
/// recovery code, or as its error, as the handle gives each; without the operation it is
/// refused as the handle refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_crosses_whole_or_not_at_all() {
    use crate::BackupOperations as _;
    let sealed: Vec<u8> = (0..torngat_proto::seam::MAX_BACKUP_CHUNK * 2 + 5)
        .map(|i| (i % 251) as u8)
        .collect();
    let f = Arc::new(Fake {
        backup: std::sync::Mutex::new(Some(sealed.clone())),
        ..Default::default()
    });
    let (s, c) = served_as(operators(), &f).await;
    let h = handle(&s, &f);
    assert_eq!(
        c.make_backup().await.unwrap(),
        Some(crate::SealedBackup::new(sealed))
    );
    *f.backup.lock().unwrap() = None;
    alike(Some(&f), c.make_backup(), h.make_backup()).await;
    f.refuse(Some(|| {
        OpError::Store(StoreError::NotLeader { leader: Some(2) })
    }));
    alike(Some(&f), c.make_backup(), h.make_backup()).await;
    s.stop().await;

    let s = serve(operators()).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), None).for_operators();
    let shown = alike(None, c.make_backup(), h.make_backup()).await;
    assert!(shown.contains("Unimplemented"), "{shown}");
    s.stop().await;
}

/// Spec test 20: one backup at a time on the server too: a second asked while one is made is
/// answered `conflict` with the API's text (which the API answers `ABORTED`, as before the seam),
/// and the first ends whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_backup_at_once_is_refused() {
    use crate::BackupOperations as _;
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        backup: std::sync::Mutex::new(Some(vec![1; 10])),
        ..Default::default()
    });
    let (s, c) = served_as(operators(), &f).await;
    let first = tokio::spawn({
        let c = c.clone();
        async move { c.make_backup().await }
    });
    pause.reached.notified().await;
    let second = c.make_backup().await;
    assert_eq!(
        format!("{second:?}"),
        format!("Err(Conflict({:?}))", crate::BACKUP_BUSY)
    );
    pause.go.add_permits(1);
    assert_eq!(
        first.await.unwrap().unwrap(),
        Some(crate::SealedBackup::new(vec![1; 10]))
    );
    // Once it ended, the next is made.
    assert_eq!(
        c.make_backup().await.unwrap(),
        Some(crate::SealedBackup::new(vec![1; 10]))
    );
    s.stop().await;
}

/// No operation answers `FAILED_PRECONDITION` as a status: the client takes that code as a
/// refusal its program ends on (S2-5b's pre-PR review). The server's files name it once, in the
/// one helper that builds the gate's refusals that end the client: the number, the store (#144
/// S2-5d); an operation's refusal is inside its answer
/// (`every_refusal_of_an_operation_crosses_the_socket_as_itself`).
#[test]
fn no_operation_answers_failed_precondition_as_a_status() {
    let (_, found) =
        crate::tests::scan("src/server", &["failed_precondition", "FailedPrecondition"]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("mod.rs"), "{found:#?}");
}

/// Spec test 21, in the way of `no_control_rpc_carries_the_cluster_keys`: the seam's server,
/// client and wire name neither the CA's key nor the platform key, nor what holds them; a scan
/// of the source without its tests, not a proof (a key reached under another name would pass).
#[test]
fn no_seam_message_carries_the_cluster_keys() {
    for dir in [
        "src/server",
        "src/client",
        "src/wire",
        "src/relay.rs",
        "src/operations",
    ] {
        let (files, found) = crate::tests::scan(
            dir,
            &[
                "ca_key",
                "ca.key",
                "platform_key",
                "PlatformKey::",
                "keys::PlatformKey",
                "Ca::",
                "pki::Ca",
                "ControllerKeys",
                "ControllerSecrets",
            ],
        );
        assert!(files > 0, "{dir}");
        // The operations are the controller program's side: they hold the store (the scan's
        // other finding), and only the cluster keys are looked for there.
        let found: Vec<_> = found
            .into_iter()
            .filter(|f| dir != "src/operations" || !f.contains(": names Store: "))
            .collect();
        assert!(found.is_empty(), "{found:#?}");
        // Named bare, once an import brought it in: whole words, so that the operations' traits
        // (`PlatformKeyOperations`) are not taken for the key.
        let (files, found) = crate::tests::scan_words(dir, &["PlatformKey", "Ca"]);
        assert!(files > 0, "{dir}");
        assert!(found.is_empty(), "{found:#?}");
    }
    assert!(crate::tests::names(
        "use torngat_keys::{PlatformKey, Secret};",
        "PlatformKey"
    ));
    assert!(crate::tests::names("let ca: &Ca = &held;", "Ca"));
    assert!(!crate::tests::names(
        "impl PlatformKeyOperations for Client",
        "PlatformKey"
    ));
}
// ---- The running calls, the stop and the backup's stream (#144 S2-5c, fix round 1) ----

type RawOps = v1::operations_client::OperationsClient<InterceptedService<Channel, Number>>;

/// A client of the generated code for the operations, on a connection of its own.
fn raw_ops(path: &Path) -> RawOps {
    v1::operations_client::OperationsClient::with_interceptor(channel(path), Number(Some(number())))
}

fn resume_request() -> v1::JoinResumeRequest {
    v1::JoinResumeRequest {
        node: "n2".into(),
        csr_der: vec![1, 2],
        peer: None,
    }
}

/// `Join.Resume` on a connection of its own, once the server took it (a connection that was cut
/// may still hold its place among [`crate::bounds::CONNECTIONS`] for a moment), within 10 s.
async fn resume_on_a_new_connection(
    path: &Path,
) -> Result<tonic::Response<v1::CertificateAnswer>, Status> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match raw_ops(path).join_resume(resume_request()).await {
                Err(status) if closed(&status) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                answered => return answered,
            }
        }
    })
    .await
    .expect("answered at once")
}

/// F1 (Q413 a, H4): the writes and operations running on the socket are bounded all together,
/// also those of a connection that was cut: a client that reconnects gets no room past
/// [`RUNNING`]; one more call is refused at once (`RESOURCE_EXHAUSTED`) until they end, then
/// taken again.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_reconnects_gets_no_room_past_the_running_calls() {
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        ..Default::default()
    });
    let s = serve(With {
        ops: Some(f.clone()),
        ..Default::default()
    })
    .await;
    let mut held = vec![];
    for connection in 1..=crate::bounds::CONNECTIONS {
        let ops = raw_ops(&s.path);
        held.extend((0..CALLS_IN_FLIGHT).map(|_| {
            let mut ops = ops.clone();
            tokio::spawn(async move { ops.join_resume(resume_request()).await })
        }));
        eventually(async || f.asked.lock().unwrap().len() == connection * CALLS_IN_FLIGHT).await;
        // The connection goes; its calls run on.
        cut_all(&s.conns);
    }
    assert_eq!(s.running.available_permits(), 0);
    let status = resume_on_a_new_connection(&s.path).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    assert_eq!(f.asked.lock().unwrap().len(), RUNNING);
    // Once they ended, a call is taken again.
    pause.go.add_permits(1);
    eventually(async || f.ended() == RUNNING).await;
    eventually(async || s.running.available_permits() == RUNNING).await;
    assert!(resume_on_a_new_connection(&s.path).await.is_ok());
    drop(held);
    s.stop().await;
}

/// F1: a server that stops waits for the writes and operations still running, also one whose
/// caller and connection went away, within its grace; past its grace it returns all the same
/// (with a warning) and leaves them to end on their own.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_waits_for_its_running_calls_within_its_grace() {
    for (grace, ends_within) in [
        (Duration::from_secs(10), true),
        (Duration::from_millis(300), false),
    ] {
        let pause = Arc::new(Pause::default());
        let f = Arc::new(Fake {
            hold: Some(pause.clone()),
            ..Default::default()
        });
        let mut s = serve(With {
            ops: Some(f.clone()),
            grace: Some(grace),
            ..Default::default()
        })
        .await;
        let call = tokio::spawn({
            let mut ops = raw_ops(&s.path);
            async move { ops.join_resume(resume_request()).await }
        });
        pause.reached.notified().await;
        // Its caller and its connection go: only the operation is left.
        cut_all(&s.conns);
        let _ = call.await;
        let _ = s.stop.take().map(|stop| stop.send(()));
        tokio::time::sleep(Duration::from_millis(600)).await;
        if ends_within {
            assert!(!s.task.is_finished(), "returned with an operation running");
            pause.go.add_permits(1);
            let served = tokio::time::timeout(Duration::from_secs(10), &mut s.task).await;
            assert!(served.unwrap().unwrap().is_ok());
            assert_eq!(f.ended(), 1, "returned before the operation ended");
        } else {
            let served = tokio::time::timeout(Duration::from_secs(5), &mut s.task).await;
            assert!(
                served.unwrap().unwrap().is_ok(),
                "past its grace, it returns"
            );
            assert_eq!(f.ended(), 0);
            pause.go.add_permits(1);
            eventually(async || f.ended() == 1).await;
        }
    }
}

/// The client refuses a request over its message's bound without sending it
/// ([`OpError::Invalid`], its own text), as it refuses a value over the store's: the operation
/// is never asked. Under its bound, the same request is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_over_its_bound_is_refused_unsent() {
    use crate::Operations as _;
    let f = Arc::new(Fake::default());
    let (s, c) = served_with(&f).await;
    let csr = vec![0; max_bytes::<v1::JoinResumeRequest>().unwrap()];
    let refused = c.join_resume(n("n2"), csr, PEER).await;
    assert!(
        matches!(&refused, Err(OpError::Invalid(t)) if t.contains("too large")),
        "{refused:?}"
    );
    assert!(f.asked.lock().unwrap().is_empty());
    assert!(c.join_resume(n("n2"), vec![1, 2], PEER).await.is_ok());
    assert_eq!(f.asked.lock().unwrap().len(), 1);
    s.stop().await;
}

/// Q413 a: an operation whose caller went away (its stream reset) keeps its place among its
/// connection's calls in flight and one among the socket's running calls until it ends, then
/// gives both back.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_keeps_its_places_after_its_caller_went_away() {
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        ..Default::default()
    });
    let s = serve(With {
        ops: Some(f.clone()),
        ..Default::default()
    })
    .await;
    let ops = raw_ops(&s.path);
    let call = tokio::spawn({
        let mut ops = ops.clone();
        async move { ops.join_resume(resume_request()).await }
    });
    pause.reached.notified().await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    // Time for the reset to reach the server.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(free_calls(&s), [CALLS_IN_FLIGHT - 1]);
    assert_eq!(s.running.available_permits(), RUNNING - 1);
    assert_eq!(f.ended(), 0);
    pause.go.add_permits(1);
    eventually(async || {
        free_calls(&s) == [CALLS_IN_FLIGHT] && s.running.available_permits() == RUNNING
    })
    .await;
    assert_eq!(f.ended(), 1);
    drop(ops);
    s.stop().await;
}

/// F4, H4: `Backup.Make` answers its head at once and its parts as the backup is made, so that
/// the call's time bound (2 s here, so that a part waits well within it) does not cut a backup
/// that takes longer; it holds a full reading's place and a running call's while it is made and
/// after, while its parts wait to be taken, not only until it is made; then the places are given
/// back.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_sent_as_it_is_made_and_holds_a_full_reading_until_its_last_part() {
    use of_operators::{FULL_READINGS, RUNNING};
    let chunk = torngat_proto::seam::MAX_BACKUP_CHUNK;
    let sealed: Vec<u8> = (0..chunk * (crate::bounds::BACKUP_PARTS_QUEUED + 4) + 3)
        .map(|i| (i % 251) as u8)
        .collect();
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        backup: std::sync::Mutex::new(Some(sealed.clone())),
        ..Default::default()
    });
    let s = serve(With {
        ops: Some(f.clone()),
        call_within: Some(Duration::from_secs(2)),
        ..operators()
    })
    .await;
    let mut ops = raw_ops(&s.path);
    let mut parts = tokio::time::timeout(
        Duration::from_secs(5),
        ops.backup_make(v1::BackupRequest {}),
    )
    .await
    .expect("the head at once, the backup not made yet")
    .unwrap()
    .into_inner();
    pause.reached.notified().await;
    // Past the call's time bound, still being made: one full reading's place taken.
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(s.readings.available_permits(), FULL_READINGS - 1);
    pause.go.add_permits(1);
    eventually(async || f.ended() == 1).await;
    let Ok(crate::wire::BackupFirst::Follows(mut assembly)) =
        crate::wire::backup_first(parts.message().await.unwrap().unwrap())
    else {
        panic!("a backup follows");
    };
    // Made, its parts waiting to be taken (more than the queue and the transport hold): the
    // places are held.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(s.readings.available_permits(), FULL_READINGS - 1);
    assert_eq!(s.running.available_permits(), RUNNING - 1);
    while let Some(part) = parts.message().await.unwrap() {
        assembly.push(part).unwrap();
    }
    assert_eq!(assembly.finish().unwrap().into_bytes(), sealed);
    eventually(async || {
        s.readings.available_permits() == FULL_READINGS && s.running.available_permits() == RUNNING
    })
    .await;
    s.stop().await;
}

/// Q413 a: a backup whose caller went away once its head came is made all the same, and its
/// places (the one backup, the full reading, the running call) are given back once it ended:
/// the next backup is made, not refused as busy.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_whose_caller_went_away_runs_to_its_end() {
    use crate::BackupOperations as _;
    use of_operators::{FULL_READINGS, RUNNING};
    let pause = Arc::new(Pause::default());
    let f = Arc::new(Fake {
        hold: Some(pause.clone()),
        backup: std::sync::Mutex::new(Some(vec![1; 10])),
        ..Default::default()
    });
    let s = serve(With {
        ops: Some(f.clone()),
        ..operators()
    })
    .await;
    let mut ops = raw_ops(&s.path);
    let parts = ops.backup_make(v1::BackupRequest {}).await.unwrap();
    pause.reached.notified().await;
    drop((parts, ops));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.ended(), 0);
    assert_eq!(s.readings.available_permits(), FULL_READINGS - 1);
    assert_eq!(s.running.available_permits(), RUNNING - 1);
    pause.go.add_permits(1);
    eventually(async || {
        f.ended() == 1
            && s.readings.available_permits() == FULL_READINGS
            && s.running.available_permits() == RUNNING
    })
    .await;
    let c = s.client().await;
    assert_eq!(
        c.make_backup().await.unwrap(),
        Some(crate::SealedBackup::new(vec![1; 10]))
    );
    s.stop().await;
}

/// A backup whose caller keeps its stream open and never reads it gives its places back (the
/// one backup, the full reading, the running call) once a part has waited longer than a call may
/// (300 ms here), not when the connection drops: the next backup is made meanwhile. Its queue
/// (the parts waiting) is dropped then too; the answer still holds its place among its
/// connection's calls until the caller drops it, and once read it ends, short of the backup.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_not_read_gives_its_places_back_within_the_call_s_bound() {
    use crate::BackupOperations as _;
    use of_operators::{CALLS_IN_FLIGHT, FULL_READINGS, RUNNING};
    let chunk = torngat_proto::seam::MAX_BACKUP_CHUNK;
    let sealed: Vec<u8> = (0..chunk * (crate::bounds::BACKUP_PARTS_QUEUED + 8))
        .map(|i| (i % 251) as u8)
        .collect();
    let f = Arc::new(Fake {
        backup: std::sync::Mutex::new(Some(sealed.clone())),
        ..Default::default()
    });
    let s = serve(With {
        ops: Some(f.clone()),
        call_within: Some(Duration::from_millis(300)),
        ..operators()
    })
    .await;
    let mut ops = raw_ops(&s.path);
    // Opened and kept, never read.
    let unread = ops.backup_make(v1::BackupRequest {}).await.unwrap();
    eventually(async || f.ended() == 1).await;
    eventually(async || {
        s.readings.available_permits() == FULL_READINGS && s.running.available_permits() == RUNNING
    })
    .await;
    let queue = s
        .last_backup
        .lock()
        .unwrap()
        .upgrade()
        .expect("the answer, kept");
    assert!(
        queue.lock().unwrap().parts.is_none(),
        "the parts waiting are kept"
    );
    assert_eq!(free_calls(&s), [CALLS_IN_FLIGHT - 1]);
    let c = s.client().await;
    assert_eq!(
        c.make_backup().await.unwrap(),
        Some(crate::SealedBackup::new(sealed.clone()))
    );
    // Read now, it ends: what the transport took before the task gave up, then the end.
    let mut unread = unread.into_inner();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut read = 0;
        while let Ok(Some(_)) = unread.message().await {
            read += 1;
        }
        read
    })
    .await
    .expect("the answer ends once read");
    assert!(
        read <= sealed.len().div_ceil(chunk),
        "{read} parts: the whole backup"
    );
    drop((unread, ops, queue));
    s.stop().await;
}

/// A server of `f`'s operations with a call bound of 300 ms that serves no socket: its operations
/// are called in this process, so that an answer can be held and never read at all, as by a
/// peer that does not read its socket (a client of the generated code reads what its window
/// takes, which a small backup fits in).
async fn unserved(f: &Arc<Fake>) -> (TempDir, Arc<Server>) {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("store")).unwrap();
    let store = open(&root.path().join("store")).await;
    let source = Arc::new(Source {
        store: store.clone(),
        entered: AtomicUsize::new(0),
        hold: None,
    });
    let seam = Seam::serving(store, Some(n("n1")))
        .for_operators()
        .with_backup_operations(f.clone());
    let server = Server::new(
        seam,
        source,
        Arc::new(|_| None),
        ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
        harness_program(),
    )
    .unwrap()
    .with_call_within(Duration::from_millis(300));
    (root, Arc::new(server))
}

/// A `Backup.Make` request as the server receives it, on a connection of its own.
fn backup_request() -> tonic::Request<v1::BackupRequest> {
    let mut r = tonic::Request::new(v1::BackupRequest {});
    let (socket, _) = std::os::unix::net::UnixStream::pair().unwrap();
    r.extensions_mut()
        .insert(Arc::new(Conn::new(socket, crate::bounds::PLATFORM)));
    r
}

/// A backup that fits in its queue (its length and one chunk), or one whose making panics, whose
/// answer is never read gives its places back (the one backup, the full reading, the running
/// call) within the call's bound (300 ms here), not when its answer is dropped: the next backup
/// is made meanwhile. Until then a backup made and queued whole still holds them: they are given
/// back once its parts are taken, or the bound passed.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_or_failed_backup_not_read_gives_its_places_back() {
    use of_operators::{FULL_READINGS, RUNNING};
    use tokio_stream::StreamExt as _;
    use v1::operations_server::Operations as _;
    for panics in [false, true] {
        let f = Arc::new(Fake {
            backup: std::sync::Mutex::new(Some(vec![1; 10])),
            ..Default::default()
        });
        f.backup_panics.store(panics, Ordering::SeqCst);
        let (_root, server) = unserved(&f).await;
        let ops = operations::Ops(server.clone());
        let unread = ops.backup_make(backup_request()).await.unwrap();
        if !panics {
            // Made and queued whole, not taken: held for the bound's time, not given back yet.
            eventually(async || f.ended() == 1).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(server.readings.available_permits(), FULL_READINGS - 1);
        }
        eventually(async || {
            server.backups.available_permits() == crate::bounds::BACKUPS
                && server.readings.available_permits() == FULL_READINGS
                && server.running.available_permits() == RUNNING
        })
        .await;
        let mut next = ops
            .backup_make(backup_request())
            .await
            .unwrap()
            .into_inner();
        let first = next.next().await.unwrap().unwrap();
        assert!(
            matches!(
                crate::wire::backup_first(first),
                Ok(crate::wire::BackupFirst::Follows(_))
            ),
            "panics: {panics}"
        );
        drop((unread, next));
    }
}

/// The reader of an answer waiting on its empty queue is woken when the task gives up, and the
/// answer ends: no wake-up is lost when the queue is dropped under it.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_waiting_when_its_task_gives_up_ends() {
    use tokio_stream::StreamExt as _;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let call = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut parts = operations::Parts::new(rx, call);
    let queue = Arc::downgrade(&parts.queue);
    let read = tokio::spawn(async move { parts.next().await.is_none() });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!read.is_finished());
    operations::given_up(&queue);
    let ended = tokio::time::timeout(Duration::from_secs(5), read).await;
    assert!(ended.expect("woken").unwrap(), "ended");
    drop(tx);
}

// ---- The eight of S2-3c on the wire, the store a call names (#144 S2-5d) ----

use crate::tests::members as m;
use serde_json::json;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::cleared::How;
use torngat_members::level::{self, Level};
use torngat_pki::admin::AdminFingerprint;

/// A server of a store prepared as the member operations' own tests prepare theirs (the first
/// member, TPMs not required, a boot setting with a signer), its client, and a handle on the same
/// store.
async fn served_members() -> (Served, Client, Seam) {
    let s = serve(operators()).await;
    m::prepare(&s.store).await;
    let c = s.client().await;
    let h = Seam::serving(s.store.clone(), Some(n("n1"))).for_operators();
    (s, c, h)
}

/// Member record `id`, as stored.
async fn stored(store: &Store, id: u64) -> torngat_members::Record {
    torngat_members::decode(&m::record_bytes(store, id).await).unwrap()
}

/// Record `id` moved from `from` to `to` straight in the store.
async fn set_state(store: &Store, id: u64, from: MemberState, to: MemberState) {
    torngat_members::set_state(store, id, &[from], to, time::OffsetDateTime::now_utc())
        .await
        .unwrap();
}

/// Spec test 7: each of the eight asked through the client on a real store does what the handle
/// does: the record, the mark, the keys or the level it answers are the ones stored, stamped by
/// the controller program's clock (no request carries a time).
#[tokio::test(flavor = "multi_thread")]
async fn the_member_operations_cross_the_socket_as_the_handle_gives_them() {
    let (s, c, _h) = served_members().await;
    let store = &s.store;
    let before = time::OffsetDateTime::now_utc();
    // Members.Create.
    m::standby(store, "n1", "tpm").await;
    let id = c
        .member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    let (current, made) = m::current(store, "n1").await.unwrap();
    assert_eq!(current, id);
    assert_eq!(
        (made.kind, made.state),
        (MemberKind::NonVoting, MemberState::Adding)
    );
    assert!(made.since >= before, "{made:?}");
    // Members.SetAddress, while it is `adding` and its node asks for the address.
    let other = m::addr("10.0.0.8:7445");
    let roles = json!(["standby-controller"]);
    m::set_node(store, "n1", roles.clone(), "active", Some("10.0.0.8:7445")).await;
    let r = c
        .member_set_address(id, other, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.address, Some(other));
    assert_eq!(r, stored(store, id).await);
    // Members.MakeController, its node holding `controller`.
    set_state(store, id, MemberState::Adding, MemberState::Learner).await;
    m::set_node(
        store,
        "n1",
        json!(["controller"]),
        "active",
        Some("10.0.0.8:7445"),
    )
    .await;
    let r = c
        .member_make_controller(id, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(
        (r.kind, r.state),
        (MemberKind::Controller, MemberState::Learner)
    );
    assert_eq!(r, stored(store, id).await);
    // Members.MarkRemoving, its node holding the standby's role again.
    m::set_node(store, "n1", roles.clone(), "active", Some("10.0.0.8:7445")).await;
    let r = c
        .member_mark_removing(id, MemberKind::Controller, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.state, MemberState::Removing);
    assert_eq!(r, stored(store, id).await);
    // Members.EndWait, by an administrator, once removed.
    set_state(store, id, MemberState::Removing, MemberState::Removed).await;
    let by = torngat_members::Author::from(AdminFingerprint([7; 32]));
    let ending = crate::EndWait {
        how: How::Forgotten,
        kind: None,
        by: Some(by.clone()),
        drop_report_time: false,
    };
    let (r, mark) = c
        .member_end_wait(&n("n1"), id, ending, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r, stored(store, id).await);
    assert_eq!((mark.how, mark.by.clone()), (How::Forgotten, Some(by)));
    assert!(mark.time >= before, "{mark:?}");
    let members = torngat_members::read(store).await.unwrap();
    assert_eq!(members.cleared(id).unwrap(), Some(&mark));
    // Members.Renew, of a standby's record.
    m::standby(store, "n2", "tpm").await;
    let id2 = m::record(store, "n2", MemberKind::NonVoting, MemberState::Ready).await;
    let (same, r) = c
        .member_renew(&n("n2"), crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((same, r.state), (id2, MemberState::Removing));
    assert_eq!(r, stored(store, id2).await);
    // AdminKeys.Replace, over the revision read.
    let first = crate::AdminKeys::one(n("admin"), AdminFingerprint([1; 32]));
    let at = store
        .put(
            crate::operations::admin_keys_key().unwrap(),
            first.encode().unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let two = first.with(m::admin("spare", 2)).unwrap();
    c.replace_admin_keys(&two, at).await.unwrap();
    let kept = store
        .get(&crate::operations::admin_keys_key().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(crate::AdminKeys::decode(&kept.value), Some(two));
    // Level.Hold.
    let level = Level::new(2026, 1).unwrap();
    level::write_first(store, level).await.unwrap();
    let held = c
        .set_level_hold(true, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((held.level, held.hold), (level, true));
    assert_eq!(
        level::read(store).await.unwrap().map(|(v, _)| v),
        Some(held)
    );
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// Spec test 8: each of the eight refused as the handle refuses it, the same variant and text
/// (`OpError::Member` with its fields, `Conflict`, `Refused`, `Internal`), and none of them a
/// fault the client ends on.
#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_of_a_member_operation_crosses_the_socket_as_itself() {
    let (s, c, h) = served_members().await;
    let store = &s.store;
    let roles = json!(["standby-controller"]);
    let check = |shown: String, kind: &str| {
        assert!(shown.starts_with(&format!("Err({kind}")), "{kind}: {shown}");
    };
    // Members.Create: no node (Conflict), a node not enrolled (Refused), a node with a current
    // record (Member with its node and id).
    check(
        alike(
            None,
            c.member_create(&n("x1"), MemberKind::NonVoting, crate::Proof::default()),
            h.member_create(&n("x1"), MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Conflict",
    );
    m::set_node(store, "n4", roles.clone(), "active", Some(m::ADDRESS)).await;
    check(
        alike(
            None,
            c.member_create(&n("n4"), MemberKind::NonVoting, crate::Proof::default()),
            h.member_create(&n("n4"), MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Refused",
    );
    m::standby(store, "n1", "tpm").await;
    let standby = m::record(store, "n1", MemberKind::NonVoting, MemberState::Ready).await;
    check(
        alike(
            None,
            c.member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default()),
            h.member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Member(AlreadyMember",
    );
    // Members.MarkRemoving: its node still holds the role (Conflict), no record (Member with its
    // id), a controller's asked as a standby's (Member with its id and state).
    check(
        alike(
            None,
            c.member_mark_removing(standby, MemberKind::NonVoting, crate::Proof::default()),
            h.member_mark_removing(standby, MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Conflict",
    );
    check(
        alike(
            None,
            c.member_mark_removing(99, MemberKind::NonVoting, crate::Proof::default()),
            h.member_mark_removing(99, MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Member(NoRecord(99",
    );
    m::standby(store, "n2", "tpm").await;
    let controller = m::record(store, "n2", MemberKind::Controller, MemberState::Learner).await;
    check(
        alike(
            None,
            c.member_mark_removing(controller, MemberKind::NonVoting, crate::Proof::default()),
            h.member_mark_removing(controller, MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Member(State",
    );
    // Members.Renew: no node (Refused), a controller's record (Member with its id).
    check(
        alike(
            None,
            c.member_renew(&n("x1"), crate::Proof::default()),
            h.member_renew(&n("x1"), crate::Proof::default()),
        )
        .await,
        "Refused",
    );
    check(
        alike(
            None,
            c.member_renew(&n("n2"), crate::Proof::default()),
            h.member_renew(&n("n2"), crate::Proof::default()),
        )
        .await,
        "Member(Controller",
    );
    // Members.SetAddress: an address the node does not ask for (Conflict), a record no longer
    // `adding` (Member with its id and state).
    let other = m::addr("10.0.0.8:7445");
    check(
        alike(
            None,
            c.member_set_address(standby, other, crate::Proof::default()),
            h.member_set_address(standby, other, crate::Proof::default()),
        )
        .await,
        "Conflict",
    );
    m::set_node(store, "n1", roles.clone(), "active", Some("10.0.0.8:7445")).await;
    check(
        alike(
            None,
            c.member_set_address(standby, other, crate::Proof::default()),
            h.member_set_address(standby, other, crate::Proof::default()),
        )
        .await,
        "Member(AddressFixed",
    );
    // Members.MakeController: its node without `controller` (Conflict), its key in a file
    // (Refused), no record (Member).
    check(
        alike(
            None,
            c.member_make_controller(standby, crate::Proof::default()),
            h.member_make_controller(standby, crate::Proof::default()),
        )
        .await,
        "Conflict",
    );
    m::set_node(
        store,
        "n1",
        json!(["controller"]),
        "active",
        Some(m::ADDRESS),
    )
    .await;
    m::enroll(store, "n1", "file").await;
    check(
        alike(
            None,
            c.member_make_controller(standby, crate::Proof::default()),
            h.member_make_controller(standby, crate::Proof::default()),
        )
        .await,
        "Refused",
    );
    check(
        alike(
            None,
            c.member_make_controller(99, crate::Proof::default()),
            h.member_make_controller(99, crate::Proof::default()),
        )
        .await,
        "Member(NoRecord(99",
    );
    // Members.EndWait: a record not removed (Member with its id and state).
    let ending = || crate::EndWait {
        how: How::Forced,
        kind: Some(MemberKind::NonVoting),
        by: Some(AdminFingerprint([3; 32]).into()),
        drop_report_time: true,
    };
    check(
        alike(
            None,
            c.member_end_wait(&n("n1"), standby, ending(), crate::Proof::default()),
            h.member_end_wait(&n("n1"), standby, ending(), crate::Proof::default()),
        )
        .await,
        "Member(NotEnded",
    );
    // AdminKeys.Replace: no keys stored at that revision (Conflict).
    let keys = crate::AdminKeys::one(n("admin"), AdminFingerprint([1; 32]));
    check(
        alike(
            None,
            c.replace_admin_keys(&keys, 5),
            h.replace_admin_keys(&keys, 5),
        )
        .await,
        "Conflict",
    );
    // Level.Hold: a store without a level (Internal).
    check(
        alike(
            None,
            c.set_level_hold(true, crate::Proof::default()),
            h.set_level_hold(true, crate::Proof::default()),
        )
        .await,
        "Internal",
    );
    // A member record that cannot be read: refused by `Members.Create` (the member gate) and
    // `Members.EndWait` (its rule in one process), an internal error for the others.
    store
        .put(
            torngat_members::record_key(98).unwrap(),
            b"not a record".to_vec(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    m::standby(store, "n1", "tpm").await;
    m::standby(store, "n3", "tpm").await;
    check(
        alike(
            None,
            c.member_create(&n("n3"), MemberKind::NonVoting, crate::Proof::default()),
            h.member_create(&n("n3"), MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Refused",
    );
    check(
        alike(
            None,
            c.member_mark_removing(98, MemberKind::NonVoting, crate::Proof::default()),
            h.member_mark_removing(98, MemberKind::NonVoting, crate::Proof::default()),
        )
        .await,
        "Internal",
    );
    check(
        alike(
            None,
            c.member_renew(&n("n1"), crate::Proof::default()),
            h.member_renew(&n("n1"), crate::Proof::default()),
        )
        .await,
        "Internal",
    );
    check(
        alike(
            None,
            c.member_set_address(98, other, crate::Proof::default()),
            h.member_set_address(98, other, crate::Proof::default()),
        )
        .await,
        "Internal",
    );
    check(
        alike(
            None,
            c.member_make_controller(98, crate::Proof::default()),
            h.member_make_controller(98, crate::Proof::default()),
        )
        .await,
        "Internal",
    );
    set_state(
        store,
        controller,
        MemberState::Learner,
        MemberState::Removing,
    )
    .await;
    set_state(
        store,
        controller,
        MemberState::Removing,
        MemberState::Removed,
    )
    .await;
    check(
        alike(
            None,
            c.member_end_wait(&n("n2"), controller, ending(), crate::Proof::default()),
            h.member_end_wait(&n("n2"), controller, ending(), crate::Proof::default()),
        )
        .await,
        "Refused",
    );
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// Spec test 9, fails first with one of the eight put among the calls both callers make: on a
/// socket of the scheduling program's calls, each of the eight is refused `PERMISSION_DENIED`
/// before its body: each that carries a text, over its bound (`INVALID_ARGUMENT` if it were
/// decoded); the three of numbers only, as they are. Nothing is written.
#[tokio::test(flavor = "multi_thread")]
async fn the_eight_are_refused_to_another_caller_before_their_body() {
    let s = serve(With {
        calls: Some(SCHEDULING_CALLS),
        ..Default::default()
    })
    .await;
    let mut ops = raw_ops(&s.path);
    let long = "k".repeat(max_bytes::<v1::MemberCreateRequest>().unwrap() + 1);
    let denied = |status: Status, what: &str| {
        assert_eq!(
            status.code(),
            tonic::Code::PermissionDenied,
            "{what}: {status:?}"
        );
    };
    let create = v1::MemberCreateRequest {
        node: long.clone(),
        kind: 1,
        proof: Some(v1::Proof::default()),
    };
    denied(ops.members_create(create).await.unwrap_err(), "Create");
    let mark = v1::MemberKindRequest {
        id: 1,
        kind: 1,
        proof: Some(v1::Proof::default()),
    };
    denied(
        ops.members_mark_removing(mark).await.unwrap_err(),
        "MarkRemoving",
    );
    let renew = v1::MemberRenewRequest {
        node: long.clone(),
        proof: Some(v1::Proof::default()),
    };
    denied(ops.members_renew(renew).await.unwrap_err(), "Renew");
    let address = v1::MemberAddressRequest {
        id: 1,
        address: long.clone(),
        proof: Some(v1::Proof::default()),
    };
    denied(
        ops.members_set_address(address).await.unwrap_err(),
        "SetAddress",
    );
    let make = v1::MemberRequest {
        id: 1,
        proof: Some(v1::Proof::default()),
    };
    denied(
        ops.members_make_controller(make).await.unwrap_err(),
        "MakeController",
    );
    let end = v1::MemberEndWaitRequest {
        node: long.clone(),
        id: 1,
        how: 1,
        proof: Some(v1::Proof::default()),
        ..Default::default()
    };
    denied(ops.members_end_wait(end).await.unwrap_err(), "EndWait");
    let keys = v1::AdminKeysReplaceRequest {
        keys: vec![v1::AdminKey {
            name: long.clone(),
            sha256: vec![1; 32],
        }],
        revision: 1,
    };
    denied(ops.admin_keys_replace(keys).await.unwrap_err(), "AdminKeys");
    let hold = v1::LevelHoldRequest {
        hold: true,
        proof: Some(v1::Proof::default()),
    };
    denied(ops.level_hold(hold).await.unwrap_err(), "Level");
    let (rows, _) = s.store.read_prefixes(&[prefix("platform")]).await.unwrap();
    assert!(rows.is_empty(), "{rows:?}");
    s.stop().await;
}

/// Spec test 10 (Q413 a): a member operation whose answer is lost (the connection cut while
/// `Members.Create` runs) is an unknown outcome to its caller, never a refusal or done; the
/// operation runs to its end all the same: the record is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_operation_whose_answer_is_lost_is_an_unknown_outcome() {
    let (s, c, _) = served_members().await;
    m::standby(&s.store, "n1", "tpm").await;
    let (reached, release) = s.store.pause_next_get(key("platform/nodes/n1"));
    let ask = tokio::spawn({
        let c = c.clone();
        async move {
            c.member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default())
                .await
        }
    });
    reached.await.unwrap();
    cut_all(&s.conns);
    let lost = ask.await.unwrap();
    assert!(
        matches!(lost, Err(OpError::Store(StoreError::Unavailable))),
        "{lost:?}"
    );
    assert_eq!(m::current(&s.store, "n1").await, None);
    drop(release);
    eventually(async || m::current(&s.store, "n1").await.is_some()).await;
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// A client of the generated code that sends the right protocol number, `store` as the store it
/// names (none: no header) and the run of [`serve`]'s server.
#[derive(Clone)]
struct Named(Option<String>);

impl Interceptor for Named {
    fn call(&mut self, mut r: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        r.metadata_mut()
            .insert(SEAM_PROTOCOL_HEADER, number().parse().unwrap());
        if let Some(store) = &self.0 {
            r.metadata_mut()
                .insert(SEAM_STORE_HEADER, store.parse().unwrap());
        }
        r.metadata_mut()
            .insert(SEAM_RUN_HEADER, harness_run().parse().unwrap());
        Ok(r)
    }
}

/// Spec test 11 (S5D-Q4 a), fails first with the gate's check of the store taken out: a call that
/// names another cluster uid, another replica's id, or no store, is refused `FAILED_PRECONDITION`
/// with the fixed first words before its body is decoded (a body over its bound would be
/// `INVALID_ARGUMENT`); `Describe`, which names none, is answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_for_another_store_is_refused_before_its_body() {
    let s = serve(With::default()).await;
    // One connection for every call: a connection per call could meet the bound on connections.
    let one = channel(&s.path);
    let named = |store: Option<String>| {
        v1::store_client::StoreClient::with_interceptor(one.clone(), Named(store))
    };
    for store in [
        Some(store_header(&[8; 16], 1)),
        Some(store_header(&[7; 16], 2)),
        None,
    ] {
        let status = named(store.clone())
            .put(over_bound_put())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{store:?}");
        assert!(status.message().starts_with(OTHER_STORE), "{status:?}");
        assert!(status.message().contains(&harness_store()), "{status:?}");
    }
    let described = named(None).describe(describe()).await.unwrap().into_inner();
    assert_eq!(
        store_header(&described.cluster, described.id),
        harness_store()
    );
    // The store it serves, the same body: decoded, and refused for its size.
    let status = named(Some(harness_store()))
        .put(over_bound_put())
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    s.stop().await;
}

/// Spec test 12 (S5D-Q4 a), fails first with the gate's check of the store taken out: a client
/// described one store whose controller program came back as another at the same socket (a
/// restore gives another cluster uid) gets the unknown outcome for every call and the fault its
/// program ends on, and the other store is written nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_program_that_came_back_as_another_store_is_a_fault() {
    let root = tempfile::tempdir().unwrap();
    let dir = socket_dir(root.path(), "serve");
    let (uid, gid) = me();
    let serve_store = async |name: &str, cluster: u8| {
        std::fs::create_dir(root.path().join(name)).unwrap();
        let store = open(&root.path().join(name)).await;
        let socket = Socket::bind(&dir, gid, uid).unwrap();
        let path = socket.path().to_owned();
        let source = Arc::new(Source {
            store: store.clone(),
            entered: AtomicUsize::new(0),
            hold: None,
        });
        let server = Server::new(
            Seam::serving(store.clone(), Some(n("n1"))),
            source,
            Arc::new(|_| None),
            ClusterUid::from_bytes([cluster; 16]),
            "the CA's certificate".into(),
            harness_program(),
        )
        .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(socket, async {
            let _ = stopped.await;
        }));
        (store, path, stop, task)
    };
    let (_first, path, stop, task) = serve_store("first", 7).await;
    let c = Client::connect(Config {
        path,
        server_uid: uid,
        caller: Caller::Serving,
    })
    .await
    .unwrap();
    c.put(key("compute/a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let _ = stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(40), task).await;
    let (second, _, stop, task) = serve_store("second", 8).await;
    eventually(async || {
        let put = c
            .put(key("compute/b"), b"2".to_vec(), Precondition::None)
            .await;
        assert!(matches!(put, Err(StoreError::Unavailable)), "{put:?}");
        c.fault().is_some()
    })
    .await;
    assert!(
        matches!(c.fault(), Some(Fault::OtherStore(m)) if m.starts_with(OTHER_STORE)),
        "{:?}",
        c.fault()
    );
    let put = c
        .put(key("compute/b"), b"2".to_vec(), Precondition::None)
        .await;
    assert!(matches!(put, Err(StoreError::Unavailable)), "{put:?}");
    let (rows, _) = second.read_prefixes(&[prefix("compute")]).await.unwrap();
    assert!(rows.is_empty(), "{rows:?}");
    let _ = stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(40), task).await;
}

/// Spec test 13: `Describe` says whether the controller program has the operations that sign
/// (the second form of the handle asks it before it counts an attempt, S2-5d-2).
#[tokio::test(flavor = "multi_thread")]
async fn describe_says_whether_the_operations_that_sign_are_there() {
    let s = serve(With::default()).await;
    assert!(!s.client().await.signs());
    s.stop().await;
    let (s, c) = served_with(&Arc::new(Fake::default())).await;
    assert!(c.signs());
    s.stop().await;
}
// ---------- The scheduling caller's socket (#144 S2-5d-3, protocol 5) ----------

/// The controller program's answers to the scheduling caller's question, as a test gives them:
/// `true` for the uids of `destroyed`; each answer held while `hold` has no permit, counting the
/// questions that reached it.
#[derive(Default)]
struct Questions {
    destroyed: Vec<uuid::Uuid>,
    entered: AtomicUsize,
    hold: Option<Arc<Semaphore>>,
}

impl crate::SchedulingQuestions for Questions {
    fn volume_key_destroyed(&self, volume: uuid::Uuid) -> crate::QuestionFuture<'_> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::SeqCst);
            if let Some(h) = &self.hold {
                drop(h.acquire().await);
            }
            Ok(self.destroyed.contains(&volume))
        })
    }
}

/// A server of the scheduling caller given `questions`.
async fn serve_scheduling(questions: Questions) -> Served {
    serve(With {
        scheduling: Some(Arc::new(questions)),
        ..Default::default()
    })
    .await
}

/// A placement: a put of `name` under `compute/`.
fn placement(name: &str) -> Transaction {
    Transaction::new(
        vec![],
        vec![Operation::Put {
            key: key(&format!("compute/orgs/acme/instances/{name}")),
            value: b"placed".to_vec(),
        }],
    )
}

async fn placed(store: &Store, name: &str) -> Option<torngat_store::Versioned> {
    store
        .get(&key(&format!("compute/orgs/acme/instances/{name}")))
        .await
        .unwrap()
}

/// The answer of `call` (any call, by its gRPC path) with an empty body, on `channel`, sending
/// the right number and store: its status, or `Ok` when it was served. A test makes all
/// its calls on one channel, so on one connection: a connection the client closed holds its place
/// among [`crate::bounds::CONNECTIONS`] until the server sees it closed, and a new connection per
/// call can find the places taken and be closed before its call is read (#139).
async fn call_by_path(channel: &Channel, call: &'static str) -> Result<(), Status> {
    let mut grpc = tonic::client::Grpc::new(InterceptedService::new(
        channel.clone(),
        Number(Some(number())),
    ));
    grpc.ready()
        .await
        .map_err(|e| Status::unavailable(e.to_string()))?;
    let codec = torngat_proto::seam::SeamCodec::<v1::LeadTokenRequest, v1::LeadAnswer>::default();
    grpc.unary(
        tonic::Request::new(v1::LeadTokenRequest {}),
        http::uri::PathAndQuery::from_static(call),
        codec,
    )
    .await
    .map(drop)
}

/// The scheduling caller's own calls, by gRPC path.
const SCHEDULING_OWN: [&str; 4] = [
    "/torngat.seam.v1.Store/LeadToken",
    "/torngat.seam.v1.Store/Barrier",
    "/torngat.seam.v1.Store/TransactIn",
    "/torngat.seam.v1.Store/VolumeKeyDestroyed",
];

/// Spec test 1 (fails first): the scheduling socket answers its four calls through the handle
/// over it, as the handle in one process does; the serving socket refuses each by name
/// (`PERMISSION_DENIED`), and a serving handle over the socket refuses them before sending.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduling_socket_answers_its_four_calls_and_the_serving_socket_refuses_them() {
    let gone = uuid::Uuid::new_v4();
    let s = serve_scheduling(Questions {
        destroyed: vec![gone],
        ..Default::default()
    })
    .await;
    let c = Seam::connected(s.client().await);
    assert_eq!(c.caller(), Caller::Scheduling);
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    assert_eq!(lead, s.store.lead_token().unwrap());
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    let index = c.barrier(fence).await.unwrap();
    let rev = c.transact_in(&lead, fence, placement("a")).await.unwrap();
    assert!(rev > index, "{rev} after the barrier {index}");
    assert_eq!(placed(&s.store, "a").await.unwrap().revision, rev);
    assert!(c.volume_key_destroyed(gone).await.unwrap());
    assert!(!c.volume_key_destroyed(uuid::Uuid::new_v4()).await.unwrap());
    s.stop().await;

    let s = serve(With::default()).await;
    let one = channel(&s.path);
    for call in SCHEDULING_OWN {
        let status = call_by_path(&one, call).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{call}");
    }
    let serving = Seam::connected(s.client().await);
    let writes = s.store.op_counts().1;
    let refused = |r: Result<_, StoreError>| matches!(r, Err(StoreError::Refused(_)));
    assert!(refused(serving.lead_token().await.map(drop)));
    assert!(refused(serving.barrier(fence).await.map(drop)));
    assert!(refused(
        serving
            .transact_in(&lead, fence, placement("b"))
            .await
            .map(drop)
    ));
    assert!(refused(serving.volume_key_destroyed(gone).await.map(drop)));
    assert_eq!(s.store.op_counts().1, writes, "nothing written");
    assert_eq!(placed(&s.store, "b").await, None);
    s.stop().await;
}

/// Spec test 2 (fails first): the scheduling socket refuses every call of the other callers'
/// that is not its own, before its body: every named operation, `LocalGet`, `ApplyReadIndex` and
/// `ReadBehindLeader`. Nothing reaches the read index source or the question's answers.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduling_socket_has_no_operation_and_no_local_get() {
    let s = serve_scheduling(Questions::default()).await;
    let theirs: std::collections::BTreeSet<&'static str> = every_call()
        .filter(|c| !SCHEDULING_CALLS.iter().any(|l| l.contains(c)))
        .collect();
    let operations = theirs.iter().filter(|c| c.starts_with(OPERATIONS)).count();
    assert!(operations > 25, "{operations}");
    // The calls of `Store` that it has not (`ReadSet` among them since protocol 7), and since
    // protocol 6 the relay and the state too.
    assert_eq!(theirs.len(), operations + 4 + 2, "{theirs:?}");
    assert!(theirs.contains(&"/torngat.seam.v1.Store/LocalGet"));
    let one = channel(&s.path);
    for call in theirs {
        let status = call_by_path(&one, call).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{call}");
    }
    assert_eq!(s.entered(), 0);
    let (rows, _) = s.store.read_prefixes(&[prefix("platform")]).await.unwrap();
    assert!(rows.is_empty(), "{rows:?}");
    s.stop().await;
}

/// Spec test 2: the question's answer is one bit on the wire: `VolumeKeyDestroyedAnswer` has the
/// bit and the failure, nothing else, and the answer the socket sends is those two bytes.
#[tokio::test(flavor = "multi_thread")]
async fn the_question_s_answer_is_one_bit_on_the_wire() {
    let proto = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../proto/proto/seam.proto"
    ))
    .unwrap();
    let start = proto.find("message VolumeKeyDestroyedAnswer {").unwrap();
    let body = &proto[start..start + proto[start..].find("\n}").unwrap()];
    let fields: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| l.ends_with(';') && !l.starts_with("//"))
        .collect();
    assert_eq!(fields, ["bool destroyed = 1;", "StoreFailure failed = 2;"]);
    let gone = uuid::Uuid::new_v4();
    let s = serve_scheduling(Questions {
        destroyed: vec![gone],
        ..Default::default()
    })
    .await;
    let answer = raw(&s.path)
        .volume_key_destroyed(v1::VolumeKeyDestroyedRequest {
            volume: gone.as_bytes().to_vec(),
        })
        .await
        .unwrap()
        .into_inner();
    use prost::Message;
    assert_eq!(answer.encode_to_vec(), [0x08, 1]); // destroyed: true
    s.stop().await;
}

/// The index of a barrier of `fence` asked after a cut, asked again while the client reconnects
/// or an earlier barrier still runs on the controller program (for at most 10 s).
async fn barrier_after_a_cut(c: &Seam, fence: Fence) -> u64 {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match c.barrier(fence).await {
            Ok(index) => return index,
            Err(StoreError::Unavailable | StoreError::Refused(_))
                if tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Spec test 3 (fails first): a placement's connection is cut while the store holds it (its apply
/// stalled): its client sees an unknown outcome; the write runs to its end on the controller
/// program; the next view's barrier answers only once the write ended, and the store then holds
/// it, before the barrier.
#[tokio::test(flavor = "multi_thread")]
async fn a_placement_whose_answer_was_lost_lands_before_the_next_barrier_or_never() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    c.barrier(v1).await.unwrap();
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    let stalled = tokio::time::Instant::now() + Duration::from_secs(2);
    s.store.stall_apply_until(stalled).unwrap();
    let write = tokio::spawn({
        let c = c.clone();
        async move { c.transact_in(&lead, v1, placement("lost")).await }
    });
    let table = s.here.fence_table().unwrap();
    eventually(async || table.in_flight() == 1).await;
    cut_all(&s.conns);
    assert!(matches!(write.await.unwrap(), Err(StoreError::Unavailable)));
    assert_eq!(table.in_flight(), 1, "it runs on");
    // A barrier sent before the client saw the cut is lost too: asked again, the later is taken.
    let index = barrier_after_a_cut(&c, v2).await;
    assert!(tokio::time::Instant::now() >= stalled, "answered before");
    assert_eq!(table.in_flight(), 0);
    let rev = placed(&s.store, "lost").await.expect("held").revision;
    assert!(rev < index, "{rev} before the barrier {index}");
    s.stop().await;
}

/// Spec test 4 (fails first): a placement of the older view still queued in the client (every
/// place of its connection taken) when the next barrier is taken is refused when it is sent, and
/// writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_placement_still_queued_at_the_next_barrier_is_refused() {
    let hold = Arc::new(Semaphore::new(0));
    let questions = Arc::new(Questions {
        hold: Some(hold.clone()),
        ..Default::default()
    });
    let s = serve(With {
        scheduling: Some(questions.clone()),
        ..Default::default()
    })
    .await;
    let client = s.client().await;
    let c = Seam::connected(client.clone());
    let run = Run::new();
    let (v1, v2) = (Fence { run, view: 1 }, Fence { run, view: 2 });
    c.barrier(v1).await.unwrap();
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    let held: Vec<_> = (0..crate::bounds::SCHEDULING_CALLS_IN_FLIGHT)
        .map(|_| {
            let c = c.clone();
            tokio::spawn(async move { c.volume_key_destroyed(uuid::Uuid::new_v4()).await })
        })
        .collect();
    eventually(async || {
        questions.entered.load(Ordering::SeqCst) == crate::bounds::SCHEDULING_CALLS_IN_FLIGHT
    })
    .await;
    let writes = s.store.op_counts().1;
    let queued = tokio::spawn({
        let c = c.clone();
        async move { c.transact_in(&lead, v1, placement("queued")).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.free_calls(), 0);
    assert!(!queued.is_finished(), "queued in the client");
    s.here.barrier(v2).await.unwrap();
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    for h in held {
        h.await.unwrap().unwrap();
    }
    assert!(matches!(queued.await.unwrap(), Err(StoreError::Refused(_))));
    assert_eq!(s.store.op_counts().1, writes + 1, "the barrier only");
    assert_eq!(placed(&s.store, "queued").await, None);
    s.stop().await;
}

/// The keys a writer wrote, each with its revision.
type Written = Arc<std::sync::Mutex<Vec<(Key, u64)>>>;

/// Writes keys under `compute/orgs/acme/instances/` straight to `store` until `stop`, each with the
/// revision it was given, as another program's writes would come.
fn writer(
    store: Store,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> (Written, tokio::task::JoinHandle<()>) {
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task = tokio::spawn({
        let written = written.clone();
        async move {
            let mut i = 0;
            while !stop.load(Ordering::SeqCst) {
                let k = key(&format!("compute/orgs/acme/instances/w{i}"));
                if let Ok(rev) = store
                    .put(k.clone(), b"1".to_vec(), Precondition::None)
                    .await
                {
                    written.lock().unwrap().extend([(k, rev)]);
                }
                i += 1;
            }
        }
    });
    (written, task)
}

/// Spec test 5 (fails first): over the socket, with writes going on all the time, a watch that
/// reached a confirmed index holds every change up to it once drained, round after round: the
/// order of the mark and the changes it covers, end to end.
#[tokio::test(flavor = "multi_thread")]
async fn a_watch_s_progress_mark_covers_a_confirmed_index_over_the_socket() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let mut watch = c.watch_any(vec![prefix("compute/orgs")]).await.unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (written, task) = writer(s.store.clone(), stop.clone());
    let mut seen = std::collections::BTreeSet::new();
    for round in 0..60 {
        // Some writes between two rounds, and more on their way while it asks.
        let before = written.lock().unwrap().len();
        eventually(async || written.lock().unwrap().len() > before).await;
        let index = c.confirm_leader_index().await.unwrap();
        let by = tokio::time::Instant::now() + Duration::from_secs(10);
        watch.reached(index, by).await.unwrap();
        while let Some(group) = watch.try_next_group() {
            seen.extend(group.unwrap().into_iter().map(|e| (e.key, e.revision)));
        }
        let up_to: Vec<(Key, u64)> = written
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, rev)| *rev <= index)
            .cloned()
            .collect();
        for w in &up_to {
            assert!(seen.contains(w), "round {round}: {w:?} not held at {index}");
        }
    }
    stop.store(true, Ordering::SeqCst);
    task.await.unwrap();
    assert!(written.lock().unwrap().len() > 60, "writes went on");
    s.stop().await;
}

/// Spec test 5b: a watch on a prefix nothing is written to still answers its progress mark while
/// other prefixes are written (etcd's follow-up defect, spec-144-s2-4 10.1 fact 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_watch_still_answers_its_progress_mark() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let mut watch = c.watch_any(vec![prefix("compute/quiet")]).await.unwrap();
    for i in 0..5 {
        s.store
            .put(
                key(&format!("compute/orgs/q{i}")),
                b"1".to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
    }
    let index = c.confirm_leader_index().await.unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    watch.reached(index, by).await.unwrap();
    assert!(watch.try_next_group().is_none());
    s.stop().await;
}

/// Spec test 5c: a watch the client drops gives its place back on both sides (the client's and
/// the server's: every one of the caller's watches opens again); a request stream that a client
/// closes does not end its watch.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_watch_frees_its_place_and_a_closed_request_stream_does_not_end_it() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    for _ in 0..3 {
        let mut open = vec![];
        for _ in 0..crate::bounds::SCHEDULING_WATCHES {
            eventually(async || {
                c.watch_any(vec![prefix("compute")])
                    .await
                    .map(|w| open.extend([w]))
                    .is_ok()
            })
            .await;
        }
        drop(open);
    }
    let mut r = raw(&s.path);
    let (tx, rx) = mpsc::channel(1);
    tx.send(subscribe("compute")).await.unwrap();
    let mut w = r.watch(ReceiverStream::new(rx)).await.unwrap().into_inner();
    assert!(subscribed(w.message().await));
    drop(tx);
    s.store
        .put(key("compute/a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let next = tokio::time::timeout(Duration::from_secs(5), w.message())
        .await
        .expect("the watch went on");
    assert!(
        matches!(
            next.unwrap().and_then(|m| m.message),
            Some(v1::watch_message::Message::Group(_))
        ),
        "a group after the request side closed"
    );
    s.stop().await;
}

/// Spec test 5d: the client asks a progress mark on the watch's request stream after it began to
/// read the watch's changes, and it is answered (the proof for the tonic in use, spec-144-s2-4
/// 10.1 fact 4).
#[tokio::test(flavor = "multi_thread")]
async fn a_progress_mark_is_asked_after_changes_were_read() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let mut watch = c.watch_any(vec![prefix("compute/orgs")]).await.unwrap();
    s.store
        .put(key("compute/orgs/a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert!(!watch.next_group().await.unwrap().is_empty());
    let later = s
        .store
        .put(key("compute/orgs/b"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    let index = c.confirm_leader_index().await.unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    watch.reached(index, by).await.unwrap();
    let group = watch.try_next_group().expect("queued").unwrap();
    assert_eq!(group[0].revision, later);
    s.stop().await;
}

/// Spec test 6: a lead crosses whole, as its two parts, and a write pinned to it lands.
#[tokio::test(flavor = "multi_thread")]
async fn a_lead_token_crosses_whole() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    let (term, node) = lead.parts();
    assert_eq!(LeadToken::from_parts(term, node), lead);
    assert_eq!(s.store.lead_token().unwrap(), lead);
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    c.barrier(fence).await.unwrap();
    c.transact_in(&lead, fence, placement("a")).await.unwrap();
    assert!(placed(&s.store, "a").await.is_some());
    s.stop().await;
}

/// Spec test 6: a lead made up from parts (another term, another node, nothing) only gets its
/// pinned write refused (`NotLeader`): nothing is written, and the fence and the lead are as
/// they were, a write pinned to the real lead landing after.
#[tokio::test(flavor = "multi_thread")]
async fn a_made_up_lead_is_refused() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    let (term, node) = lead.parts();
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    c.barrier(fence).await.unwrap();
    for (t, n) in [(term + 1, node), (term, node + 1), (term - 1, node), (0, 0)] {
        let made_up = LeadToken::from_parts(t, n);
        let e = c
            .transact_in(&made_up, fence, placement("made-up"))
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::NotLeader { .. }), "{t}, {n}: {e:?}");
    }
    assert_eq!(placed(&s.store, "made-up").await, None);
    assert_eq!(c.lead_token().await.unwrap(), lead);
    c.transact_in(&lead, fence, placement("real"))
        .await
        .unwrap();
    assert!(placed(&s.store, "real").await.is_some());
    s.stop().await;
}

/// Spec test 7: the scheduling caller's bounds hold on its socket: 192 calls in flight on a
/// connection and the 193rd refused, 8 watches and the 9th refused (`RESOURCE_EXHAUSTED`).
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduling_caller_s_bounds_hold() {
    use crate::bounds::{SCHEDULING_CALLS_IN_FLIGHT, SCHEDULING_WATCHES};
    assert_eq!(SCHEDULING_CALLS_IN_FLIGHT, 192);
    let hold = Arc::new(Semaphore::new(0));
    let questions = Arc::new(Questions {
        hold: Some(hold.clone()),
        ..Default::default()
    });
    let s = serve(With {
        scheduling: Some(questions.clone()),
        ..Default::default()
    })
    .await;
    let r = raw(&s.path);
    let ask = || {
        let mut r = r.clone();
        async move {
            r.volume_key_destroyed(v1::VolumeKeyDestroyedRequest {
                volume: vec![1; 16],
            })
            .await
        }
    };
    let held: Vec<_> = (0..SCHEDULING_CALLS_IN_FLIGHT)
        .map(|_| tokio::spawn(ask()))
        .collect();
    eventually(async || questions.entered.load(Ordering::SeqCst) == SCHEDULING_CALLS_IN_FLIGHT)
        .await;
    let status = ask().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
    let mut open = vec![];
    for _ in 0..SCHEDULING_WATCHES {
        let mut w = r
            .clone()
            .watch(tokio_stream::once(subscribe("compute")))
            .await
            .unwrap()
            .into_inner();
        assert!(subscribed(w.message().await));
        open.extend([w]);
    }
    let status = r
        .clone()
        .watch(tokio_stream::once(subscribe("compute")))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.stop().await;
}

/// Spec test 8: a client made for one caller does not connect to the other's socket
/// (`Fault::OtherCaller`), and one for the right caller does; a `Describe` that names no caller
/// is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_for_one_caller_stops_on_the_other_s_socket() {
    for (served, client) in [
        (Some(Questions::default()), Caller::Serving),
        (None, Caller::Scheduling),
    ] {
        let s = serve(With {
            scheduling: served.map(Arc::new),
            ..Default::default()
        })
        .await;
        let wrong = Client::connect(Config {
            path: s.path.clone(),
            server_uid: me().0,
            caller: client,
        })
        .await;
        assert!(
            matches!(wrong, Err(ConnectError::Fault(Fault::OtherCaller))),
            "{client:?}: {wrong:?}"
        );
        assert_ne!(s.client().await.caller(), client);
        // A third connection: the two before may still hold the socket's places for a moment.
        let status = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let no_caller = v1::DescribeRequest { caller: 0 };
                let status = raw(&s.path).describe(no_caller).await.unwrap_err();
                if !closed(&status) {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
        s.stop().await;
    }
}

/// Every call of the four callers' lists, one that is on two of them twice.
fn every_call() -> impl Iterator<Item = &'static str> {
    [
        SERVING_CALLS,
        SCHEDULING_CALLS,
        TENANT_CALLS,
        PLATFORM_CALLS,
    ]
    .into_iter()
    .flatten()
    .flat_map(|l| l.iter().copied())
}

/// The socket of a side of the API (#571), and since those are programs of their own the serving
/// program's too, serves its caller's calls and refuses every other program's by name
/// (`PERMISSION_DENIED`), before its body; a client of another caller does not connect to it.
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_of_a_side_of_the_api_serves_its_calls_alone() {
    for (caller, readable) in [
        (Caller::Serving, "compute/orgs/a"),
        (Caller::Tenant, "tenancy/orgs/a"),
        (Caller::Platform, "tenancy/a"),
    ] {
        let s = serve(With {
            api: Some(caller),
            ..Default::default()
        })
        .await;
        let one = channel(&s.path);
        let own = calls(caller);
        for call in every_call() {
            if own.iter().any(|l| l.contains(&call)) {
                continue;
            }
            let status = call_by_path(&one, call).await.unwrap_err();
            assert_eq!(
                status.code(),
                tonic::Code::PermissionDenied,
                "{caller:?} {call}"
            );
        }
        numbered(one, Some(number()))
            .get(get(readable))
            .await
            .unwrap();
        assert_eq!(s.client().await.caller(), caller);
        for other in [
            Caller::Serving,
            Caller::Scheduling,
            Caller::Tenant,
            Caller::Platform,
        ] {
            if other == caller {
                continue;
            }
            // The connections before may still hold the socket's places for a moment.
            let wrong = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let config = Config {
                        path: s.path.clone(),
                        server_uid: me().0,
                        caller: other,
                    };
                    match Client::connect(config).await {
                        Err(ConnectError::Unavailable(_)) => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        answered => return answered,
                    }
                }
            })
            .await
            .unwrap();
            assert!(
                matches!(wrong, Err(ConnectError::Fault(Fault::OtherCaller))),
                "{caller:?} {other:?}: {wrong:?}"
            );
        }
        s.stop().await;
    }
}

/// A client of protocol 4, the number before the scheduling caller's calls, is refused as any
/// other number (`FAILED_PRECONDITION` with this server's), which a client takes as
/// `Fault::Version` and its program ends on (`the_version_s_refusal_is_a_fault`).
#[tokio::test(flavor = "multi_thread")]
async fn a_client_of_protocol_4_is_refused() {
    let s = serve(With::default()).await;
    let status = numbered(channel(&s.path), Some("4"))
        .get(get("compute/a"))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
    assert!(
        status
            .message()
            .contains(&format!("protocol {SEAM_PROTOCOL}")),
        "{status:?}"
    );
    s.stop().await;
}
/// Review round 1, M1 (spec section 7): a barrier whose answer was lost while it was held may still
/// make its pair ready on the controller program; the scheduler then takes the next view number,
/// and once that barrier answered a placement under the lost barrier's pair is refused, and so is
/// one under the pair before it.
#[tokio::test(flavor = "multi_thread")]
async fn a_barrier_whose_answer_was_lost_is_left_behind_by_the_next_view() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let run = Run::new();
    let (v1, v2, v3) = (
        Fence { run, view: 1 },
        Fence { run, view: 2 },
        Fence { run, view: 3 },
    );
    c.barrier(v1).await.unwrap();
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    // A placement of view 1 held in the store holds the barrier of view 2.
    let stalled = tokio::time::Instant::now() + Duration::from_secs(2);
    s.store.stall_apply_until(stalled).unwrap();
    let placement_1 = tokio::spawn({
        let c = c.clone();
        async move { c.transact_in(&lead, v1, placement("one")).await }
    });
    let table = s.here.fence_table().unwrap();
    eventually(async || table.in_flight() == 1).await;
    let barrier_2 = tokio::spawn({
        let c = c.clone();
        async move { c.barrier(v2).await }
    });
    // The barrier of view 2 is taken (the placement of view 1 is refused from then on) and held.
    eventually(async || table.current() == Some(v2)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!barrier_2.is_finished(), "held by the placement of view 1");
    cut_all(&s.conns);
    assert!(matches!(
        barrier_2.await.unwrap(),
        Err(StoreError::Unavailable)
    ));
    assert!(matches!(
        placement_1.await.unwrap(),
        Err(StoreError::Unavailable)
    ));
    // The lost barrier runs to its end on the controller program; the scheduler takes view 3.
    barrier_after_a_cut(&c, v3).await;
    let writes = s.store.op_counts().1;
    for (fence, name) in [(v2, "two"), (v1, "late")] {
        let e = c
            .transact_in(&lead, fence, placement(name))
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::Refused(_)), "{fence:?}: {e:?}");
        assert_eq!(placed(&s.store, name).await, None);
    }
    assert_eq!(s.store.op_counts().1, writes, "nothing written");
    c.transact_in(&lead, v3, placement("three")).await.unwrap();
    s.stop().await;
}

/// Asks `watch` for `index` without waiting: sent, or not when the client's count is full.
async fn ask(watch: &mut crate::Watch, index: u64, round: u64) {
    match watch.reached(index, tokio::time::Instant::now()).await {
        Ok(()) | Err(StoreError::Unavailable) => {}
        Err(e) => panic!("round {round}: the watch ended: {e:?}"),
    }
}

/// Review round 1, L3: the client and the server count a watch's unanswered progress asks by the
/// same rule (an ask a mark covered is answered, a write's mark included), so a client that keeps
/// within its count while pinned writes on its connection mark the watch is never refused for
/// too many asks (`RESOURCE_EXHAUSTED` would end the watch, which the client sees as lagged).
/// Each round asks a full count of indexes ahead, then lands writes past them at once (the apply
/// held until they are all sent), and asks the next round's as soon as the client may: the
/// server holds the earlier asks until it took them off, unless a write's mark took them off.
#[tokio::test(flavor = "multi_thread")]
async fn pinned_writes_and_progress_asks_never_exhaust_a_watch() {
    let s = serve_scheduling(Questions::default()).await;
    let c = Seam::connected(s.client().await);
    let fence = Fence {
        run: Run::new(),
        view: 1,
    };
    c.barrier(fence).await.unwrap();
    c.confirm_leader().await.unwrap();
    let lead = c.lead_token().await.unwrap();
    // A watch nothing is written to: only marks come on it.
    let mut watch = c.watch_any(vec![prefix("compute/quiet")]).await.unwrap();
    let count = crate::bounds::WATCH_QUEUE as u64;
    for round in 0..20 {
        let top = c.confirm_leader_index().await.unwrap();
        s.store
            .stall_apply_until(tokio::time::Instant::now() + Duration::from_millis(100))
            .unwrap();
        // Writes past both counts of asks, landing at once when the apply goes on.
        let total = 2 * count + 8;
        let landed = Arc::new(AtomicUsize::new(0));
        let mut writes = tokio::task::JoinSet::new();
        for i in 0..total {
            let (c, landed) = (c.clone(), landed.clone());
            writes.spawn(async move {
                let rev = c
                    .transact_in(&lead, fence, placement(&format!("r{round}-{i}")))
                    .await
                    .unwrap();
                landed.fetch_add(1, Ordering::SeqCst);
                rev
            });
        }
        // A full count of asks ahead while the apply is held, then, while the writes land, the
        // next count as soon as a mark makes room for each.
        for k in 1..=count {
            ask(&mut watch, top + k, round).await;
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        while landed.load(Ordering::SeqCst) < total as usize && tokio::time::Instant::now() < until
        {
            for k in count + 1..=2 * count {
                ask(&mut watch, top + k, round).await;
            }
            tokio::task::yield_now().await;
        }
        let mut last = 0;
        while let Some(rev) = writes.join_next().await {
            last = last.max(rev.unwrap());
        }
        assert!(last > top + 2 * count, "round {round}");
    }
    // Writes past every ask left, then the watch still answers.
    let past = c.confirm_leader_index().await.unwrap() + 2 * count;
    let mut i = 0;
    while c
        .transact_in(&lead, fence, placement(&format!("past-{i}")))
        .await
        .unwrap()
        <= past
    {
        i += 1;
    }
    let index = c.confirm_leader_index().await.unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    watch.reached(index, by).await.unwrap();
    s.stop().await;
}

/// Review round 1, the order of a mark (spec test 5's rule, made certain): the watch's groups are
/// still queued in the server's task when the progress ask comes (its task sends none of its own
/// accord, a test hook), so only the mark's drain can send them: on the wire every change up to
/// the index comes before the mark, and the client's `reached` returns only once each is in its
/// queue.
#[tokio::test(flavor = "multi_thread")]
async fn a_mark_comes_after_every_group_still_queued_when_it_was_asked() {
    let (hold, held) = tokio::sync::watch::channel(true);
    let s = serve(With {
        hold_groups: Some(held),
        ..Default::default()
    })
    .await;
    let names: Vec<String> = (0..20).map(|i| format!("compute/orgs/m{i}")).collect();
    // On the wire.
    let (tx, rx) = mpsc::channel(4);
    tx.send(subscribe("compute/orgs")).await.unwrap();
    let mut wire = raw(&s.path)
        .watch(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    assert!(subscribed(wire.message().await));
    // Through the client.
    let c = Seam::connected(s.client().await);
    let mut watch = c.watch_any(vec![prefix("compute/orgs")]).await.unwrap();
    let mut index = 0;
    for name in &names {
        index = s
            .store
            .put(key(name), b"1".to_vec(), Precondition::None)
            .await
            .unwrap();
    }
    tx.send(v1::WatchRequest {
        request: Some(v1::watch_request::Request::Progress(index)),
    })
    .await
    .unwrap();
    let mut before = std::collections::BTreeSet::new();
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), wire.message())
            .await
            .expect("a mark")
            .unwrap()
            .and_then(|m| m.message);
        match m {
            Some(v1::watch_message::Message::Group(g)) => {
                before.extend(g.events.into_iter().map(|e| e.key));
            }
            Some(v1::watch_message::Message::Progress(p)) if p >= index => break,
            Some(v1::watch_message::Message::Progress(_)) => {}
            other => panic!("{other:?}"),
        }
    }
    for name in &names {
        assert!(before.contains(name), "{name} after the mark");
    }
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    watch.reached(index, by).await.unwrap();
    let mut queued = std::collections::BTreeSet::new();
    while let Some(group) = watch.try_next_group() {
        queued.extend(group.unwrap().into_iter().map(|e| e.key));
    }
    for name in &names {
        assert!(
            queued.contains(&key(name)),
            "{name} not queued when reached"
        );
    }
    hold.send_replace(false);
    s.stop().await;
}

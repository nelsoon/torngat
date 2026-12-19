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
use torngat_store::{Kv, Leadership, MAX_VALUE_LEN, Operation, Precondition, Store, Transaction};

use super::*;
use crate::client::{Client, Config, ConnectError, Fault};
use crate::tests::open;

fn key(path: &str) -> Key {
    Key::try_from(path.to_string()).unwrap()
}

fn prefix(path: &str) -> Prefix {
    Prefix::from(&key(path))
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
}

/// A server of the serving caller on a store of one node, and what a test needs of it.
struct Served {
    _root: TempDir,
    path: PathBuf,
    store: Store,
    source: Arc<Source>,
    conns: Conns,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Served {
    async fn client(&self) -> Client {
        Client::connect(Config {
            path: self.path.clone(),
            server_uid: me().0,
        })
        .await
        .unwrap()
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
    pause_watch: Option<Arc<Pause>>,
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
    let mut server = Server::new(
        Seam::serving(store.clone(), Some(Name::new("n1").unwrap())),
        source.clone(),
        records,
        ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    );
    if let Some(calls) = with.calls {
        server = server.with_calls(calls);
    }
    if let Some(grace) = with.grace {
        server = server.with_grace(grace);
    }
    if let Some(pause) = with.pause_watch {
        server = server.with_pause_watch(pause);
    }
    let conns = server.conns();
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
        stop: Some(stop),
        task,
    }
}

/// A client of the generated code, without the seam's client: its own connection, the protocol
/// number it is given (none: no header).
#[derive(Clone, Copy)]
struct Number(Option<&'static str>);

impl Interceptor for Number {
    fn call(&mut self, mut r: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        if let Some(n) = self.0 {
            r.metadata_mut()
                .insert(SEAM_PROTOCOL_HEADER, n.parse().unwrap());
        }
        Ok(r)
    }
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
    let local = c
        .local_get(&key("platform/settings/adminkeys"))
        .await
        .unwrap();
    assert!(local.applied_index().is_some());
    assert_eq!(local.into_stale_value(), None);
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
/// every operation. On the serving program's, an operation passes the check (S2-5c serves it).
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

    let s = serve(With::default()).await;
    let mut ops = v1::operations_client::OperationsClient::with_interceptor(
        channel(&s.path),
        Number(Some(number())),
    );
    let status = ops
        .node_remove(v1::NodeRequest { node: "n2".into() })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unimplemented, "{status:?}");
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
            "SERVING_LOCAL_GETS",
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
    assert_eq!(files, 3);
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
    let s = serve(With::default()).await;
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
    // The last place.
    assert!(r.clone().get(get("compute/a")).await.is_ok());
    held.extend(hold(1));
    eventually(async || s.entered() == CALLS_IN_FLIGHT).await;
    let status = r.clone().get(get("compute/a")).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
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
    held.extend([read_behind(&a)]);
    eventually(async || s.entered() == FULL_READINGS).await;
    let status = read(&b).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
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
        assert!(r.describe(v1::DescribeRequest {}).await.is_ok());
        held.extend([r]);
    }
    let status = raw(&s.path)
        .describe(v1::DescribeRequest {})
        .await
        .unwrap_err();
    assert!(closed(&status), "{status:?}");
    drop(held.pop());
    eventually(async || raw(&s.path).describe(v1::DescribeRequest {}).await.is_ok()).await;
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

/// H4: an answer the client does not read keeps its place until it is sent: with every full
/// reading left unread (each more than HTTP/2 holds unread), one more is refused; once they are
/// dropped, one is served.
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
    s.stop().await;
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

/// F10: a server that hangs (here, a proxy in front of it that stops forwarding and keeps the
/// connection open) ends the client's view by HTTP/2's keepalive: it fails closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_hung_server_ends_the_client_s_view() {
    let s = serve(With::default()).await;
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
    let c = Client::connect(Config {
        path: proxy,
        server_uid: me().0,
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

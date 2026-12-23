//! The liveness stream's tests (#144 S2-8a, spec-144-s2-8 section 5: S1 to S5, S7, S9, H23, E27).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_proto::heard::{HEARD_PROTOCOL_HEADER, HEARD_RELEASE_HEADER, v1};
use uuid::Uuid;

use super::{
    Config, Ended, Fault, Listener, MAX_TABLE, Server, Table, Timing, checked, instant, narrowest,
    stamp,
};
use crate::SchedulerStatusHandle;
use crate::server::{RELEASE, Socket};
use crate::testing::{HEARD_TIMING, HeardOverSocket};

/// The test's own user and group.
fn me() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// A table of the serving program, as `torngat_controller::Liveness` keeps it: each node with
/// when it was last heard and the count of that heartbeat; and since when it has listened, as the
/// test says ([`Heartbeats::listens`]), from its making on otherwise.
#[derive(Debug)]
struct Heartbeats(Mutex<(Counted, u64)>, Mutex<Option<Instant>>);

impl Default for Heartbeats {
    fn default() -> Self {
        Self(Mutex::default(), Mutex::new(Some(Instant::now())))
    }
}

/// Each node's last time and the count of its heartbeat.
type Counted = HashMap<Uuid, (Instant, u64)>;

impl Heartbeats {
    fn touch(&self, node: Uuid, at: Instant) {
        let mut t = self.0.lock().unwrap();
        t.1 += 1;
        let count = t.1;
        t.0.insert(node, (at, count));
    }

    /// It has listened since `since` without a break; `None`: it may miss heartbeats now.
    fn listens(&self, since: Option<Instant>) {
        *self.1.lock().unwrap() = since;
    }
}

impl Table for Heartbeats {
    fn heard_after(&self, mark: u64) -> (Vec<(Uuid, Instant)>, u64) {
        let t = self.0.lock().unwrap();
        let after = t.0.iter().filter(|(_, (_, c))| *c > mark);
        (after.map(|(id, (at, _))| (*id, *at)).collect(), t.1)
    }

    fn since(&self) -> Option<Instant> {
        *self.1.lock().unwrap()
    }
}

/// A table that answers `n` nodes, heard now, at every batch: a large stream. It has listened
/// since the time given.
#[derive(Debug)]
struct Many(usize, Instant);

impl Table for Many {
    fn heard_after(&self, _: u64) -> (Vec<(Uuid, Instant)>, u64) {
        let now = Instant::now();
        ((0..self.0).map(|_| (Uuid::new_v4(), now)).collect(), 0)
    }

    fn since(&self) -> Option<Instant> {
        Some(self.1)
    }
}

/// Waits, at most 10 s, until `done` holds.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A server of a new table of heartbeats, started, with what it shows.
fn served(timing: Timing) -> (HeardOverSocket, Arc<Heartbeats>, SchedulerStatusHandle) {
    let table = Arc::new(Heartbeats::default());
    let shown = SchedulerStatusHandle::default();
    let mut s = HeardOverSocket::new(table.clone(), shown.clone(), timing);
    s.start();
    (s, table, shown)
}

/// A client of `config` with `timing`, its state that of a new handle.
fn listen(config: Config, timing: Timing) -> Listener {
    Listener::start_with_clock(
        config,
        SchedulerStatusHandle::default(),
        timing,
        Arc::new(Instant::now),
    )
}

/// A raw client's call on the socket at `config.path`, on a connection of its own: the protocol
/// number and the release named as given, the flow-control window as given, the states sent from
/// the receiver's other end. A socket takes two connections at once, and one the client closed
/// holds its place until the server sees it closed: a test makes more than two calls on one
/// connection it keeps ([`connection`], [`raw_on`]).
async fn raw(
    config: &Config,
    protocol: &str,
    release: &str,
    window: u32,
) -> (Result<Streaming<v1::Hears>, Status>, mpsc::Sender<v1::Says>) {
    raw_on(connection(config, window).await, protocol, release).await
}

/// A raw client's connection to the socket at `config.path`, the flow-control window as given.
async fn connection(config: &Config, window: u32) -> Channel {
    let path = config.path.clone();
    Endpoint::from_static("http://heard.invalid")
        .initial_stream_window_size(window)
        .initial_connection_window_size(window)
        .connect_with_connector(tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let path = path.clone();
            async move {
                Ok::<_, std::io::Error>(TokioIo::new(tokio::net::UnixStream::connect(&path).await?))
            }
        }))
        .await
        .unwrap()
}

/// A raw client's call on `channel` ([`raw`]).
async fn raw_on(
    channel: Channel,
    protocol: &str,
    release: &str,
) -> (Result<Streaming<v1::Hears>, Status>, mpsc::Sender<v1::Says>) {
    let (tx, rx) = mpsc::channel(64);
    let mut request = Request::new(ReceiverStream::new(rx));
    request
        .metadata_mut()
        .insert(HEARD_PROTOCOL_HEADER, protocol.parse().unwrap());
    request
        .metadata_mut()
        .insert(HEARD_RELEASE_HEADER, release.parse().unwrap());
    let answer = v1::heard_client::HeardClient::new(channel)
        .listen(request)
        .await
        .map(Response::into_inner);
    (answer, tx)
}

/// A state as the stream carries it.
fn said(state: v1::state::State) -> v1::Says {
    v1::Says {
        message: Some(v1::says::Message::State(v1::State { state: Some(state) })),
    }
}

fn paused(reason: &str, since_unix_ms: i64) -> v1::Says {
    said(v1::state::State::Paused(v1::Paused {
        reason: reason.into(),
        since_unix_ms,
    }))
}

/// A stamp crosses as the same instant, and is the monotonic clock's.
#[test]
fn a_stamp_is_the_monotonic_clock() {
    let now = Instant::now();
    assert_eq!(instant(stamp(now)), Some(now));
    // An instant before the clock's zero (the boot) has no stamp: go back an hour, or half the
    // time since boot on a machine up for less.
    let back = Duration::from_nanos(super::monotonic_ns() / 2).min(Duration::from_secs(3600));
    let past = now - back;
    assert_eq!(instant(stamp(past)), Some(past));
    let clock = super::monotonic_ns();
    let s = stamp(Instant::now());
    assert!(s.abs_diff(clock) < 50_000_000, "{s} {clock}");
}

/// #144 S2-8a round 1 (fails first with one sample: its gap was taken whatever it was): the
/// anchor is the narrowest of a bounded number of samples, and the first under 1 ms is taken at
/// once.
#[test]
fn the_anchor_is_the_narrowest_sample() {
    let at = Instant::now();
    let samples = |gaps: Vec<u64>| {
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let mut gaps = gaps.into_iter();
        let read = move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let n = u64::try_from(counted.load(Ordering::SeqCst)).unwrap();
            let gap = gaps.next().unwrap_or(5_000_000);
            (
                n * 1_000_000_000,
                at + Duration::from_secs(n),
                n * 1_000_000_000 + gap,
            )
        };
        (read, reads)
    };
    // 50 ms, then 10 µs: the second, at once.
    let (read, reads) = samples(vec![50_000_000, 10_000]);
    assert_eq!(
        narrowest(read, 16),
        (at + Duration::from_secs(2), 2_000_000_000 + 5_000)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // Never under 1 ms: all 16 read, the narrowest kept.
    let (read, reads) = samples(vec![9_000_000, 3_000_000, 7_000_000]);
    assert_eq!(
        narrowest(read, 16),
        (at + Duration::from_secs(2), 2_000_000_000 + 1_500_000)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 16);
}

/// The stream as it runs: the whole table at the opening, then the nodes heard since; the
/// client's table answers each node's last time, to the nanosecond in one process, and its
/// opening is after its call.
#[tokio::test(flavor = "multi_thread")]
async fn the_stream_carries_the_table_and_each_heartbeat() {
    let (server, table, _) = served(HEARD_TIMING);
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();
    table.touch(a, t0 - Duration::from_secs(5));
    let before = Instant::now();
    let l = listen(server.config(), HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    assert!(l.since().unwrap() >= before);
    assert_eq!(l.last_heard(a), Some(t0 - Duration::from_secs(5)));
    assert_eq!(l.last_heard(b), None);
    let t1 = Instant::now();
    table.touch(b, t1);
    table.touch(a, t1);
    until("heard", || l.last_heard(b) == Some(t1)).await;
    assert_eq!(l.last_heard(a), Some(t1));
}

/// S1 (spec-144-s2-8 S8-N2): a socket bound for another user closes the test's connection before
/// a byte is read: the client never opens and cannot tell. A client told another server user
/// than the socket's ends for good (`WrongServer`) without opening. (Both real users: the lab's.)
#[tokio::test(flavor = "multi_thread")]
async fn a_liveness_socket_serves_its_own_user_only() {
    let (uid, gid) = me();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("heard");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(
        &dir,
        std::os::unix::fs::PermissionsExt::from_mode(crate::server::DIRECTORY_MODE),
    )
    .unwrap();
    let socket = Socket::bind_named(&dir, super::SOCKET_NAME, gid, uid + 1).unwrap();
    let server = Server::new(
        Arc::new(Heartbeats::default()),
        SchedulerStatusHandle::default(),
    )
    .with_timing(HEARD_TIMING);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(socket, async {
        let _ = stopped.await;
    }));
    let config = Config {
        path: dir.join(super::SOCKET_NAME),
        server_uid: uid,
    };
    let l = listen(config.clone(), HEARD_TIMING);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(l.since(), None, "not admitted");
    // A raw connection: closed before anything is answered.
    let mut raw = tokio::net::UnixStream::connect(&config.path).await.unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read(&mut raw, &mut byte),
    )
    .await
    .expect("closed at once");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let _ = stop.send(());
    let _ = task.await;

    let (mine, _, _) = served(HEARD_TIMING);
    let wrong = listen(
        Config {
            server_uid: uid + 1,
            ..mine.config()
        },
        HEARD_TIMING,
    );
    let ended = tokio::time::timeout(Duration::from_secs(10), wrong.ended())
        .await
        .unwrap();
    assert_eq!(ended, Ended::Fault(Fault::WrongServer));
    assert_eq!(wrong.since(), None);
}

/// S2 (fails first without the replacement: both calls lived): a second call while one lives
/// replaces the first, whose client ends for good (`Replaced`) and cannot tell; the second goes
/// on hearing.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_stream_replaces_the_first() {
    let (server, table, _) = served(HEARD_TIMING);
    let first = listen(server.config(), HEARD_TIMING);
    until("first opened", || first.since().is_some()).await;
    let second = listen(server.config(), HEARD_TIMING);
    until("second opened", || second.since().is_some()).await;
    let ended = tokio::time::timeout(Duration::from_secs(10), first.ended())
        .await
        .expect("the first ends");
    assert_eq!(ended, Ended::Replaced);
    assert_eq!(first.since(), None);
    let node = Uuid::new_v4();
    let at = Instant::now();
    table.touch(node, at);
    until("the second hears", || second.last_heard(node) == Some(at)).await;
    assert_eq!(first.last_heard(node), None);
}

/// S3 (fails first without the bound on a message's time: the call was never cut): a reader that
/// does not read is cut once the transport took what its windows hold and a message waited
/// longer than its time; what it holds is bounded by its windows, never the whole stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_does_not_read_is_cut() {
    let timing = Timing {
        take_within: Duration::from_millis(300),
        ..HEARD_TIMING
    };
    let mut server = HeardOverSocket::new(
        Arc::new(Many(1000, Instant::now())),
        SchedulerStatusHandle::default(),
        timing,
    );
    server.start();
    let (call, _up) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut down = call.unwrap();
    // It reads nothing for a while: about 30 KiB a batch, 50 batches a second.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut read = 0;
    let end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match down.message().await {
                Ok(Some(_)) => read += 1,
                Ok(None) => return Ok(()),
                Err(s) => return Err(s),
            }
        }
    })
    .await
    .expect("the call ended");
    assert!(end.is_ok(), "{end:?}");
    // At most what its windows held, the transport's buffers and the message waiting: far from
    // the 150 batches of 3 s.
    assert!(read < 20, "{read}");
}

/// A server of a call that sends what a test says: `opening`, the batches of `script`, `opened`,
/// then a batch from each value `later` gives, and holds the call; the calls it had.
#[derive(Clone)]
struct Scripted {
    script: Vec<v1::Hears>,
    later: Arc<dyn Fn() -> Option<v1::Hears> + Send + Sync>,
    every: Duration,
    calls: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl v1::heard_server::Heard for Scripted {
    type ListenStream = ReceiverStream<Result<v1::Hears, Status>>;

    async fn listen(
        &self,
        _: Request<Streaming<v1::Says>>,
    ) -> Result<Response<Self::ListenStream>, Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(64);
        let marker = |m| Ok(v1::Hears { message: Some(m) });
        use v1::hears::Message;
        let mut messages = vec![marker(Message::Opening(v1::Unit {}))];
        messages.extend(self.script.iter().cloned().map(Ok));
        messages.extend([marker(Message::Opened(v1::Unit {}))]);
        let (later, every) = (self.later.clone(), self.every);
        tokio::spawn(async move {
            for m in messages {
                if tx.send(m).await.is_err() {
                    return;
                }
            }
            loop {
                tokio::time::sleep(every).await;
                if let Some(m) = later()
                    && tx.send(Ok(m)).await.is_err()
                {
                    return;
                }
                if tx.is_closed() {
                    return;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// Serves `scripted` on a socket of the test's own user: its config, and the server's task.
async fn serve_scripted(
    scripted: Scripted,
) -> (Config, tempfile::TempDir, tokio::task::JoinHandle<()>) {
    let (uid, gid) = me();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("heard");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(
        &dir,
        std::os::unix::fs::PermissionsExt::from_mode(crate::server::DIRECTORY_MODE),
    )
    .unwrap();
    let socket = Socket::bind_named(&dir, super::SOCKET_NAME, gid, uid).unwrap();
    let incoming = socket.admit(|s| Ok((s, ())));
    let task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(v1::heard_server::HeardServer::new(scripted))
            .serve_with_incoming(ReceiverStream::new(incoming))
            .await;
    });
    let config = Config {
        path: dir.join(super::SOCKET_NAME),
        server_uid: uid,
    };
    (config, root, task)
}

/// A batch of `nodes`, sent at `sent`.
fn batch(sent: Instant, nodes: &[(Uuid, Instant)]) -> v1::Hears {
    v1::Hears {
        message: Some(v1::hears::Message::Nodes(v1::Nodes {
            sent: stamp(sent),
            nodes: nodes
                .iter()
                .map(|(id, at)| v1::Node {
                    id: id.as_bytes().to_vec(),
                    heard: stamp(*at),
                })
                .collect(),
        })),
    }
}

/// S4 (fails first without the check of a batch's time: the client went on with it): a batch
/// sent more than 100 ms ahead of the reader's clock ends the call on the reader's side: it
/// cannot tell, and calls again. So does a node heard that far ahead (round 1; fails first
/// without the check of each node's time: the client kept it), at the opening or in a batch.
#[tokio::test(flavor = "multi_thread")]
async fn a_stamp_from_the_future_ends_the_stream() {
    let node = Uuid::new_v4();
    let calls = Arc::new(AtomicUsize::new(0));
    let scripted = Scripted {
        script: vec![batch(Instant::now(), &[(node, Instant::now())])],
        later: Arc::new(move || Some(batch(Instant::now() + Duration::from_secs(1), &[]))),
        every: Duration::from_millis(300),
        calls: calls.clone(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let l = listen(config, HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    assert!(l.last_heard(node).is_some());
    until("ended by the reader", || l.since().is_none()).await;
    assert_eq!(l.last_heard(node), None, "it cannot tell");
    until("called again", || calls.load(Ordering::SeqCst) >= 2).await;
    task.abort();
    // A node heard 1 s ahead in a batch: the call ends before it is merged.
    let later = Uuid::new_v4();
    let calls = Arc::new(AtomicUsize::new(0));
    let scripted = Scripted {
        script: vec![batch(Instant::now(), &[(node, Instant::now())])],
        later: Arc::new(move || {
            let now = Instant::now();
            Some(batch(now, &[(later, now + Duration::from_secs(1))]))
        }),
        every: Duration::from_millis(300),
        calls: calls.clone(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let l = listen(config, HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    until("ended by the reader", || l.since().is_none()).await;
    until("called again", || calls.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(l.last_heard(later), None, "never merged");
    task.abort();
    // A node heard 1 s ahead in the opening: it never opens.
    let calls = Arc::new(AtomicUsize::new(0));
    let ahead = Instant::now() + Duration::from_secs(1);
    let scripted = Scripted {
        script: vec![batch(Instant::now(), &[(node, ahead)])],
        later: Arc::new(|| Some(batch(Instant::now(), &[]))),
        every: Duration::from_millis(100),
        calls: calls.clone(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let l = listen(config, HEARD_TIMING);
    until("called again", || calls.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(l.since(), None, "never opened");
    task.abort();
}

/// #144 S2-8a round 1 (fails first without the bound: the client took the whole table): an
/// opening of more than `MAX_TABLE` nodes ends the call; it never opens.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_over_its_bound_ends_the_stream() {
    let calls = Arc::new(AtomicUsize::new(0));
    let now = Instant::now();
    let batches = (MAX_TABLE + 1).div_ceil(torngat_proto::heard::MAX_NODES);
    let script = (0..batches)
        .map(|_| {
            let nodes: Vec<_> = (0..torngat_proto::heard::MAX_NODES)
                .map(|_| (Uuid::new_v4(), now))
                .collect();
            batch(now, &nodes)
        })
        .collect();
    let scripted = Scripted {
        script,
        later: Arc::new(|| Some(batch(Instant::now(), &[]))),
        every: Duration::from_millis(100),
        calls: calls.clone(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let l = listen(config, HEARD_TIMING);
    until("called again", || calls.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(l.since(), None, "never opened");
    task.abort();
}

/// #144 S2-8a round 1 (fails first while only the reader broke a stale call: a program not run
/// for a while answered from its old table): once the last message taken is older than
/// `stale_after`, it cannot tell, before its reader runs; when it runs, the call breaks and the
/// next opening is later.
#[tokio::test(flavor = "current_thread")]
async fn a_client_not_run_for_a_while_cannot_tell() {
    let node = Uuid::new_v4();
    // The node in each batch after the opening: a call opened again hears it again.
    let scripted = Scripted {
        script: vec![],
        later: Arc::new(move || {
            let now = Instant::now();
            Some(batch(now, &[(node, now)]))
        }),
        every: Duration::from_millis(50),
        calls: Arc::default(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let timing = Timing {
        stale_after: Duration::from_millis(300),
        ..HEARD_TIMING
    };
    let l = listen(config, timing);
    until("heard", || l.last_heard(node).is_some()).await;
    let first = l.since().unwrap();
    // The runtime's one thread is held: no task of it runs, the reader's neither.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(l.since(), None, "stale");
    assert_eq!(l.last_heard(node), None, "stale");
    until("opened again", || l.since().is_some()).await;
    assert!(l.since().unwrap() > first, "later");
    task.abort();
}

/// #144 S2-8a round 1 (fails first without a watch on the client's task: `ended` never
/// completed): a client whose task panics ends for good and cannot tell.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_panics_ends() {
    let (server, _, _) = served(HEARD_TIMING);
    let l = Listener::start_with_clock(
        server.config(),
        SchedulerStatusHandle::default(),
        HEARD_TIMING,
        Arc::new(|| panic!("a clock that fails")),
    );
    let ended = tokio::time::timeout(Duration::from_secs(10), l.ended())
        .await
        .expect("ended");
    assert_eq!(ended, Ended::Fault(Fault::Panicked));
    assert_eq!(l.since(), None);
}

/// E27 (fails first without the reader's bound on silence: the client kept its table): a call
/// that says nothing for 2 s while it lives is a broken one: the reader cannot tell, and no node
/// was heard.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_stream_cannot_tell() {
    let node = Uuid::new_v4();
    let scripted = Scripted {
        script: vec![batch(Instant::now(), &[(node, Instant::now())])],
        later: Arc::new(|| None),
        every: Duration::from_millis(100),
        calls: Arc::default(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let l = listen(config, HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    let opened = Instant::now();
    assert!(l.last_heard(node).is_some());
    until("stale", || l.since().is_none()).await;
    assert!(
        opened.elapsed() >= Duration::from_millis(1900),
        "{:?}",
        opened.elapsed()
    );
    assert_eq!(l.last_heard(node), None);
    // A batch sent long ago is stale too, when it is read.
    task.abort();
    let scripted = Scripted {
        script: vec![],
        later: Arc::new(|| Some(batch(Instant::now() - Duration::from_secs(3), &[]))),
        every: Duration::from_millis(100),
        calls: Arc::default(),
    };
    let (config, _root, task) = serve_scripted(scripted).await;
    let old = listen(config, HEARD_TIMING);
    until("opened", || old.since().is_some()).await;
    until("an old batch ends it", || old.since().is_none()).await;
    task.abort();
}

/// S5 (fails first when a call that opened again kept its first opening): nodes heard, then the
/// call ends (the serving program stopped), then a new one: between the two nothing was heard and
/// it cannot tell; after, its opening is later than before, and only the new table counts.
#[tokio::test(flavor = "multi_thread")]
async fn the_opening_is_later_after_every_gap() {
    let (mut server, table, _) = served(HEARD_TIMING);
    let node = Uuid::new_v4();
    let at = Instant::now();
    table.touch(node, at);
    let l = listen(server.config(), HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    let first = l.since().unwrap();
    assert_eq!(l.last_heard(node), Some(at));
    server.stop().await;
    until("the gap", || l.since().is_none()).await;
    assert_eq!(l.last_heard(node), None);
    // The serving program started again: a new table, the node not heard in it yet.
    let fresh = Arc::new(Heartbeats::default());
    server.set_table(fresh.clone());
    server.start();
    until("opened again", || l.since().is_some()).await;
    assert!(l.since().unwrap() > first);
    assert_eq!(l.last_heard(node), None);
    let again = Instant::now();
    fresh.touch(node, again);
    until("heard again", || l.last_heard(node) == Some(again)).await;
}

/// #144 S2-8b (S6-N3, S8-N3; fails first without the server's look at the table's `since`: the
/// client opened, and kept its opening through the gap): while the serving program may miss
/// heartbeats no call opens, and one that is open ends, so that the client cannot tell; once it
/// listens again, the opening is later than the gap. A gap that begins and ends between two
/// batches is seen too, by the table's later time.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_that_missed_heartbeats_opens_the_stream_again() {
    let (server, table, _) = served(HEARD_TIMING);
    let node = Uuid::new_v4();
    let at = Instant::now();
    table.touch(node, at);
    table.listens(None);
    let l = listen(server.config(), HEARD_TIMING);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(l.since(), None, "opened while heartbeats may be missed");
    let mut last = Instant::now();
    table.listens(Some(last));
    until("opened", || l.since().is_some()).await;
    assert!(l.since().unwrap() > last);
    assert_eq!(l.last_heard(node), Some(at));

    // A gap while the call is open.
    table.listens(None);
    until("the gap", || l.since().is_none()).await;
    assert_eq!(l.last_heard(node), None);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(l.since(), None, "opened again in the gap");
    last = Instant::now();
    table.listens(Some(last));
    until("opened again", || l.since().is_some()).await;
    assert!(l.since().unwrap() > last);

    // One between two batches.
    last = Instant::now();
    table.listens(Some(last));
    until("opened once more", || l.since().is_some_and(|s| s > last)).await;
    until("heard", || l.last_heard(node) == Some(at)).await;
}

/// #144 S2-8b (fails first without the look before `opened`): a gap while the table is sent at
/// the opening ends the call before it opens.
#[tokio::test(flavor = "multi_thread")]
async fn a_gap_during_the_opening_opens_nothing() {
    /// Has a gap at each whole reading: it has listened since then only.
    #[derive(Debug)]
    struct Breaks(Mutex<Instant>);
    impl Table for Breaks {
        fn heard_after(&self, _: u64) -> (Vec<(Uuid, Instant)>, u64) {
            *self.0.lock().unwrap() = Instant::now();
            (Vec::new(), 0)
        }
        fn since(&self) -> Option<Instant> {
            Some(*self.0.lock().unwrap())
        }
    }
    let mut server = HeardOverSocket::new(
        Arc::new(Breaks(Mutex::new(Instant::now()))),
        SchedulerStatusHandle::default(),
        HEARD_TIMING,
    );
    server.start();
    let (call, _up) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut down = call.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match down.message().await {
                Ok(Some(m)) => {
                    let opened = matches!(m.message, Some(v1::hears::Message::Opened(_)));
                    assert!(!opened, "opened over the gap");
                }
                Ok(None) => panic!("ended without a status"),
                Err(s) => return s,
            }
        }
    })
    .await
    .expect("the call ended");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
}

/// S7 (fails first without the serving side's checks: each was shown): the scheduler's state is
/// shown as it comes; a reason of 200 characters, one in upper case, a time a day ahead, are
/// dropped and what is shown does not change; the end of the call shows nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_that_fails_its_checks_is_not_shown() {
    let (server, _, shown) = served(HEARD_TIMING);
    let (call, up) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut down = call.unwrap();
    let reading = tokio::spawn(async move { while let Ok(Some(_)) = down.message().await {} });
    let now_ms = time::OffsetDateTime::now_utc().unix_timestamp() * 1000;
    up.send(paused("waiting_for_nodes", now_ms)).await.unwrap();
    until("shown", || shown.get().is_some()).await;
    let good = shown.get().unwrap();
    assert_eq!(good.state, SchedulerRunState::Paused);
    assert_eq!(good.reason.as_deref(), Some("waiting_for_nodes"));
    for bad in [
        paused(&"a".repeat(200), now_ms),
        paused("Store_Unanswered", now_ms),
        paused("store_unanswered", now_ms + 86_400_000),
        paused("", now_ms),
    ] {
        up.send(bad).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(shown.get(), Some(good), "unchanged");
    // A good one after them, to know they were read.
    up.send(paused("store_unanswered", now_ms)).await.unwrap();
    until("the last shown", || {
        shown.get().and_then(|s| s.reason) == Some("store_unanswered".into())
    })
    .await;
    up.send(said(v1::state::State::Placing(v1::Unit {})))
        .await
        .unwrap();
    until("placing", || {
        shown.get().map(|s| s.state) == Some(SchedulerRunState::Placing)
    })
    .await;
    drop(up);
    until("nothing once the call ended", || shown.get().is_none()).await;
    reading.abort();
}

/// S7's checks one by one, at a fixed clock.
#[test]
fn a_state_is_checked_as_input_from_another_program() {
    use v1::state::State;
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let ms = now.unix_timestamp() * 1000;
    let state = |s| v1::State { state: Some(s) };
    let pause = |reason: &str, since_unix_ms| {
        state(State::Paused(v1::Paused {
            reason: reason.into(),
            since_unix_ms,
        }))
    };
    assert_eq!(checked(state(State::None(v1::Unit {})), now), Ok(None));
    assert_eq!(
        checked(state(State::Placing(v1::Unit {})), now),
        Ok(Some(SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None
        }))
    );
    assert_eq!(
        checked(pause("a_1", ms + 5000), now),
        Ok(Some(SchedulerStatus {
            state: SchedulerRunState::Paused,
            reason: Some("a_1".into()),
            since: Some(now + Duration::from_secs(5))
        }))
    );
    assert_eq!(checked(pause(&"a".repeat(64), ms), now).map(|_| ()), Ok(()));
    for (reason, since) in [
        (&*"a".repeat(65), ms),
        ("A", ms),
        ("a-b", ms),
        ("a b", ms),
        ("", ms),
        ("é", ms),
    ] {
        assert_eq!(
            checked(pause(reason, since), now),
            Err(super::Unchecked::Reason),
            "{reason}"
        );
    }
    assert_eq!(
        checked(pause("a", ms + 5001), now),
        Err(super::Unchecked::Since)
    );
    assert_eq!(
        checked(pause("a", i64::MAX), now),
        Err(super::Unchecked::Since)
    );
    // Round 1: before the Unix epoch (a negative year may not be written in RFC 3339).
    for before in [-1, i64::MIN, -62_200_000_000_000] {
        assert_eq!(
            checked(pause("a", before), now),
            Err(super::Unchecked::Since),
            "{before}"
        );
    }
    assert_eq!(checked(pause("a", 0), now).map(|_| ()), Ok(()));
    assert_eq!(
        checked(v1::State { state: None }, now),
        Err(super::Unchecked::Unset)
    );
}

/// S9 (fails first without the gate: the call was served): a call of another protocol number or
/// another release, or naming none, is refused before its body (`FAILED_PRECONDITION`), and a
/// client refused so ends for good.
#[tokio::test(flavor = "multi_thread")]
async fn another_liveness_protocol_is_a_fault() {
    let (server, _, _) = served(HEARD_TIMING);
    // On one connection: a new one per call could find the socket's two places still held.
    let channel = connection(&server.config(), 64 << 10).await;
    for (protocol, release) in [("2", RELEASE), ("1", "1999.1.0"), ("", RELEASE), ("1", "")] {
        let (call, _up) = raw_on(channel.clone(), protocol, release).await;
        let status = call.expect_err("refused");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
        assert!(status.message().contains("protocol 1"), "{status:?}");
    }
    let table: Arc<dyn Table> = Arc::new(Heartbeats::default());
    let mut other = HeardOverSocket::new(table, SchedulerStatusHandle::default(), HEARD_TIMING);
    // A server of another release, as the client sees one: the client names its own.
    let (uid, gid) = me();
    let config = other.config();
    let dir = config.path.parent().unwrap().to_owned();
    let socket = Socket::bind_named(&dir, super::SOCKET_NAME, gid, uid).unwrap();
    let server = Server::new(
        Arc::new(Heartbeats::default()),
        SchedulerStatusHandle::default(),
    )
    .with_release("1999.1.0");
    let task = tokio::spawn(server.serve(socket, std::future::pending()));
    let l = listen(config, HEARD_TIMING);
    let ended = tokio::time::timeout(Duration::from_secs(10), l.ended())
        .await
        .unwrap();
    assert!(
        matches!(&ended, Ended::Fault(Fault::Version(t)) if t.contains("1999.1.0")),
        "{ended:?}"
    );
    assert_eq!(l.since(), None);
    task.abort();
    other.stop().await;
}

/// H23 (fails first without the bound: every state was taken): a taken-over scheduling program
/// that floods states has its call ended at more than 20 a second (`RESOURCE_EXHAUSTED`), and
/// nothing is shown after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_states_ends_the_stream() {
    let (server, _, shown) = served(HEARD_TIMING);
    let (call, up) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut down = call.unwrap();
    for _ in 0..30 {
        if up
            .send(said(v1::state::State::Placing(v1::Unit {})))
            .await
            .is_err()
        {
            break;
        }
    }
    let end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match down.message().await {
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(s) => return Some(s),
            }
        }
    })
    .await
    .expect("ended");
    let status = end.expect("with a status");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    until("nothing shown", || shown.get().is_none()).await;
}

/// #144 S2-8a round 1 (fails first while a new call kept the replaced call's state: it was shown
/// for the new one): a new call shows nothing until it says a state.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_call_shows_nothing_of_the_call_it_replaced() {
    let (server, _, shown) = served(HEARD_TIMING);
    let (call, up) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut down = call.unwrap();
    let reading = tokio::spawn(async move { while let Ok(Some(_)) = down.message().await {} });
    up.send(said(v1::state::State::Placing(v1::Unit {})))
        .await
        .unwrap();
    until("shown", || shown.get().is_some()).await;
    // A second call, which says nothing.
    let (second, _up2) = raw(&server.config(), "1", RELEASE, 64 << 10).await;
    let mut second = second.unwrap();
    second.message().await.unwrap().unwrap();
    assert_eq!(shown.get(), None, "the replaced call's state is not shown");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(shown.get(), None, "nor later");
    reading.abort();
    drop(up);
}

/// The client sends its scheduler's state after `opened` and at each change, and the serving
/// side shows it; a scheduler that does not lead shows nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduler_s_state_crosses_the_stream() {
    let (server, _, shown) = served(HEARD_TIMING);
    let state = SchedulerStatusHandle::default();
    let placing = SchedulerStatus {
        state: SchedulerRunState::Placing,
        reason: None,
        since: None,
    };
    state.set(Some(placing.clone()));
    let l = Listener::start_with_clock(
        server.config(),
        state.clone(),
        HEARD_TIMING,
        Arc::new(Instant::now),
    );
    until("placing shown", || shown.get() == Some(placing.clone())).await;
    let since = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let waiting = SchedulerStatus {
        state: SchedulerRunState::Paused,
        reason: Some("waiting_for_nodes".into()),
        since: Some(since),
    };
    state.set(Some(waiting.clone()));
    until("paused shown", || shown.get() == Some(waiting.clone())).await;
    state.set(None);
    until("none", || shown.get().is_none()).await;
    drop(l);
}

/// S8-N5 (#144 S2-8c, fails first without the bound: each call read it at once): the whole table
/// is read at most once each `open_every`, for however many calls. Calls that wait for their
/// table are each given it in turn; of a flood of calls, each in place of the one before, the
/// replaced ones read nothing, and the last is given the table.
#[tokio::test(flavor = "multi_thread")]
async fn the_whole_table_is_read_at_a_bounded_rate() {
    /// Counts its whole readings.
    #[derive(Debug)]
    struct Reads(std::sync::atomic::AtomicU32, Instant);
    impl Table for Reads {
        fn heard_after(&self, mark: u64) -> (Vec<(Uuid, Instant)>, u64) {
            if mark == 0 {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            (Vec::new(), 1)
        }
        fn since(&self) -> Option<Instant> {
            Some(self.1)
        }
    }
    async fn opened(down: &mut Streaming<v1::Hears>) {
        while let Ok(Some(m)) = down.message().await {
            if matches!(m.message, Some(v1::hears::Message::Opened(_))) {
                return;
            }
        }
        panic!("ended before it opened");
    }
    let every = Duration::from_millis(200);
    let timing = Timing {
        open_every: every,
        ..HEARD_TIMING
    };
    let table = Arc::new(Reads(0.into(), Instant::now()));
    let reads = || table.0.load(std::sync::atomic::Ordering::SeqCst);
    let mut server = HeardOverSocket::new(table.clone(), SchedulerStatusHandle::default(), timing);
    server.start();
    let channel = connection(&server.config(), 64 << 10).await;
    let begun = Instant::now();
    for _ in 0..5 {
        let (call, _up) = raw_on(channel.clone(), "1", RELEASE).await;
        opened(&mut call.unwrap()).await;
    }
    assert!(begun.elapsed() >= every * 4, "{:?}", begun.elapsed());
    assert_eq!(reads(), 5);

    let begun = Instant::now();
    let mut last = None;
    for _ in 0..100 {
        let (call, up) = raw_on(channel.clone(), "1", RELEASE).await;
        last = Some((call.unwrap(), up));
    }
    let (mut last, _up) = last.unwrap();
    opened(&mut last).await;
    let most = begun.elapsed().as_millis() / every.as_millis() + 1;
    assert!(u128::from(reads() - 5) <= most, "{} of {most}", reads() - 5);
}

/// #144 S2-8c (review round 1): each opening is logged with its count, so that a stream that opens
/// again and again, which delays placements and `offline` each time, shows in the log.
#[tokio::test]
async fn each_opening_is_logged_with_its_count() {
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Logged {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logged = Logged::default();
    let writer = logged.clone();
    // This test's runtime runs on this thread alone, its client included.
    let _second = crate::tests::second_subscriber();
    let _on = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    // Another test's opening, on a thread without a subscriber, reaches the log line first.
    let elsewhere = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        runtime.unwrap().block_on(async {
            let (server, _table, _) = served(HEARD_TIMING);
            let l = listen(server.config(), HEARD_TIMING);
            until("opened", || l.since().is_some()).await;
        });
    };
    std::thread::spawn(elsewhere).join().unwrap();
    let (server, table, _) = served(HEARD_TIMING);
    let l = listen(server.config(), HEARD_TIMING);
    for n in 1..=3 {
        until("opened", || l.since().is_some()).await;
        let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = text
            .lines()
            .filter(|l| l.contains("the liveness stream opened"))
            .collect();
        assert_eq!(lines.len(), n, "{text}");
        assert!(lines[n - 1].contains(&format!("openings={n} ")), "{text}");
        table.listens(None);
        until("a gap", || l.since().is_none()).await;
        table.listens(Some(Instant::now()));
    }
}

/// #144 S2-8c (spec-144-s2-8 section 17): what the server knows of its calls tells a scheduling
/// program that is away (no call open, the last one's end) from one that calls and is not given the
/// table (`withheld`, from the first call ended for it, through the calls that follow, until one
/// opens), and from one that has it.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_tells_a_program_that_is_away_from_one_without_its_table() {
    // Its calls are short: each counts as one that stayed.
    let timing = Timing {
        away_after: Duration::ZERO,
        ..HEARD_TIMING
    };
    let (server, table, _) = served(timing);
    let calls = server.calls();
    let now = || calls.borrow().clone();
    assert!(!now().open && now().last.is_none() && now().withheld.is_none());
    let l = listen(server.config(), HEARD_TIMING);
    until("opened", || l.since().is_some()).await;
    until("open", || now().open && now().withheld.is_none()).await;

    // A gap: it calls again and again.
    let gap = Instant::now();
    table.listens(None);
    until("withheld", || now().withheld.is_some()).await;
    let (withheld, last) = (now().withheld, now().last);
    assert!(withheld.unwrap() > gap);
    until("it calls again", || now().last > last).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(now().withheld, withheld, "one gap");
    table.listens(Some(Instant::now()));
    until("opened again", || l.since().is_some()).await;
    until("given", || now().open && now().withheld.is_none()).await;

    // Away.
    let end = Instant::now();
    drop(l);
    until("away", || !now().open).await;
    assert!(now().last.unwrap() >= end && now().withheld.is_none());
    let last = now().last;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(now().last, last);
    // A program of another release calls, and is refused before it is one: still away.
    let (call, _up) = raw(&server.config(), "1", "1999.1.0", 64 << 10).await;
    assert!(call.is_err());
    assert_eq!(now().last, last);
}

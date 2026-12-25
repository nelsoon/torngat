//! The control endpoint's limits (#158): a call is bounded in time, and a node's writing calls in
//! flight are limited per node (not per connection, so a heartbeat never waits behind them). Run
//! on the endpoint's own server (`control_server`), with a service whose reports take their
//! node's place as the handlers do, and wait until the test lets them go.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio_stream::Stream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status};
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::control_server::{Control, ControlServer};
use torngat_proto::v1::*;

use super::{
    CONTROL_CONNECTION_WINDOW, CONTROL_LIMITS, CONTROL_STREAM_WINDOW, ControlLimits, control_server,
};
use crate::links::CONSOLE_CHUNK;
use crate::write_budget::{WRITES_IN_FLIGHT, WriteSlots};

type Down<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// A report waits for a permit of `release`; a streaming call is answered at once and then says
/// nothing.
#[derive(Clone)]
struct Service {
    started: Arc<AtomicUsize>,
    release: Arc<Semaphore>,
    slots: Arc<WriteSlots>,
    /// What the node sends on its consoles, kept and not read.
    consoles: Arc<std::sync::Mutex<Vec<tonic::Streaming<ConsoleUp>>>>,
}

fn pending<T: Send + 'static>() -> Down<T> {
    Box::pin(futures::stream::pending())
}

fn no<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented("not in this test"))
}

#[tonic::async_trait]
impl Control for Service {
    async fn register(
        &self,
        _: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        no()
    }

    async fn heartbeat(
        &self,
        _: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        Ok(Response::new(HeartbeatResponse { interval_ms: 0 }))
    }

    type SyncStream = Down<SyncDown>;

    async fn sync(
        &self,
        _: Request<tonic::Streaming<SyncUp>>,
    ) -> Result<Response<Self::SyncStream>, Status> {
        Ok(Response::new(pending()))
    }

    async fn report_instance(
        &self,
        r: Request<InstanceReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        // The node of the call: its `name` says which.
        let node = r.get_ref().name.parse().unwrap_or_default();
        let _slot = self.slots.take(uuid::Uuid::from_u128(node)).await;
        self.started.fetch_add(1, Ordering::SeqCst);
        let permit = self
            .release
            .acquire()
            .await
            .map_err(|_| Status::aborted("closed"))?;
        permit.forget();
        Ok(Response::new(ReportResponse {}))
    }

    async fn get_volume_key(
        &self,
        _: Request<VolumeKeyRequest>,
    ) -> Result<Response<VolumeKeyResponse>, Status> {
        no()
    }

    async fn report_pool(
        &self,
        _: Request<PoolReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        no()
    }

    async fn report_volume(
        &self,
        _: Request<VolumeReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        no()
    }

    async fn report_image(
        &self,
        _: Request<ImageReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        no()
    }

    type ReadUploadStream = Down<UploadChunk>;

    async fn read_upload(
        &self,
        _: Request<ReadUploadRequest>,
    ) -> Result<Response<Self::ReadUploadStream>, Status> {
        no()
    }

    type RequestsStream = Down<NodeRequest>;
    type ConsoleStream = Down<ConsoleDown>;

    async fn requests(
        &self,
        _: Request<tonic::Streaming<NodeAnswer>>,
    ) -> Result<Response<Self::RequestsStream>, Status> {
        Ok(Response::new(pending()))
    }

    async fn console(
        &self,
        r: Request<tonic::Streaming<ConsoleUp>>,
    ) -> Result<Response<Self::ConsoleStream>, Status> {
        self.consoles.lock().unwrap().push(r.into_inner());
        Ok(Response::new(pending()))
    }

    async fn get_guest_config(
        &self,
        _: Request<GuestConfigRequest>,
    ) -> Result<Response<GuestConfig>, Status> {
        no()
    }

    async fn get_host_target(
        &self,
        _: Request<HostTargetRequest>,
    ) -> Result<Response<HostTarget>, Status> {
        no()
    }

    async fn renew_certificate(
        &self,
        _: Request<RenewCertificateRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        no()
    }

    async fn issue_member_certificates(
        &self,
        _: Request<MemberCertificatesRequest>,
    ) -> Result<Response<MemberCertificates>, Status> {
        no()
    }
}

/// The endpoint's server with `limits`, and one connection to it.
async fn connect(limits: ControlLimits) -> (Service, ControlClient<Channel>) {
    let svc = Service {
        started: Arc::default(),
        release: Arc::new(Semaphore::new(0)),
        slots: Arc::default(),
        consoles: Arc::default(),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(
        control_server(limits)
            .add_service(ControlServer::new(svc.clone()))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l)),
    );
    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    (svc, ControlClient::new(channel))
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

type Held = tokio::task::JoinHandle<Result<Response<ReportResponse>, Status>>;

/// `n` reports of the node `node`.
fn reports(c: &ControlClient<Channel>, node: u32, n: usize) -> Vec<Held> {
    (0..n)
        .map(|_| {
            let mut c = c.clone();
            tokio::spawn(async move {
                let r = InstanceReport {
                    name: node.to_string(),
                    ..Default::default()
                };
                c.report_instance(r).await
            })
        })
        .collect()
}

async fn heartbeat(c: &ControlClient<Channel>) -> Result<(), Status> {
    heartbeat_within(c, Duration::from_secs(2)).await
}

async fn heartbeat_within(c: &ControlClient<Channel>, within: Duration) -> Result<(), Status> {
    let mut c = c.clone();
    tokio::time::timeout(within, c.heartbeat(HeartbeatRequest::default()))
        .await
        .map_err(|_| {
            Status::deadline_exceeded(format!("the heartbeat was not answered in {within:?}"))
        })?
        .map(|_| ())
}

/// A node's 16 console sessions, each with 2 MiB to send, of which nothing is read yet; what
/// holds them open.
async fn unread_consoles(c: &ControlClient<Channel>) -> Vec<tonic::Streaming<ConsoleDown>> {
    let mut open = Vec::new();
    for session in 0..16 {
        let piece = move |_| ConsoleUp {
            session,
            data: vec![b'x'; CONSOLE_CHUNK],
        };
        let guest = futures::stream::iter((0..(2 << 20) / CONSOLE_CHUNK).map(piece));
        let up = futures::StreamExt::chain(guest, futures::stream::pending());
        open.push(c.clone().console(up).await.unwrap().into_inner());
    }
    // Until they sent all they may.
    tokio::time::sleep(Duration::from_millis(500)).await;
    open
}

/// Consoles whose clients do not read never hold back the node's heartbeats (#571): what they may
/// send unread is less than the connection takes.
#[tokio::test]
async fn consoles_that_nobody_reads_do_not_hold_back_a_heartbeat() {
    let (svc, c) = connect(CONTROL_LIMITS).await;
    let _open = unread_consoles(&c).await;
    assert_eq!(svc.consoles.lock().unwrap().len(), 16);
    heartbeat_within(&c, Duration::from_secs(5)).await.unwrap();
}

/// Nor do clients that read a little at a time, so that their sessions are never ended.
#[tokio::test]
async fn consoles_that_are_read_slowly_do_not_hold_back_a_heartbeat() {
    let (svc, c) = connect(CONTROL_LIMITS).await;
    let _open = unread_consoles(&c).await;
    let mut consoles = std::mem::take(&mut *svc.consoles.lock().unwrap());
    assert_eq!(consoles.len(), 16);
    let slow = tokio::spawn(async move {
        loop {
            for up in &mut consoles {
                up.message().await.unwrap().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    for _ in 0..5 {
        heartbeat_within(&c, Duration::from_secs(5)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(!slow.is_finished());
    slow.abort();
}

#[test]
fn the_limits_are_those_of_the_issue() {
    assert_eq!(CONTROL_LIMITS.timeout, Duration::from_secs(30));
    assert_eq!(WRITES_IN_FLIGHT, 16);
}

/// The one risk of a limit on the transport: a node's heartbeat must not wait behind its slow
/// reports until the node looks dead. 16 writes are held, 10 more queue behind them, and the
/// node's `Sync` and `Requests` streams are open, all on one connection.
#[tokio::test]
async fn a_heartbeat_is_answered_while_16_reports_wait() {
    let (svc, c) = connect(CONTROL_LIMITS).await;
    let held = reports(&c, 1, 26);
    until("16 reports are held", || {
        svc.started.load(Ordering::SeqCst) == 16
    })
    .await;
    let (mut s, mut r) = (c.clone(), c.clone());
    let sync = s.sync(futures::stream::pending::<SyncUp>()).await.unwrap();
    let requests = r
        .requests(futures::stream::pending::<NodeAnswer>())
        .await
        .unwrap();
    heartbeat(&c).await.unwrap();
    assert_eq!(svc.started.load(Ordering::SeqCst), 16, "10 are queued");
    svc.release.add_permits(26);
    for h in held {
        h.await.unwrap().unwrap();
    }
    drop((sync, requests));
}

#[tokio::test]
async fn a_17th_writing_call_waits_and_a_second_node_is_not_slowed() {
    let (svc, c) = connect(CONTROL_LIMITS).await;
    let calls = reports(&c, 1, 20);
    until("16 reports are held", || {
        svc.started.load(Ordering::SeqCst) == 16
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(svc.started.load(Ordering::SeqCst), 16, "the others wait");
    assert!(calls.iter().all(|h| !h.is_finished()), "none is refused");
    // Another node has its own places, on the same connection.
    let other = reports(&c, 2, 1);
    until("the other node's report is held", || {
        svc.started.load(Ordering::SeqCst) == 17
    })
    .await;
    svc.release.add_permits(21);
    for h in calls.into_iter().chain(other) {
        h.await.unwrap().unwrap();
    }
    assert_eq!(svc.started.load(Ordering::SeqCst), 21);
}

/// `Sync`, `Requests` and `Console` of a node last as long as its session: once their answer
/// starts they hold no place of the limit.
#[tokio::test]
async fn streaming_calls_hold_no_slot_once_their_answer_starts() {
    let (svc, c) = connect(CONTROL_LIMITS).await;
    // 17 streams: more than the limit, and under the connection's 32 streams. Their responses
    // are kept, so they stay open.
    let mut open = Vec::new();
    for i in 0..17 {
        let mut c = c.clone();
        let opened = tokio::time::timeout(Duration::from_secs(5), async move {
            match i % 3 {
                0 => c
                    .sync(futures::stream::pending::<SyncUp>())
                    .await
                    .map(|r| Box::new(r.into_inner()) as Box<dyn std::any::Any + Send>),
                1 => c
                    .requests(futures::stream::pending::<NodeAnswer>())
                    .await
                    .map(|r| Box::new(r.into_inner()) as Box<dyn std::any::Any + Send>),
                _ => c
                    .console(futures::stream::pending::<ConsoleUp>())
                    .await
                    .map(|r| Box::new(r.into_inner()) as Box<dyn std::any::Any + Send>),
            }
        })
        .await;
        open.push(opened.expect("the stream is answered").unwrap());
    }
    let held = reports(&c, 1, 10);
    until("10 reports are held", || {
        svc.started.load(Ordering::SeqCst) == 10
    })
    .await;
    heartbeat(&c).await.unwrap();
    svc.release.add_permits(10);
    for h in held {
        h.await.unwrap().unwrap();
    }
    drop(open);
}

#[tokio::test]
async fn a_call_is_cut_at_the_server_timeout_but_not_its_stream() {
    let (svc, c) = connect(ControlLimits {
        timeout: Duration::from_millis(400),
    })
    .await;
    let mut late = c.clone();
    let started = tokio::time::Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        late.report_instance(InstanceReport::default()),
    )
    .await
    .expect("answered")
    .expect_err("cut");
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(err.code(), tonic::Code::Cancelled, "{err:?}");
    assert_eq!(svc.started.load(Ordering::SeqCst), 1);
    // A stream is answered in time, and goes on well past the timeout.
    let mut s = c.clone();
    let mut down = s
        .sync(futures::stream::pending::<SyncUp>())
        .await
        .unwrap()
        .into_inner();
    let waited = tokio::time::timeout(Duration::from_millis(1200), down.message()).await;
    assert!(waited.is_err(), "the stream is still open: {waited:?}");
}

/// At most 32 streams on a connection: a call beyond them is not taken until one of them ends. The
/// same limit is on the endpoint that points nodes to the leader (a source check).
#[tokio::test]
async fn a_connection_has_at_most_32_streams() {
    let (_svc, c) = connect(CONTROL_LIMITS).await;
    // One by one: each was answered, so the server's limit is known to the client.
    let mut open = Vec::new();
    for _ in 0..32 {
        let (tx, rx) = tokio::sync::mpsc::channel::<SyncUp>(1);
        let up = tokio_stream::wrappers::ReceiverStream::new(rx);
        open.push((tx, c.clone().sync(up).await.unwrap()));
    }
    let mut last = c.clone();
    let mut beyond = std::pin::pin!(last.heartbeat(HeartbeatRequest::default()));
    let early = tokio::time::timeout(Duration::from_millis(500), &mut beyond).await;
    assert!(early.is_err(), "a 33rd stream: {early:?}");
    // Both its ways end: the server has one stream less.
    open.pop();
    let taken = tokio::time::timeout(Duration::from_secs(30), beyond).await;
    taken.expect("taken once a stream ended").unwrap();
    // All of them, unread, leave half of the connection's window.
    const { assert!(32 * CONTROL_STREAM_WINDOW * 2 <= CONTROL_CONNECTION_WINDOW) };

    let src = include_str!("lib.rs");
    assert_eq!(
        src.matches("tonic::transport::Server::builder()").count(),
        2
    );
    assert_eq!(src.matches(".max_concurrent_streams(32)").count(), 2);
}

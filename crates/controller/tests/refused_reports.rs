//! The agent under the controller's write budget (#158, spec 3.6): a report refused with
//! `RESOURCE_EXHAUSTED` and `torngat-retry-after-ms` (or cut with `CANCELLED`) keeps the session,
//! is sent again after the hint with the latest state, never holds back a report that gives back,
//! and never delays a start or a stop. `RESOURCE_EXHAUSTED` without its hint, and the fifth
//! `CANCELLED` in a row, still end the session. A `Register` refused the same way waits its hint:
//! at a session's start it is sent again on the same connection, three times at most; in the
//! status loop nothing is sent before the hint is over (#158, owner's decision of 2026-12-19). The
//! refusals come from a service in front of the real one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Env, change_instance, env_with, mark_deleting, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::storage::FakeCrypt;
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_controller::ControlService;
use torngat_proto::leader::RETRY_AFTER;
use torngat_proto::v1::control_server::ControlServer;

/// The writing reports a node sends, which [`Refusing`] may refuse.
const REPORTS: [&str; 3] = ["/ReportInstance", "/ReportPool", "/ReportVolume"];

/// The real control service, whose reports ([`REPORTS`]) are answered with the rule's status while
/// its count is above zero (each refusal takes one), and timed; `Register` likewise, with a rule
/// of its own.
#[derive(Clone)]
struct Refusing {
    inner: ControlServer<ControlService>,
    rule: Arc<Mutex<(usize, tonic::Status)>>,
    /// Each report that arrived: when, and whether it was refused.
    reports: Arc<Mutex<Vec<(Instant, bool)>>>,
    register_rule: Arc<Mutex<(usize, tonic::Status)>>,
    /// Registrations let through before the rule applies.
    register_skip: Arc<Mutex<usize>>,
    /// As `register_rule`, of the registrations that carry disks (a full look's).
    disks_rule: Arc<Mutex<(usize, tonic::Status)>>,
    /// Each `Register` that arrived: when, whether it was refused, the node's address (its
    /// connection), and how many devices its status carries.
    registers: Arc<Mutex<Vec<Arrival>>>,
    /// Set, ends the node's `Sync` stream with that status in its trailers (as a controller's
    /// stream ends), whatever its controller still sends.
    cut_sync: Arc<tokio::sync::watch::Sender<Option<tonic::Status>>>,
    /// The same for the node's `Requests` stream.
    cut_requests: Arc<tokio::sync::watch::Sender<Option<tonic::Status>>>,
    /// Set once a `Sync` answer cut by `cut_sync` handed its trailers to the transport (its
    /// body dropped after them): what the connection sends after it, the node reads after them.
    /// Not when the node ended what it sends: its `Sync` request ends with its inventory, before
    /// any cut (#139).
    sync_cut_sent: Arc<tokio::sync::watch::Sender<bool>>,
}

/// A `Register` that arrived: when, whether it was refused, from which address, and the number
/// of devices in its status (`None`: its body did not read).
type Arrival = (Instant, bool, Option<std::net::SocketAddr>, Option<usize>);

/// The number of devices in the status a `Register` body carries: one gRPC message, not
/// compressed (a 5-byte header, then the message).
fn devices_in(body: &[u8]) -> Option<usize> {
    use prost::Message as _;
    let req = torngat_proto::v1::RegisterRequest::decode(body.get(5..)?).ok()?;
    let status: Value = serde_json::from_slice(&req.node_status_json).ok()?;
    Some(
        status["inventory"]["devices"]
            .as_array()
            .map_or(0, Vec::len),
    )
}

/// Sets its flag when dropped.
struct SetOnDrop(Arc<tokio::sync::watch::Sender<bool>>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// `body`, a streamed answer, ended by the status `cut` is set to: it goes in the trailers, and
/// nothing of `body` after it. `sent`, if any, is set once the answer so cut is dropped, which
/// the transport does after it queued the trailers.
fn cut_at(
    body: tonic::body::Body,
    cut: tokio::sync::watch::Receiver<Option<tonic::Status>>,
    sent: Option<Arc<tokio::sync::watch::Sender<bool>>>,
) -> tonic::body::Body {
    use http_body_util::BodyExt as _;
    let start = (Some(body), cut, sent, None::<SetOnDrop>);
    let frames = futures::stream::unfold(start, |(body, mut cut, sent, _)| async move {
        let mut body = body?;
        // `Err`: the status it is cut with (`None` if it no longer can be).
        let next = tokio::select! {
            biased;
            set = cut.wait_for(Option::is_some) => Err(set.ok().and_then(|s| s.clone())),
            frame = body.frame() => Ok(frame),
        };
        let status = match next {
            Ok(frame) => return frame.map(|f| (f, (Some(body), cut, sent, None))),
            Err(status) => status?,
        };
        let trailers = status
            .into_http::<tonic::body::Body>()
            .into_parts()
            .0
            .headers;
        let on_drop = sent.map(SetOnDrop);
        Some((
            Ok(http_body::Frame::trailers(trailers)),
            (None, cut, None, on_drop),
        ))
    });
    tonic::body::Body::new(http_body_util::StreamBody::new(frames))
}

/// The status of `rule` if its count is above zero, which it takes one from.
fn take(rule: &Mutex<(usize, tonic::Status)>) -> Option<tonic::Status> {
    let mut rule = rule.lock().unwrap();
    (rule.0 > 0).then(|| {
        rule.0 -= 1;
        rule.1.clone()
    })
}

impl tonic::server::NamedService for Refusing {
    const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
}

type Http<B> = tonic::codegen::http::Request<B>;

impl tower::Service<Http<tonic::body::Body>> for Refusing {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        tower::Service::<Http<tonic::body::Body>>::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, req: Http<tonic::body::Body>) -> Self::Future {
        if req.uri().path().ends_with("/Register") {
            let refusal = {
                let mut skip = self.register_skip.lock().unwrap();
                if *skip > 0 {
                    *skip -= 1;
                    None
                } else {
                    take(&self.register_rule)
                }
            };
            let peer =
                req.extensions()
                    .get::<tonic::transport::server::TlsConnectInfo<
                        tonic::transport::server::TcpConnectInfo,
                    >>()
                    .and_then(|i| i.get_ref().remote_addr());
            let at = Instant::now();
            let registers = self.registers.clone();
            let disks_rule = self.disks_rule.clone();
            // The body is read to see what the status carries, then handed on as it was.
            let mut inner = self.inner.clone();
            return Box::pin(async move {
                use http_body_util::BodyExt as _;
                let (parts, body) = req.into_parts();
                let body = body.collect().await.map(|b| b.to_bytes()).ok();
                let devices = body.as_deref().and_then(devices_in);
                let disks = devices.filter(|d| *d > 0);
                let refusal = refusal.or_else(|| disks.and_then(|_| take(&disks_rule)));
                registers
                    .lock()
                    .unwrap()
                    .push((at, refusal.is_some(), peer, devices));
                if let Some(s) = refusal {
                    return Ok(s.into_http());
                }
                let body =
                    tonic::body::Body::new(http_body_util::Full::new(body.unwrap_or_default()));
                tower::ServiceExt::oneshot(&mut inner, Http::from_parts(parts, body)).await
            });
        }
        let cut = if req.uri().path().ends_with("/Sync") {
            Some((&self.cut_sync, Some(self.sync_cut_sent.clone())))
        } else if req.uri().path().ends_with("/Requests") {
            Some((&self.cut_requests, None))
        } else {
            None
        };
        if let Some((cut, sent)) = cut {
            let cut = cut.subscribe();
            let answer = self.inner.call(req);
            return Box::pin(async move { Ok(answer.await?.map(|b| cut_at(b, cut, sent))) });
        }
        if REPORTS.iter().any(|r| req.uri().path().ends_with(r)) {
            let refusal = take(&self.rule);
            self.reports
                .lock()
                .unwrap()
                .push((Instant::now(), refusal.is_some()));
            if let Some(s) = refusal {
                return Box::pin(std::future::ready(Ok(s.into_http())));
            }
        }
        Box::pin(self.inner.call(req))
    }
}

impl Refusing {
    /// Refuses the next `count` reports with `status`.
    fn refuse(&self, count: usize, status: tonic::Status) {
        *self.rule.lock().unwrap() = (count, status);
    }

    fn reports(&self) -> Vec<(Instant, bool)> {
        self.reports.lock().unwrap().clone()
    }

    /// Refuses the next `count` registrations with `status`.
    fn refuse_registers(&self, count: usize, status: tonic::Status) {
        self.refuse_registers_after(0, count, status);
    }

    /// Lets the next `skip` registrations through, then refuses `count` with `status`.
    fn refuse_registers_after(&self, skip: usize, count: usize, status: tonic::Status) {
        *self.register_skip.lock().unwrap() = skip;
        *self.register_rule.lock().unwrap() = (count, status);
    }

    fn registers(&self) -> Vec<Arrival> {
        self.registers.lock().unwrap().clone()
    }
}

/// `RESOURCE_EXHAUSTED` with a hint of `ms`, as the controller's budget answers.
fn exhausted(ms: u64) -> tonic::Status {
    let mut s = tonic::Status::resource_exhausted("this node made too many writes");
    s.metadata_mut()
        .insert(RETRY_AFTER, ms.to_string().parse().unwrap());
    s
}

/// Serves [`Refusing`] in front of the controller of `e`, with its TLS; it and the node `n1`'s
/// configuration pointing at it.
async fn refusing(e: &Env) -> (Refusing, AgentConfig) {
    let service = Refusing {
        inner: ControlServer::new(ControlService::new(e.ctl.clone())),
        rule: Arc::new(Mutex::new((0, tonic::Status::ok("")))),
        reports: Arc::default(),
        register_rule: Arc::new(Mutex::new((0, tonic::Status::ok("")))),
        register_skip: Arc::default(),
        disks_rule: Arc::new(Mutex::new((0, tonic::Status::ok("")))),
        registers: Arc::default(),
        cut_sync: Arc::new(tokio::sync::watch::Sender::new(None)),
        cut_requests: Arc::new(tokio::sync::watch::Sender::new(None)),
        sync_cut_sent: Arc::new(tokio::sync::watch::Sender::new(false)),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let config =
        torngat_controller::tls::server_config(e.cert.clone(), Some(e.ca.cert_pem().as_bytes()))
            .unwrap();
    let incoming =
        torngat_controller::tls::incoming(l, config, torngat_controller::CONTROL_HANDSHAKES);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service.clone())
            .serve_with_incoming(incoming),
    );
    let mut cfg = node_cfg(e, "n1", "active").await;
    cfg.controller_url = format!("https://{addr}");
    (service, cfg)
}

/// One session of the node of `cfg`, as the agent runs it, in a task of its own, without storage.
fn session(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Ended> {
    session_on(
        cfg,
        runtime,
        torngat_agent::storage::NoDriver,
        FakeCrypt::default(),
    )
}

/// [`session`], with storage on `drivers` and `crypt`.
fn session_on<D: torngat_agent::storage::Drivers + Send + 'static>(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
    drivers: D,
    crypt: FakeCrypt,
) -> tokio::task::JoinHandle<torngat_agent::Ended> {
    session_kept(cfg, runtime, drivers, crypt, torngat_agent::Kept::default())
}

/// [`session_on`], with `kept` as what the agent keeps between sessions.
fn session_kept<D: torngat_agent::storage::Drivers + Send + 'static>(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
    drivers: D,
    crypt: FakeCrypt,
    kept: torngat_agent::Kept,
) -> tokio::task::JoinHandle<torngat_agent::Ended> {
    let runtime = runtime.clone();
    tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let mut storage = torngat_agent::Storage::new(
            drivers,
            crypt,
            torngat_agent::cluster_uid(&cfg.ca_pem).unwrap(),
        );
        let mut importer =
            torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
        torngat_agent::session(
            &connector,
            &cfg,
            &runtime,
            &mut storage,
            &mut importer,
            &mut torngat_agent::net::Off,
            &kept,
        )
        .await
    })
}

/// Puts instance `name`, running, on node `n1`; its key and uid.
async fn placed(e: &Env, name: &str) -> (torngat_store::Key, uuid::Uuid) {
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let key = torngat_controller::keys::instance(&scope, &n(name)).unwrap();
    let uid = uuid::Uuid::now_v7();
    let inst = json!({
        "metadata": {"name": name, "scope": scope, "uid": uid, "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "scheduled"},
    });
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&inst).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    (key, uid)
}

/// The stored instance's phase and observed generation, as its node reported them.
async fn status(e: &Env, key: &torngat_store::Key) -> (String, u64) {
    let v = e.store.get(key).await.unwrap().unwrap();
    let v: Value = serde_json::from_slice(&v.value).unwrap();
    (
        v["status"]["phase"].as_str().unwrap_or_default().to_owned(),
        v["status"]["observed_generation"].as_u64().unwrap_or(0),
    )
}

/// Waits until `f` holds, at most `within`.
async fn until<F: Future<Output = bool>>(what: &str, within: Duration, f: impl Fn() -> F) {
    let deadline = Instant::now() + within;
    while !f().await {
        assert!(Instant::now() < deadline, "{what}: not within {within:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Every report refused, with a hint of 1 s: the session goes on (its instance runs), and the
/// report is sent again no sooner than each hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_keeps_the_session() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(usize::MAX, exhausted(1000));
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("a report refused", Duration::from_secs(20), || async {
        !fake.reports().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    assert_eq!(runtime.running().await, vec![uid]);
    let reports = fake.reports();
    assert!(reports.len() >= 2, "sent again: {reports:?}");
    for w in reports.windows(2) {
        let gap = w[1].0 - w[0].0;
        assert!(gap >= Duration::from_secs(1), "{gap:?} between two reports");
    }
    // Nothing stored.
    assert_eq!(status(&e, &key).await.0, "scheduled");
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A report refused with a hint of 5 s; meanwhile the instance is changed (stopped): it is stopped
/// at once (within 3 s), and its report waits. After the hint, one report goes, with the latest
/// state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_is_sent_again_after_the_hint_with_the_latest_state() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, exhausted(5000));
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("a report refused", Duration::from_secs(20), || async {
        !fake.reports().is_empty()
    })
    .await;
    let refused = fake.reports()[0].0;
    assert!(runtime.running().await.contains(&uid));
    change_instance(&e.store, &key, |v| {
        v["spec"]["power_state"] = json!("stopped");
        v["metadata"]["generation"] = json!(2);
    })
    .await;
    until("stopped", Duration::from_secs(10), || async {
        runtime.running().await.is_empty()
    })
    .await;
    assert!(
        refused.elapsed() < Duration::from_secs(3),
        "the stop waited for the hint"
    );
    until("reported again", Duration::from_secs(15), || async {
        status(&e, &key).await == ("stopped".into(), 2)
    })
    .await;
    let reports = fake.reports();
    assert_eq!(
        reports.iter().map(|r| r.1).collect::<Vec<_>>(),
        [true, false],
        "one refused, then the latest state only"
    );
    let gap = reports[1].0 - reports[0].0;
    assert!(gap >= Duration::from_secs(5), "{gap:?}: before the hint");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// Reports held back for a minute: the report of an instance being deleted (stopped at the
/// delete's generation, which lets the controller remove it) is sent at once all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_that_gives_back_is_sent_while_held_back() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, exhausted(60_000));
    let runtime = FakeRuntime::default();
    let (key, _) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("a report refused", Duration::from_secs(20), || async {
        !fake.reports().is_empty()
    })
    .await;
    mark_deleting(&e.store, &key).await;
    until("the delete confirmed", Duration::from_secs(10), || async {
        status(&e, &key).await == ("stopped".into(), 2)
    })
    .await;
    assert!(runtime.running().await.is_empty());
    assert_eq!(
        fake.reports().iter().map(|r| r.1).collect::<Vec<_>>(),
        [true, false]
    );
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// Reports held back for a minute: the report of an instance being deleted that did not stop is
/// not the one that confirms the delete, which the controller charges (`confirms_delete`): it
/// waits for the hint with the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_of_a_deleting_instance_that_does_not_confirm_is_held_back() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, exhausted(60_000));
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "nostop-1").await;
    let s = session(cfg, &runtime);
    until("a report refused", Duration::from_secs(20), || async {
        !fake.reports().is_empty()
    })
    .await;
    assert_eq!(runtime.stops(uid), 0);
    mark_deleting(&e.store, &key).await;
    // A pass tried the stop, which fails: it has a `failed` report at the delete's generation to
    // send, and holds it back.
    until("the stop tried", Duration::from_secs(10), || async {
        runtime.stops(uid) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(fake.reports().len(), 1, "nothing sent before the hint");
    assert_eq!(status(&e, &key).await.0, "scheduled");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// Reports held back for a minute: an instance placed meanwhile is started at once, its report
/// held back with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_delays_no_start() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, exhausted(60_000));
    let runtime = FakeRuntime::default();
    let (_, one) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("a report refused", Duration::from_secs(20), || async {
        !fake.reports().is_empty()
    })
    .await;
    let (two_key, two) = placed(&e, "vm-2").await;
    until("the second started", Duration::from_secs(10), || async {
        runtime.running().await.contains(&two)
    })
    .await;
    assert!(runtime.running().await.contains(&one));
    // Its report waits for the hint.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fake.reports().len(), 1);
    assert_eq!(status(&e, &two_key).await.0, "scheduled");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// #503 (F2): the stream ended by a refusal of a controller that no longer leads, with its hint,
/// while a start is held in the pass in flight; then the requests link ends too, before the pass
/// does. The session ends on the refusal, and the leader it named is kept for the next connect:
/// the requests link's end does not hide it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_ending_the_stream_outlives_the_requests_link_ending_during_a_pass() {
    use torngat_proto::leader::{LEADER_ADDRESS, NOT_LEADER};
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    let runtime = FakeRuntime::default();
    runtime.hold_starts(Arc::new(tokio::sync::Semaphore::new(0)));
    placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("a start held", Duration::from_secs(20), || async {
        runtime.holding() == 1
    })
    .await;
    let leader: std::net::SocketAddr = "192.0.2.7:7443".parse().unwrap();
    let mut refusal = tonic::Status::unavailable("this controller does not lead");
    refusal
        .metadata_mut()
        .insert(NOT_LEADER, "1".parse().unwrap());
    refusal
        .metadata_mut()
        .insert(LEADER_ADDRESS, leader.to_string().parse().unwrap());
    fake.cut_sync.send_replace(Some(refusal));
    // The reader ends on it; the session waits for the pass, whose start is held. The requests
    // link is cut only once the refusal is on the connection, so that the node reads it first.
    let mut sent = fake.sync_cut_sent.subscribe();
    tokio::time::timeout(Duration::from_secs(20), sent.wait_for(|s| *s))
        .await
        .expect("the refusal sent")
        .unwrap();
    assert!(!s.is_finished());
    fake.cut_requests
        .send_replace(Some(tonic::Status::unavailable("connection lost")));
    let ended = tokio::time::timeout(Duration::from_secs(20), s)
        .await
        .expect("the session ends")
        .unwrap();
    assert_eq!(ended.refused, Some(leader));
    match ended.result {
        Err(torngat_agent::AgentError::Rpc(s)) => {
            assert!(s.metadata().get(NOT_LEADER).is_some(), "{s:?}");
        }
        other => panic!("{other:?}"),
    }
    e.store.shutdown().await.unwrap();
}

/// A report cut by the controller's server timeout (`CANCELLED`): taken as a refusal with no
/// hint. The session goes on and the report is sent again after 1 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_cut_by_the_server_timeout_keeps_the_session() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, tonic::Status::cancelled("Timeout expired"));
    let runtime = FakeRuntime::default();
    let (key, uid) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("reported running", Duration::from_secs(20), || async {
        status(&e, &key).await == ("running".into(), 1)
    })
    .await;
    let reports = fake.reports();
    assert_eq!(
        reports.iter().map(|r| r.1).collect::<Vec<_>>(),
        [true, false]
    );
    let gap = reports[1].0 - reports[0].0;
    assert!(gap >= Duration::from_secs(1), "{gap:?}");
    assert_eq!(runtime.running().await, vec![uid]);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}
/// `RESOURCE_EXHAUSTED` without `torngat-retry-after-ms` is not the budget's (tonic gives that code
/// itself, e.g. to a message too large): the session ends on it, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resource_exhausted_without_a_hint_ends_the_session_as_before() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(
        usize::MAX,
        tonic::Status::resource_exhausted("message too large"),
    );
    let runtime = FakeRuntime::default();
    placed(&e, "vm-1").await;
    let ended = tokio::time::timeout(Duration::from_secs(20), session(cfg, &runtime))
        .await
        .expect("the session ends")
        .unwrap();
    match ended.result {
        Err(torngat_agent::AgentError::Rpc(s)) => {
            assert_eq!(s.code(), tonic::Code::ResourceExhausted);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fake.reports().len(), 1);
    e.store.shutdown().await.unwrap();
}

/// Every report cut (`CANCELLED`): the first four are taken as refusals with no hint (sent again
/// after 1 s each), the fifth in a row ends the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fifth_cut_report_in_a_row_ends_the_session() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(usize::MAX, tonic::Status::cancelled("Timeout expired"));
    let runtime = FakeRuntime::default();
    placed(&e, "vm-1").await;
    let ended = tokio::time::timeout(Duration::from_secs(30), session(cfg, &runtime))
        .await
        .expect("the session ends")
        .unwrap();
    match ended.result {
        Err(torngat_agent::AgentError::Rpc(s)) => assert_eq!(s.code(), tonic::Code::Cancelled),
        other => panic!("{other:?}"),
    }
    let reports = fake.reports();
    assert_eq!(
        reports.len(),
        usize::try_from(torngat_agent::budget::CANCELLED_IN_A_ROW).unwrap()
    );
    for w in reports.windows(2) {
        let gap = w[1].0 - w[0].0;
        assert!(gap >= Duration::from_secs(1), "{gap:?} between two reports");
    }
    e.store.shutdown().await.unwrap();
}

/// The gaps between `times`, in order.
fn gaps(times: &[Instant]) -> Vec<Duration> {
    times.windows(2).map(|w| w[1] - w[0]).collect()
}

/// #158 (owner's decision of 2026-12-19): the session's first `Register`, refused twice with a
/// hint of 1 s, is sent again after each hint on the same connection, and the session goes on (its
/// instance runs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_register_at_a_sessions_start_waits_its_hint_and_keeps_the_connection() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse_registers(2, exhausted(1000));
    let runtime = FakeRuntime::default();
    let (_, uid) = placed(&e, "vm-1").await;
    let s = session(cfg, &runtime);
    until("the instance started", Duration::from_secs(20), || async {
        runtime.running().await.contains(&uid)
    })
    .await;
    assert!(
        !s.is_finished(),
        "the session ended: {:?}",
        s.await.unwrap()
    );
    let registers = fake.registers();
    assert!(registers.len() >= 3, "{registers:?}");
    let first = &registers[..3];
    assert_eq!(
        first.iter().map(|r| r.1).collect::<Vec<_>>(),
        [true, true, false],
        "twice refused, then taken"
    );
    for gap in gaps(&first.iter().map(|r| r.0).collect::<Vec<_>>()) {
        assert!(gap >= Duration::from_secs(1), "{gap:?}: before the hint");
        assert!(
            gap < Duration::from_secs(5),
            "{gap:?}: the hint and a quarter at most"
        );
    }
    assert!(first[0].2.is_some(), "the connection is known");
    assert!(
        first.iter().all(|r| r.2 == first[0].2),
        "one connection: {first:?}"
    );
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// #158: a `Register` at a session's start that is still refused after three resends (four
/// refusals, each with a hint) ends the session, as a refused `Register` did before: the node then
/// comes back by its backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_register_refused_after_three_resends_ends_the_session() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse_registers(usize::MAX, exhausted(1000));
    let runtime = FakeRuntime::default();
    placed(&e, "vm-1").await;
    let ended = tokio::time::timeout(Duration::from_secs(30), session(cfg, &runtime))
        .await
        .expect("the session ends")
        .unwrap();
    match ended.result {
        Err(torngat_agent::AgentError::Rpc(s)) => {
            assert_eq!(s.code(), tonic::Code::ResourceExhausted);
        }
        other => panic!("{other:?}"),
    }
    let registers = fake.registers();
    assert_eq!(
        registers.len(),
        1 + usize::try_from(torngat_agent::budget::REGISTER_RESENDS).unwrap(),
        "{registers:?}"
    );
    for gap in gaps(&registers.iter().map(|r| r.0).collect::<Vec<_>>()) {
        assert!(gap >= Duration::from_secs(1), "{gap:?}: before the hint");
    }
    assert!(
        fake.reports().is_empty(),
        "nothing else of the session started"
    );
    assert!(runtime.running().await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// The tests whose result the process-global member fault can change: one at a time.
static MEMBER_FAULT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Sets the member fault back to none when dropped, the test failed or not.
struct NoFaultAfter;

impl Drop for NoFaultAfter {
    fn drop(&mut self) {
        torngat_agent::inventory::set_member_fault(None);
    }
}

/// A made-up sysfs under a new directory with one disk, `vdq` (a disk of a bus, 1 GiB).
fn one_disk() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let disk = root.path().join("sys/block/vdq");
    std::fs::create_dir_all(disk.join("device")).unwrap();
    std::fs::write(disk.join("size"), "2097152\n").unwrap();
    std::fs::write(disk.join("removable"), "0\n").unwrap();
    root
}

/// #158: the status loop's full look (the whole inventory, the disks included) refused for the
/// budget is looked at again once the hint is over, not a period (up to 30 min) later: its
/// inventory reaches the store after the hint. The session's own `Register` carries no disks
/// (a first session knows none yet) and the full look's carries the one disk of a made-up
/// sysfs, so the refused `Register` is seen to be the full look's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_full_look_reaches_the_store_after_the_hint() {
    let _alone = MEMBER_FAULT.lock().await;
    let disks = one_disk();
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    // The session's own `Register` is taken; the next, the full look's, refused.
    fake.refuse_registers_after(1, 1, exhausted(2000));
    let runtime = FakeRuntime::default();
    let s = session_kept(
        cfg,
        &runtime,
        torngat_agent::storage::NoDriver,
        FakeCrypt::default(),
        torngat_agent::Kept::with_disk_root(disks.path().to_path_buf()),
    );
    until(
        "a registration refused",
        Duration::from_secs(20),
        || async { fake.registers().iter().any(|r| r.1) },
    )
    .await;
    let registers = fake.registers();
    assert_eq!(
        registers[0].3,
        Some(0),
        "the session's own registration has none"
    );
    let refused = registers.into_iter().find(|r| r.1).unwrap();
    assert_eq!(
        refused.3,
        Some(1),
        "the refused registration is the full look's"
    );
    let refused = refused.0;
    let devices = || async {
        let v = e
            .store
            .get(&torngat_controller::keys::node(&n("n1")).unwrap())
            .await
            .unwrap()
            .unwrap();
        let v: Value = serde_json::from_slice(&v.value).unwrap();
        v["status"]["inventory"]["devices"]
            .as_array()
            .map_or(0, Vec::len)
    };
    assert_eq!(
        devices().await,
        0,
        "the session's own registration has none"
    );
    until("the disks stored", Duration::from_secs(10), || async {
        devices().await == 1
    })
    .await;
    assert!(
        refused.elapsed() >= Duration::from_secs(2),
        "before the hint"
    );
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// #158: a `Register` of the status loop refused with a hint of 3 s: nothing is sent before the
/// hint is over, though the status keeps changing (the member fault, which is sent at once), and
/// the latest status is sent once it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_register_in_the_status_loop_sends_nothing_before_the_hint() {
    let _alone = MEMBER_FAULT.lock().await;
    let _reset = NoFaultAfter;
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    let runtime = FakeRuntime::default();
    let s = session(cfg, &runtime);
    until("registered", Duration::from_secs(20), || async {
        !fake.registers().is_empty()
    })
    .await;
    // The status loop's first looks (the host status, the inventory) are over.
    tokio::time::sleep(Duration::from_secs(2)).await;
    fake.refuse_registers(1, exhausted(3000));
    // The member fault is global to this process, and a change wakes one session's status loop
    // (other tests' among them): changed until this one's `Register` is refused.
    let mut fault = 0u32;
    let change = |fault: &mut u32| {
        *fault += 1;
        torngat_agent::inventory::set_member_fault(Some(format!("budget_test_{fault}")));
    };
    let refused = loop {
        change(&mut fault);
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(r) = fake.registers().iter().find(|r| r.1) {
            break r.0;
        }
        assert!(!s.is_finished(), "the session ended");
        assert!(fault < 200, "no registration refused");
    };
    // Changed again and again during the hint: nothing sent.
    while refused.elapsed() < Duration::from_millis(2900) {
        change(&mut fault);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let after: Vec<_> = fake
        .registers()
        .into_iter()
        .filter(|r| r.0 > refused)
        .collect();
    assert!(after.is_empty(), "sent before the hint: {after:?}");
    // Then the latest status, without another change.
    let last = format!("budget_test_{fault}");
    until("sent after the hint", Duration::from_secs(5), || async {
        fake.registers().iter().any(|r| r.0 > refused)
    })
    .await;
    let sent = fake
        .registers()
        .into_iter()
        .find(|r| r.0 > refused)
        .unwrap();
    assert!(
        sent.0 - refused >= Duration::from_secs(3),
        "before the hint"
    );
    assert!(!sent.1);
    until(
        "the latest status stored",
        Duration::from_secs(5),
        || async {
            let v = e
                .store
                .get(&torngat_controller::keys::node(&n("n1")).unwrap())
                .await
                .unwrap()
                .unwrap();
            let v: Value = serde_json::from_slice(&v.value).unwrap();
            v["status"]["member_fault"] == json!(last)
        },
    )
    .await;
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A `Register` of the status loop that fails for another reason than the budget, three times in a
/// row, as with a store that did not answer for a few seconds (longer ends the session): the session
/// goes on, and the status reaches the store after the waits of a reconnection (at most 1, 2 and 4 s),
/// without another change, not at the next look (`HOST_EVERY`, 60 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_register_in_the_status_loop_is_sent_again_soon() {
    let _alone = MEMBER_FAULT.lock().await;
    let _reset = NoFaultAfter;
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    let s = session(cfg, &FakeRuntime::default());
    until("registered", Duration::from_secs(20), || async {
        !fake.registers().is_empty()
    })
    .await;
    // The status loop's first looks (the host status, the inventory) are over.
    tokio::time::sleep(Duration::from_secs(2)).await;
    fake.refuse_registers(3, tonic::Status::unavailable("store unavailable, retry"));
    // Changed until this session's `Register` is refused, as in the test above.
    let mut fault = 0u32;
    while !fake.registers().iter().any(|r| r.1) {
        assert!(!s.is_finished(), "the session ended");
        assert!(fault < 200, "no registration refused");
        fault += 1;
        torngat_agent::inventory::set_member_fault(Some(format!("failed_test_{fault}")));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let last = json!(format!("failed_test_{fault}"));
    until("the status stored", Duration::from_secs(15), || async {
        let node = read::<Value>(&e, torngat_controller::keys::node(&n("n1")).unwrap()).await;
        node.unwrap()["status"]["member_fault"] == last
    })
    .await;
    let refused = fake.registers().iter().filter(|r| r.1).count();
    assert_eq!(refused, 3, "each failure is sent again");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A `Register` refused for what it says would be refused again: it is not sent again before the next
/// change or the next look, so no disk is asked again and again for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_register_refused_for_good_waits_for_the_next_look() {
    let _alone = MEMBER_FAULT.lock().await;
    let disks = one_disk();
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    // The session's own `Register` is taken; the full look's, with the disk, and all after it are
    // refused.
    let bad = tonic::Status::invalid_argument("malformed node status");
    fake.refuse_registers_after(1, usize::MAX, bad);
    let s = session_kept(
        cfg,
        &FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        FakeCrypt::default(),
        torngat_agent::Kept::with_disk_root(disks.path().to_path_buf()),
    );
    let looks = || {
        let all = fake.registers();
        all.iter().filter(|r| r.1 && r.3 == Some(1)).count()
    };
    until("the full look refused", Duration::from_secs(20), || async {
        looks() > 0
    })
    .await;
    // The waits of a failure that passes would send it again three times or more by then.
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(looks(), 1, "sent again");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A full look whose `Register` failed for a store that did not answer is made again after the wait,
/// not a period (up to 30 min) later: its disks reach the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_full_look_is_made_again_soon() {
    let _alone = MEMBER_FAULT.lock().await;
    let disks = one_disk();
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    // The first `Register` that carries the disk, the full look's, fails; any other is taken.
    *fake.disks_rule.lock().unwrap() = (1, tonic::Status::unavailable("store unavailable, retry"));
    let s = session_kept(
        cfg,
        &FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        FakeCrypt::default(),
        torngat_agent::Kept::with_disk_root(disks.path().to_path_buf()),
    );
    until("the disks stored", Duration::from_secs(20), || async {
        let node = read::<Value>(&e, torngat_controller::keys::node(&n("n1")).unwrap()).await;
        let devices = node.unwrap()["status"]["inventory"]["devices"].clone();
        devices.as_array().is_some_and(|d| d.len() == 1)
    })
    .await;
    let failed = fake.registers().into_iter().find(|r| r.1).unwrap();
    assert_eq!(failed.3, Some(1), "the one that failed is the full look's");
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}
const GIB: u64 = 1 << 30;

fn project() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// `o`, stored at `key`, as it is.
async fn put(e: &Env, key: torngat_store::Key, o: &Value) {
    e.store
        .put(
            key,
            serde_json::to_vec(o).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

fn object(name: &str, scope: &torngat_api::Scope, spec: Value, status: Value) -> Value {
    json!({
        "metadata": {"name": name, "scope": scope, "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": spec,
        "status": status,
    })
}

async fn read<T: serde::de::DeserializeOwned>(e: &Env, key: torngat_store::Key) -> Option<T> {
    let v = e.store.get(&key).await.unwrap()?;
    Some(serde_json::from_slice(&v.value).unwrap())
}

/// Changes the object at `key` with `f`, again if something else wrote it meanwhile.
async fn change<T: serde::Serialize + serde::de::DeserializeOwned>(
    e: &Env,
    key: torngat_store::Key,
    f: impl Fn(&mut T),
) {
    loop {
        let v = e.store.get(&key).await.unwrap().unwrap();
        let mut o: T = serde_json::from_slice(&v.value).unwrap();
        f(&mut o);
        let pre = torngat_store::Precondition::Revision(v.revision);
        match e
            .store
            .put(key.clone(), serde_json::to_vec(&o).unwrap(), pre)
            .await
        {
            Ok(_) => return,
            Err(torngat_store::StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => panic!("{e}"),
        }
    }
}

/// Reports held back for a minute (a new instance's report refused): what gives storage back is
/// sent all the same, each within seconds: a volume closed (`open` false while the controller has
/// it open), a volume `deleted`, a pool `released`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storage_report_that_gives_back_is_sent_while_held_back() {
    use torngat_api::storage::{StoragePool, Volume, VolumePhase};
    use torngat_controller::keys;
    let e = common::env(Vec::new(), false).await;
    let (fake, cfg) = refusing(&e).await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let runtime = FakeRuntime::default();
    let s = session_on(
        cfg,
        &runtime,
        torngat_agent::storage::FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
    );
    let pool_key = keys::storage_pool(&n("data")).unwrap();
    let volume_key = keys::volume(&project(), &n("v1")).unwrap();
    let pool_now = || read::<StoragePool>(&e, pool_key.clone());
    let volume_now = || read::<Volume>(&e, volume_key.clone());
    let within = Duration::from_secs(15);

    // A pool, a volume on it, open for an instance.
    let p = object(
        "data",
        &torngat_api::Scope::Platform,
        json!({"node": "n1", "driver": "lvm", "source": "data"}),
        json!({"node_uid": common::node_uid("n1")}),
    );
    put(&e, pool_key.clone(), &p).await;
    until("pool ready", within, || async {
        pool_now().await.unwrap().status.ready
    })
    .await;
    let t = object(
        "fast",
        &torngat_api::Scope::Platform,
        json!({"pools": ["data"]}),
        json!(null),
    );
    put(&e, keys::volume_type(&n("fast")).unwrap(), &t).await;
    let v = object(
        "v1",
        &project(),
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({}),
    );
    put(&e, volume_key.clone(), &v).await;
    let v: Volume = serde_json::from_value(v).unwrap();
    let node = (n("n1"), common::node_uid("n1"));
    torngat_controller::storage::place_volume(
        e.ctl.sched(),
        &project(),
        &v.metadata.name,
        v.metadata.uid,
        Some((&node.0, node.1)),
    )
    .await
    .unwrap();
    until("volume ready", within, || async {
        volume_now().await.unwrap().status.phase == VolumePhase::Ready
    })
    .await;
    let i1 = object(
        "i1",
        &project(),
        json!({"vcpus": 1, "memory_mib": 256, "disks": [{"volume": "v1"}]}),
        json!({"phase": "scheduled", "node": "n1", "node_uid": common::node_uid("n1")}),
    );
    let i1_key = keys::instance(&project(), &n("i1")).unwrap();
    put(&e, i1_key.clone(), &i1).await;
    until("open, as the controller has it", within, || async {
        let s = volume_now().await.unwrap().status;
        s.is_open() && s.formatted
    })
    .await;

    // Held back for a minute.
    fake.refuse(1, exhausted(60_000));
    placed(&e, "vm-2").await;
    until("a report refused", within, || async {
        fake.reports().iter().any(|r| r.1)
    })
    .await;
    let refused = Instant::now();

    // Closed: no longer used.
    change(&e, i1_key, |i: &mut Value| i["spec"]["disks"] = json!([])).await;
    until("closed and released", within, || async {
        let s = volume_now().await.unwrap().status;
        !s.is_open() && s.attached_to.is_none()
    })
    .await;
    // Deleted: its blocks, then the object.
    change(&e, volume_key.clone(), |v: &mut Volume| {
        v.status.phase = VolumePhase::Deleting;
        v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    })
    .await;
    until("volume gone", within, || async {
        volume_now().await.is_none()
    })
    .await;
    // Released: the pool goes.
    e.store
        .delete(
            keys::volume_type(&n("fast")).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    change(&e, pool_key.clone(), |p: &mut StoragePool| {
        p.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    })
    .await;
    until("pool gone", within, || async { pool_now().await.is_none() }).await;

    assert!(
        refused.elapsed() < Duration::from_secs(60),
        "all within the hold"
    );
    assert_eq!(fake.reports().iter().filter(|r| r.1).count(), 1);
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

/// A report refused for the write budget while a stop is held, and an instance changed meanwhile:
/// the change is taken in while the stop is still held (the node's applied `seq` moves), it is
/// acted on once the stop ends, and no charged report goes before the hint (#503).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_holds_reports_and_never_the_stream() {
    const HINT: Duration = Duration::from_secs(6);
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    let runtime = FakeRuntime::default();
    let (one_key, _) = placed(&e, "vm-1").await;
    let (two_key, _) = placed(&e, "vm-2").await;
    let (three_key, three) = placed(&e, "vm-3").await;
    let kept = torngat_agent::Kept::default();
    let beat = kept.heartbeats().unwrap();
    let s = session_kept(
        cfg,
        &runtime,
        torngat_agent::storage::NoDriver,
        FakeCrypt::default(),
        kept,
    );
    until("running and reported", Duration::from_secs(20), || async {
        status(&e, &one_key).await.0 == "running"
            && status(&e, &two_key).await.0 == "running"
            && status(&e, &three_key).await.0 == "running"
    })
    .await;
    let sent = fake.reports().len();
    // The first stop goes through and its report is refused; the second is held.
    let hold = Arc::new(tokio::sync::Semaphore::new(1));
    runtime.hold_stops(hold.clone());
    fake.refuse(1, exhausted(u64::try_from(HINT.as_millis()).unwrap()));
    let stop = |key: torngat_store::Key| {
        let store = &e.store;
        async move {
            change_instance(store, &key, |v| {
                v["spec"]["power_state"] = json!("stopped");
                v["metadata"]["generation"] = json!(2);
            })
            .await;
        }
    };
    stop(one_key.clone()).await;
    stop(two_key.clone()).await;
    until(
        "a report refused, a stop held",
        Duration::from_secs(10),
        || async { fake.reports().iter().skip(sent).any(|r| r.1) && runtime.holding() == 1 },
    )
    .await;
    let refused = fake.reports().iter().skip(sent).find(|r| r.1).unwrap().0;
    let applied = beat().seq;
    stop(three_key.clone()).await;
    let taken_in = {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if beat().seq > applied {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    assert!(
        taken_in,
        "the change is not taken in while the stop is held"
    );
    assert_eq!(runtime.holding(), 1, "the stop is still held");
    hold.add_permits(100);
    until("all stopped", Duration::from_secs(10), || async {
        runtime.running().await.is_empty()
    })
    .await;
    assert!(runtime.stops(three) >= 1);
    until(
        "reported after the hint",
        Duration::from_secs(20),
        || async {
            status(&e, &two_key).await.0 == "stopped" && status(&e, &three_key).await.0 == "stopped"
        },
    )
    .await;
    for (at, was_refused) in fake.reports().iter().skip(sent) {
        if !was_refused {
            assert!(
                *at - refused >= HINT,
                "{:?}: before the hint",
                *at - refused
            );
        }
    }
    assert!(!s.is_finished());
    s.abort();
    e.store.shutdown().await.unwrap();
}

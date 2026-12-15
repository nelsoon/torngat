//! The agent under the controller's write budget (#158, spec 3.6): a report refused with
//! `RESOURCE_EXHAUSTED` and `torngat-retry-after-ms` (or cut with `CANCELLED`) keeps the session,
//! is sent again after the hint with the latest state, never holds back a report that gives back,
//! and never delays a start or a stop. The controller of this release refuses nothing yet: the
//! refusals come from a service in front of the real one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Env, change_instance, env_with, mark_deleting, n, node_cfg};
use serde_json::{Value, json};
use torngat_agent::{AgentConfig, FakeRuntime, Runtime};
use torngat_controller::ControlService;
use torngat_proto::leader::RETRY_AFTER;
use torngat_proto::v1::control_server::ControlServer;

/// The real control service, whose `ReportInstance` calls are answered with `refusal` while
/// `left` is above zero (each refusal takes one), and timed.
#[derive(Clone)]
struct Refusing {
    inner: ControlServer<ControlService>,
    rule: Arc<Mutex<(usize, tonic::Status)>>,
    /// Each `ReportInstance` that arrived: when, and whether it was refused.
    reports: Arc<Mutex<Vec<(Instant, bool)>>>,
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
        if req.uri().path().ends_with("/ReportInstance") {
            let refusal = {
                let mut rule = self.rule.lock().unwrap();
                (rule.0 > 0).then(|| {
                    rule.0 -= 1;
                    rule.1.clone()
                })
            };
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

/// One session of the node of `cfg`, as the agent runs it, in a task of its own.
fn session(
    cfg: AgentConfig,
    runtime: &FakeRuntime,
) -> tokio::task::JoinHandle<torngat_agent::Ended> {
    let runtime = runtime.clone();
    tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let mut storage = torngat_agent::Storage::new(
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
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
            &torngat_agent::Kept::default(),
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

/// A report refused with a hint of 2 s; meanwhile the instance is changed (stopped): it is stopped
/// at once, and its report waits. After the hint, one report goes, with the latest state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_is_sent_again_after_the_hint_with_the_latest_state() {
    let e = env_with(Vec::new(), false, false).await;
    let (fake, cfg) = refusing(&e).await;
    fake.refuse(1, exhausted(2000));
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
        refused.elapsed() < Duration::from_secs(2),
        "the stop waited for the hint"
    );
    until("reported again", Duration::from_secs(10), || async {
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
    assert!(gap >= Duration::from_secs(2), "{gap:?}: before the hint");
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

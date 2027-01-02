//! The control protocol number (spec 7c, section 9): what a controller of a number serves, refuses
//! and keeps, against raw clients and real agents. Controllers of other numbers share the test
//! cluster's store, each on an endpoint of its own (`Controller::with_control_protocol`).
//! Installs the process's subscriber, to read what the controller logs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::{Env, env, env_with, n, node_cfg};
use prost::Message;
use tonic::transport::Channel;
use torngat_agent::AgentConfig;
use torngat_controller::{Stop, TlsConfig, keys};
use torngat_proto::API_VERSION;
use torngat_proto::protocol::{NOT_OF_FORM, PROTOCOL, PROTOCOL_OLDEST, Speaks};
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{RegisterRequest, RegisterResponse, Start, SyncDown, SyncUp};

const fn speaks(own: u32, oldest: u32) -> Speaks {
    Speaks { own, oldest }
}

// ---------- the log ----------

/// One event: its message and its other fields, `name=value` each.
#[derive(Debug, Clone)]
struct Event {
    message: String,
    fields: Vec<(String, String)>,
}

impl Event {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Event>>>);

impl tracing::field::Visit for Event {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let v = format!("{value:?}");
        if field.name() == "message" {
            self.message = v;
        } else {
            self.fields.push((field.name().to_owned(), v));
        }
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.target().starts_with("torngat")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut ev = Event {
            message: String::new(),
            fields: Vec::new(),
        };
        e.record(&mut ev);
        self.0.lock().unwrap().push(ev);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The process's log, installed by the first test that asks.
fn log() -> Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    LOG.get_or_init(|| {
        let l = Log::default();
        tracing::subscriber::set_global_default(l.clone()).unwrap();
        l
    })
    .clone()
}

/// The events whose message starts with `message` and that name node `node`.
fn events(message: &str, node: &str) -> Vec<Event> {
    log()
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.message.starts_with(message) && e.field("node") == Some(node))
        .cloned()
        .collect()
}

// ---------- helpers ----------

fn tls(e: &Env) -> TlsConfig {
    TlsConfig {
        cert: e.cert.clone(),
        client_ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
    }
}

/// A controller of the test cluster speaking `s`, on an endpoint of its own; its address.
async fn serve_at(e: &Env, s: Speaks) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(torngat_controller::serve(
        e.ctl.clone().with_control_protocol(s),
        l,
        tls(e),
        Stop::never(),
    ));
    addr
}

/// A raw client of the node of `cfg`, to the controller at `at`.
async fn client(cfg: &AgentConfig, at: &str) -> ControlClient<Channel> {
    let mut c = cfg.clone();
    c.controller_url = format!("https://{at}");
    torngat_agent::connect(&c).await.unwrap()
}

fn register(own: u32, oldest: u32) -> RegisterRequest {
    RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: br#"{"agent_version":"2026.1.0"}"#.to_vec(),
        protocol: own,
        protocol_oldest: oldest,
    }
}

/// The node's record: its value and revision.
async fn record(e: &Env, node: &str) -> (serde_json::Value, u64) {
    let v = e
        .store
        .get(&keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    (serde_json::from_slice(&v.value).unwrap(), v.revision)
}

async fn control_protocol(e: &Env, node: &str) -> Option<u64> {
    record(e, node).await.0["status"]["control_protocol"].as_u64()
}

/// The inventory of `synced` as the agent opens a stream, its first page announcing `s`.
fn pages(synced: &mut torngat_agent::Synced, s: Speaks) -> Vec<SyncUp> {
    let mut pages = synced.open();
    pages[0].protocol = s.own;
    pages[0].protocol_oldest = s.oldest;
    pages
}

/// Opens a stream announcing `s` and reads it up to its `Compared`, applying it to `synced`: its
/// `Start`; the status it ended with otherwise.
async fn compare(
    c: &mut ControlClient<Channel>,
    synced: &mut torngat_agent::Synced,
    s: Speaks,
) -> Result<Start, tonic::Status> {
    let mut down = c
        .sync(tokio_stream::iter(pages(synced, s)))
        .await?
        .into_inner();
    let mut start = None;
    loop {
        let m: SyncDown = tokio::time::timeout(Duration::from_secs(20), down.message())
            .await
            .expect("an answer in time")?
            .expect("a message before the end");
        if let Some(Msg::Start(st)) = &m.msg {
            start = Some(st.clone());
        }
        synced.apply(m).unwrap();
        if synced.state().compared() {
            return Ok(start.unwrap());
        }
    }
}

fn marker(s: &tonic::Status) -> (String, String) {
    let md = s.metadata();
    let text = |k: &str| md.get(k).unwrap().to_str().unwrap().to_owned();
    (text(PROTOCOL), text(PROTOCOL_OLDEST))
}

// ---------- the controller ----------

/// Case 2: a node that announces nothing (a release before numbers) is registered, kept live and
/// compared by a controller at 1, which tells it its own numbers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_announces_no_number_is_served_as_the_previous_release() {
    log();
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = client(&cfg, &e.control).await;
    let answer = c.register(register(0, 0)).await.unwrap().into_inner();
    assert_eq!(
        answer,
        RegisterResponse {
            protocol: 1,
            protocol_oldest: 0,
            node_uid: e.uid("n1").await.to_string(),
        }
    );
    assert!(e.ctl.live.is_live(e.uid("n1").await));
    let (r, _) = record(&e, "n1").await;
    assert_eq!(r["status"]["agent_version"], "2026.1.0");
    assert!(r["status"].get("control_protocol").is_none(), "{r}");
    let start = compare(&mut c, &mut torngat_agent::Synced::new(), Speaks::NONE)
        .await
        .unwrap();
    assert_eq!((start.protocol, start.protocol_oldest), (1, 0));
    e.store.shutdown().await.unwrap();
}

/// Case 4: one number apart either way is served, in the lower number; the record keeps the
/// node's own number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_one_number_apart_is_served_in_the_lower_number() {
    log();
    let e = env(Vec::new(), false).await;
    let at2 = serve_at(&e, speaks(2, 1)).await;
    // The node older by one: a controller at 2, a node at 1.
    let cfg = node_cfg(&e, "c4a", "active").await;
    let mut c = client(&cfg, &at2).await;
    let answer = c.register(register(1, 0)).await.unwrap().into_inner();
    assert_eq!((answer.protocol, answer.protocol_oldest), (2, 1));
    assert_eq!(control_protocol(&e, "c4a").await, Some(1));
    assert!(e.ctl.live.is_live(e.uid("c4a").await));
    let start = compare(&mut c, &mut torngat_agent::Synced::new(), speaks(1, 0))
        .await
        .unwrap();
    assert_eq!((start.protocol, start.protocol_oldest), (2, 1));
    // The node newer by one: a node at 2 to a controller at 1.
    let cfg = node_cfg(&e, "c4b", "active").await;
    let mut c = client(&cfg, &e.control).await;
    let answer = c.register(register(2, 1)).await.unwrap().into_inner();
    assert_eq!((answer.protocol, answer.protocol_oldest), (1, 0));
    assert_eq!(control_protocol(&e, "c4b").await, Some(2));
    compare(&mut c, &mut torngat_agent::Synced::new(), speaks(2, 1))
        .await
        .unwrap();
    // Both in session 1, as the controller logs it.
    for node in ["c4a", "c4b"] {
        let said = events("control protocol of a registration", node);
        assert!(!said.is_empty(), "{node}");
        assert!(
            said.iter().all(|ev| ev.field("session") == Some("1")),
            "{said:?}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// Case 5: two numbers apart either way, and "none" at a controller at 2, are refused with
/// `FAILED_PRECONDITION`, the controller's numbers as the marker, and the fixed message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_no_number_in_common_is_refused_and_told_both_sides() {
    log();
    let e = env(Vec::new(), false).await;
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let at2 = serve_at(&e, speaks(2, 1)).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    for (at, own, oldest, message, mark) in [
        (
            &at3,
            1,
            0,
            "control protocol: this node speaks 1 (and none before it); this controller speaks 3 \
             and accepts 2 to 3: update this node",
            ("3", "2"),
        ),
        (
            &e.control,
            3,
            2,
            "control protocol: this node speaks 3 and accepts 2 to 3; this controller speaks 1 \
             (and none before it): update this controller",
            ("1", "0"),
        ),
        (
            &at2,
            0,
            0,
            "control protocol: this node announces no number (a release before protocol \
             numbers); this controller speaks 2 and accepts 1 to 2: update this node",
            ("2", "1"),
        ),
    ] {
        let mut c = client(&cfg, at).await;
        let s = c.register(register(own, oldest)).await.unwrap_err();
        assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s:?}");
        assert_eq!(s.message(), message);
        assert_eq!(marker(&s), (mark.0.to_owned(), mark.1.to_owned()));
    }
    e.store.shutdown().await.unwrap();
}

/// Case 5: a refused `Register` reads nothing of the report and writes nothing; the node is not
/// counted live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_node_is_not_stored_and_not_live() {
    log();
    let e = env(Vec::new(), false).await;
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let before = record(&e, "n1").await;
    let mut c = client(&cfg, &at3).await;
    let s = c.register(register(1, 0)).await.unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition);
    assert_eq!(record(&e, "n1").await, before, "nothing written");
    assert!(before.0["status"].get("agent_version").is_none());
    assert!(!e.ctl.live.is_live(e.uid("n1").await));
    e.store.shutdown().await.unwrap();
}

/// The control protocol is judged only once the caller is authenticated: a caller that is not
/// enrolled, or that holds a certificate of an enrolled node's name with another key, gets the
/// authentication's refusal with bad numbers too, never the control protocol's, its marker or a
/// log line of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_is_authenticated_before_its_numbers_are_judged() {
    log();
    let e = env(Vec::new(), false).await;
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let enrolled = node_cfg(&e, "c3a", "active").await;
    let stranger = |name: &str| {
        let issued = e.ca.issue_node(&n(name)).unwrap();
        AgentConfig {
            cert_pem: issued.chain_pem.into_bytes(),
            key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
            ..enrolled.clone()
        }
    };
    for (who, cfg) in [
        ("never enrolled", stranger("c3b")),
        ("another key of an enrolled name", stranger("c3a")),
    ] {
        let mut c = client(&cfg, &at3).await;
        for (own, oldest) in [(1, 0), (1025, 0), (2, 3)] {
            let s = c.register(register(own, oldest)).await.unwrap_err();
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{who}: {s:?}");
            assert!(s.metadata().get(PROTOCOL).is_none(), "{who}");
            assert!(s.metadata().get(PROTOCOL_OLDEST).is_none(), "{who}");
            assert!(!s.message().contains("control protocol"), "{who}: {s:?}");
        }
    }
    for node in ["c3a", "c3b"] {
        assert!(
            events("control protocol refused", node).is_empty(),
            "{node}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// Case 5: the first page of a stream is judged as `Register` is, and its refusal holds the node
/// back as a refused inventory does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_refuses_what_register_refuses() {
    log();
    let e = env(Vec::new(), false).await;
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = client(&cfg, &at3).await;
    let s = compare(&mut c, &mut torngat_agent::Synced::new(), speaks(1, 0))
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s:?}");
    assert_eq!(marker(&s), ("3".into(), "2".into()));
    assert!(s.message().ends_with("update this node"), "{s:?}");
    // Held back: the next stream is refused at once.
    let s = compare(&mut c, &mut torngat_agent::Synced::new(), speaks(3, 2))
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::ResourceExhausted, "{s:?}");
    // At a controller at 1, "none" and 2 are compared, 3 is refused.
    let cfg = node_cfg(&e, "n2", "active").await;
    let mut c = client(&cfg, &e.control).await;
    let s = compare(&mut c, &mut torngat_agent::Synced::new(), speaks(3, 2))
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{s:?}");
    assert_eq!(marker(&s), ("1".into(), "0".into()));
    e.store.shutdown().await.unwrap();
}

/// Case 9 (and 15): 100 refused tries of one node: one warning, of numbers and the node's name
/// only; no write; another node is served meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_tries_are_logged_once_and_write_nothing() {
    log();
    // No passes: only what the test causes is written.
    let e = env_with(Vec::new(), false, false).await;
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let refused = node_cfg(&e, "c9a", "active").await;
    let served = node_cfg(&e, "c9b", "active").await;
    let before = record(&e, "c9a").await;
    let mut r = client(&refused, &at3).await;
    let mut s = client(&served, &at3).await;
    for i in 0..100 {
        let got = r.register(register(1, 0)).await.unwrap_err();
        assert_eq!(got.code(), tonic::Code::FailedPrecondition);
        if i % 25 == 0 {
            s.register(register(3, 2)).await.unwrap();
        }
    }
    assert_eq!(record(&e, "c9a").await, before, "nothing written");
    assert_eq!(control_protocol(&e, "c9b").await, Some(3));
    assert!(e.ctl.live.is_live(e.uid("c9b").await) && !e.ctl.live.is_live(e.uid("c9a").await));
    let said = events("control protocol refused", "c9a");
    assert_eq!(said.len(), 1, "{said:?}");
    let mut names: Vec<_> = said[0].fields.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "controller_oldest",
            "controller_protocol",
            "node",
            "node_oldest",
            "node_protocol"
        ]
    );
    assert_eq!(said[0].field("node_protocol"), Some("1"));
    assert_eq!(said[0].field("controller_protocol"), Some("3"));
    // Numbers that change at every call are not said at every call (at most once a minute per
    // node: `protocol_faults_of_one_node_are_spaced`); an accepted registration forgets the
    // refusal.
    for own in [1, 0] {
        for oldest in 0..=own {
            r.register(register(own, oldest)).await.unwrap_err();
        }
    }
    let got = r.register(register(1025, 0)).await.unwrap_err();
    assert_eq!(got.code(), tonic::Code::InvalidArgument);
    assert_eq!(events("control protocol refused", "c9a").len(), 1);
    r.register(register(3, 3)).await.unwrap();
    r.register(register(1, 1)).await.unwrap_err();
    assert_eq!(events("control protocol refused", "c9a").len(), 2);
    assert!(events("control protocol refused", "c9b").is_empty());
    e.store.shutdown().await.unwrap();
}

/// Case 11: a node registered at 2 comes back at 1 (its update undone): served, its record says
/// 1, and what it holds that is wanted stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_comes_back_one_number_lower_is_served() {
    log();
    let e = env(Vec::new(), false).await;
    let at2 = serve_at(&e, speaks(2, 1)).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let uid = uuid::Uuid::now_v7();
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let o = serde_json::json!({
        "metadata": {"name": "vm-1", "scope": scope, "uid": uid, "generation": 2},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "scheduled"},
    });
    e.store
        .put(
            keys::instance(&scope, &n("vm-1")).unwrap(),
            serde_json::to_vec(&o).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let mut c = client(&cfg, &at2).await;
    let mut synced = torngat_agent::Synced::new();
    c.register(register(2, 1)).await.unwrap();
    assert_eq!(control_protocol(&e, "n1").await, Some(2));
    compare(&mut c, &mut synced, speaks(2, 1)).await.unwrap();
    assert_eq!(synced.lists().unwrap().instances.len(), 1);
    // Back one number.
    let mut c = client(&cfg, &at2).await;
    c.register(register(1, 0)).await.unwrap();
    assert_eq!(control_protocol(&e, "n1").await, Some(1));
    compare(&mut c, &mut synced, speaks(1, 0)).await.unwrap();
    let held = synced.lists().unwrap().instances;
    assert_eq!(held.len(), 1, "the wanted instance stays");
    assert!(String::from_utf8_lossy(&held[0]).contains(&uid.to_string()));
    e.store.shutdown().await.unwrap();
}

/// Case 14: numbers not of their form are refused as malformed (`INVALID_ARGUMENT`) on
/// `Register` and on a stream, before anything is read or written; never as a gap. A varint
/// longer than 32 bits is read as its low 32 bits by the codec
/// (`an_over_long_varint_into_a_uint32_keeps_its_low_32_bits`): here as the codec reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn numbers_not_of_their_form_are_refused_as_malformed() {
    log();
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let before = record(&e, "n1").await;
    let mut c = client(&cfg, &e.control).await;
    // A 10-byte varint (u64::MAX) in `protocol`, decoded as the controller's codec decodes it.
    let mut wire = register(0, 0).encode_to_vec();
    wire.push(0x18);
    prost::encoding::encode_varint(u64::MAX, &mut wire);
    let long = RegisterRequest::decode(wire.as_slice()).unwrap();
    assert_eq!((long.protocol, long.protocol_oldest), (u32::MAX, 0));
    let mut table: Vec<RegisterRequest> = [(1025, 0), (u32::MAX, 0), (1, 2), (0, 1), (1025, 1025)]
        .into_iter()
        .map(|(own, oldest)| register(own, oldest))
        .collect();
    table.push(long);
    for r in table {
        let (own, oldest) = (r.protocol, r.protocol_oldest);
        let s = c.register(r).await.unwrap_err();
        assert_eq!(s.code(), tonic::Code::InvalidArgument, "{own} {oldest}");
        assert_eq!(s.message(), NOT_OF_FORM);
        assert!(s.metadata().get(PROTOCOL).is_none());
    }
    assert_eq!(record(&e, "n1").await, before, "nothing written");
    assert!(!e.ctl.live.is_live(e.uid("n1").await));
    let s = compare(&mut c, &mut torngat_agent::Synced::new(), speaks(1, 2))
        .await
        .unwrap_err();
    assert_eq!(s.code(), tonic::Code::InvalidArgument, "{s:?}");
    assert_eq!(s.message(), NOT_OF_FORM);
    // Its low 32 bits a number of its form: read as that number, and served.
    let mut wire = register(0, 0).encode_to_vec();
    wire.push(0x18);
    prost::encoding::encode_varint((1u64 << 32) + 1, &mut wire);
    let low = RegisterRequest::decode(wire.as_slice()).unwrap();
    c.register(low).await.unwrap();
    assert_eq!(control_protocol(&e, "n1").await, Some(1));
    e.store.shutdown().await.unwrap();
}

// ---------- real agents ----------

/// A running agent of `cfg`, with a ready marker in `dir`; the runtime it runs on.
fn agent(
    cfg: AgentConfig,
    runtime: &torngat_agent::FakeRuntime,
    ready: std::path::PathBuf,
) -> tokio::task::JoinHandle<torngat_agent::Stopped> {
    tokio::spawn(torngat_agent::run_with(
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
        Some(ready),
    ))
}

async fn until<F: Future<Output = bool>>(what: &str, within: Duration, f: impl Fn() -> F) {
    let deadline = tokio::time::Instant::now() + within;
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: not within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Case 2: an agent at 1 completes a comparison with a controller that announces no number. That
/// controller is this release with its numbers set to none: it announces none, as a node at 1
/// sees it; it is not the previous release (which, for one, does not record the node's number).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_announces_no_number_is_followed_by_a_node_at_one() {
    log();
    let e = env(Vec::new(), false).await;
    let none = serve_at(&e, Speaks::NONE).await;
    let mut cfg = node_cfg(&e, "n1", "active").await;
    cfg.controller_url = format!("https://{none}");
    let dir = tempfile::TempDir::new().unwrap();
    let ready = dir.path().join("ready");
    let a = agent(cfg, &torngat_agent::FakeRuntime::default(), ready.clone());
    until("compared", Duration::from_secs(20), || async {
        ready.exists()
    })
    .await;
    assert_eq!(control_protocol(&e, "n1").await, Some(1));
    a.abort();
    e.store.shutdown().await.unwrap();
}

/// Case 8, second half: a node refused for its number is served at its first try once the
/// controller at its address speaks its number (the controller updated): the try after the
/// refused one comes after the slow wait and within it and the usual one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_node_is_served_once_the_controller_accepts_it() {
    log();
    let e = env(Vec::new(), false).await;
    // The node's controller address, in front of a controller at 3, then of one at 1; when each
    // connection through it was made.
    let at3 = serve_at(&e, speaks(3, 2)).await;
    let target = Arc::new(Mutex::new(at3));
    let dialed: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = front.local_addr().unwrap();
    let (t, d) = (target.clone(), dialed.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = front.accept().await {
            d.lock().unwrap().push(std::time::Instant::now());
            let to = t.lock().unwrap().clone();
            tokio::spawn(async move {
                if let Ok(mut s) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
                }
            });
        }
    });
    let mut cfg = node_cfg(&e, "c8", "active").await;
    cfg.controller_url = format!("https://{addr}");
    let policy = torngat_agent::backoff::Policy {
        first: Duration::from_millis(100),
        max: Duration::from_millis(200),
        healthy: Duration::from_secs(2),
        refused: Duration::from_millis(1500),
    };
    cfg.reconnect = policy;
    let dir = tempfile::TempDir::new().unwrap();
    let ready = dir.path().join("ready");
    let a = agent(cfg, &torngat_agent::FakeRuntime::default(), ready.clone());
    until("refused", Duration::from_secs(20), || async {
        !events("control protocol refused", "c8").is_empty()
    })
    .await;
    // The controller is updated: the same address now speaks 1.
    *target.lock().unwrap() = e.control.clone();
    let tries = dialed.lock().unwrap().len();
    until("served", Duration::from_secs(10), || async {
        ready.exists()
    })
    .await;
    // At the next try: one connection more, made after the slow wait and within it, the usual
    // wait and 2 s (the refused try's own time).
    let dialed = dialed.lock().unwrap().clone();
    assert_eq!(dialed.len(), tries + 1, "{dialed:?}");
    let gap = dialed[tries] - dialed[tries - 1];
    assert!(
        policy.refused <= gap && gap < policy.refused + policy.max + Duration::from_secs(2),
        "{gap:?}"
    );
    assert_eq!(control_protocol(&e, "c8").await, Some(1));
    a.abort();
    e.store.shutdown().await.unwrap();
}

// ---------- a controller whose answer shares no number ----------

/// A control endpoint that answers `Register` with `answer`, `Sync` with `start` (when set: a
/// `Start` of those numbers, then nothing) and anything else `UNIMPLEMENTED`, and records the path
/// of every call: a controller of another release, as a node sees it.
#[derive(Clone)]
struct Fake {
    answer: RegisterResponse,
    start: Option<Start>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl tonic::server::NamedService for Fake {
    const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
}

struct Answer(RegisterResponse);

impl tonic::server::UnaryService<RegisterRequest> for Answer {
    type Response = RegisterResponse;
    type Future = std::future::Ready<Result<tonic::Response<RegisterResponse>, tonic::Status>>;
    fn call(&mut self, _: tonic::Request<RegisterRequest>) -> Self::Future {
        std::future::ready(Ok(tonic::Response::new(self.0.clone())))
    }
}

/// A `Sync` answered with one `Start`, then held open.
struct Starts(Start);

type Down =
    std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<SyncDown, tonic::Status>> + Send>>;

impl tonic::server::StreamingService<SyncUp> for Starts {
    type Response = SyncDown;
    type ResponseStream = Down;
    type Future = std::future::Ready<Result<tonic::Response<Down>, tonic::Status>>;
    fn call(&mut self, _: tonic::Request<tonic::Streaming<SyncUp>>) -> Self::Future {
        use tokio_stream::StreamExt;
        let first = SyncDown {
            seq: 1,
            msg: Some(Msg::Start(self.0.clone())),
        };
        let down = tokio_stream::once(Ok(first)).chain(tokio_stream::pending());
        std::future::ready(Ok(tonic::Response::new(Box::pin(down) as Down)))
    }
}

type Http<B> = tonic::codegen::http::Request<B>;

impl tower::Service<Http<tonic::body::Body>> for Fake {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Http<tonic::body::Body>) -> Self::Future {
        let path = req.uri().path().to_owned();
        self.calls.lock().unwrap().push(path.clone());
        let answer = self.answer.clone();
        let start = self.start.clone();
        Box::pin(async move {
            if path.ends_with("/Register") {
                let codec =
                    torngat_proto::codec::BoundedCodec::<RegisterResponse, RegisterRequest>::default();
                Ok(tonic::server::Grpc::new(codec)
                    .unary(Answer(answer), req)
                    .await)
            } else if let Some(st) = start.filter(|_| path.ends_with("/Sync")) {
                let codec = torngat_proto::codec::BoundedCodec::<SyncDown, SyncUp>::default();
                Ok(tonic::server::Grpc::new(codec)
                    .streaming(Starts(st), req)
                    .await)
            } else {
                Ok(tonic::Status::unimplemented("fake").into_http())
            }
        })
    }
}

/// Serves `fake` with the test cluster's controller certificate; its address.
async fn serve_fake(e: &Env, fake: Fake) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let config =
        torngat_controller::tls::server_config(e.cert.clone(), Some(e.ca.cert_pem().as_bytes()))
            .unwrap();
    let incoming =
        torngat_controller::tls::incoming(l, config, torngat_controller::CONTROL_HANDSHAKES);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(fake)
            .serve_with_incoming(incoming),
    );
    addr
}

/// One session of the node of `cfg` with the controller at `at`, as the agent runs it; how it
/// ended (within 20 s).
async fn session_with(cfg: &AgentConfig, at: &str) -> torngat_agent::Ended {
    let mut c = cfg.clone();
    c.controller_url = format!("https://{at}");
    let connector = torngat_agent::Connector::new(&c).unwrap();
    let mut storage = torngat_agent::Storage::new(
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::cluster_uid(&c.ca_pem).unwrap(),
    );
    let mut importer =
        torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
    tokio::time::timeout(
        Duration::from_secs(20),
        torngat_agent::session(
            &connector,
            &c,
            &torngat_agent::FakeRuntime::default(),
            &mut storage,
            &mut importer,
            &mut torngat_agent::net::Off,
            &torngat_agent::Kept::default(),
        ),
    )
    .await
    .expect("the session ends")
}

/// Case 10: a controller whose `Register` answer shares no number with the node (or is not of its
/// form): the session ends right after `Register`, before its first heartbeat, its renewal, `Sync`
/// and `Requests`, with the node's own refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_with_a_controller_of_no_common_number_ends_before_its_first_heartbeat() {
    log();
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    for (own, oldest, form) in [(3, 2, false), (1025, 0, true)] {
        let fake = Fake {
            answer: RegisterResponse {
                protocol: own,
                protocol_oldest: oldest,
                ..Default::default()
            },
            start: None,
            calls: Arc::default(),
        };
        let ended = session_with(&cfg, &serve_fake(&e, fake.clone()).await).await;
        assert!(ended.first_set.is_none());
        let err = ended.result.unwrap_err();
        let m = err
            .control_protocol(Speaks::THIS_RELEASE)
            .expect("a refusal for the control protocol");
        assert_eq!(
            matches!(m, torngat_proto::protocol::Mismatch::Form(_)),
            form,
            "{m}"
        );
        // Longer than a heartbeat's random phase (at most its period, 2 s): none came.
        tokio::time::sleep(torngat_agent::HEARTBEAT_EVERY + Duration::from_millis(500)).await;
        assert_eq!(
            *fake.calls.lock().unwrap(),
            ["/torngat.control.v1.Control/Register"],
            "{own} {oldest}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// A session whose `Register` answer shares a number with the node but whose `Start` does not (a
/// controller that changed between the two, as a node sees it): the stream ends before anything
/// is applied, as a refusal of the control protocol, said by the round only: no line "a message
/// from the controller is refused" of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_of_no_common_number_ends_the_session_and_is_said_once() {
    log();
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let fake = Fake {
        answer: RegisterResponse {
            protocol: 1,
            protocol_oldest: 0,
            ..Default::default()
        },
        start: Some(Start {
            history: vec![7],
            stream: 9,
            protocol: 3,
            protocol_oldest: 2,
        }),
        calls: Arc::default(),
    };
    let ended = session_with(&cfg, &serve_fake(&e, fake).await).await;
    assert!(ended.first_set.is_none());
    let err = ended.result.unwrap_err();
    let m = err
        .control_protocol(Speaks::THIS_RELEASE)
        .expect("a refusal for the control protocol");
    assert!(m.node_is_older(), "{m}");
    let generic: Vec<_> = log()
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| {
            ev.message
                .starts_with("a message from the controller is refused")
                && ev
                    .field("error")
                    .is_some_and(|e| e.contains("control protocol"))
        })
        .cloned()
        .collect();
    assert!(generic.is_empty(), "{generic:?}");
    e.store.shutdown().await.unwrap();
}

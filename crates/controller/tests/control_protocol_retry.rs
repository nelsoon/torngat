//! A node refused for its control protocol number (spec 7c, section 9 case 8), read from its log
//! and its connections: it ends its round at the refusing controller, says so once a minute, tries
//! again no sooner than its slow wait, and stops nothing. Alone in its test program, because it
//! installs the process's subscriber to read the agent's log.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Env, env, n, node_cfg};
use torngat_agent::Runtime;
use torngat_api::node::{ControllerList, ListedController, ListedKind, NodeRoles, Role};
use torngat_controller::{Stop, TlsConfig};
use torngat_proto::protocol::Speaks;

/// The messages of the events logged, in order.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.target().starts_with("torngat_agent")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut m = Message(String::new());
        e.record(&mut m);
        self.0.lock().unwrap().push(m.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

impl Log {
    fn count(&self, starts: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.starts_with(starts))
            .count()
    }
}

/// A TCP relay in front of `to` that records when each connection came: how often a node dials it.
async fn relay(to: String) -> (String, Arc<Mutex<Vec<Instant>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            s.lock().unwrap().push(Instant::now());
            let to = to.clone();
            tokio::spawn(async move {
                if let Ok(mut server) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut server).await;
                }
            });
        }
    });
    (addr, seen)
}

/// A controller of the test cluster speaking `s`, on an endpoint of its own; its address.
async fn serve_at(e: &Env, s: Speaks) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(torngat_controller::serve(
        e.ctl.clone().with_control_protocol(s),
        l,
        TlsConfig {
            cert: e.cert.clone(),
            client_ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        },
        Stop::never(),
    ));
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_refused_for_its_number_waits_says_it_once_and_stops_nothing() {
    let log = Log::default();
    tracing::subscriber::set_global_default(log.clone()).unwrap();
    let e = env(Vec::new(), false).await;
    let three = Speaks { own: 3, oldest: 2 };
    let (a, at_a) = relay(serve_at(&e, three).await).await;
    let (b, at_b) = relay(serve_at(&e, three).await).await;
    // What the node kept of an earlier run: its list (both controllers), its fence, its roles.
    let dir = tempfile::TempDir::new().unwrap();
    let list = ControllerList {
        version: ControllerList::VERSION,
        controllers: [(&a, 1), (&b, 2)]
            .into_iter()
            .map(|(addr, id)| ListedController {
                node: n(&format!("m{id}")),
                id,
                kind: ListedKind::Controller,
                address: addr.parse().unwrap(),
                streams: false,
            })
            .collect(),
    };
    torngat_agent::controllers::write_list(dir.path(), &serde_json::to_vec(&list).unwrap())
        .unwrap();
    let fence = torngat_agent::controllers::Fence {
        history: vec![7; 16],
        revision: 42,
    };
    torngat_agent::controllers::write_fence(dir.path(), &fence).unwrap();
    let roles = NodeRoles {
        version: NodeRoles::VERSION,
        roles: BTreeSet::from([Role::Compute]),
        removals: Vec::new(),
    };
    torngat_agent::roles::write(dir.path(), &roles).unwrap();
    let files = || {
        ["controllers.json", "sync-fence.json", "roles.json"]
            .map(|f| std::fs::read(dir.path().join(f)).unwrap())
    };
    let kept = files();
    // An instance it runs.
    let runtime = torngat_agent::FakeRuntime::default();
    let uid = uuid::Uuid::now_v7();
    let inst: torngat_api::compute::Instance = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "vm-1", "uid": uid, "generation": 2,
                     "scope": torngat_api::Scope::Project { org: n("acme"), project: n("web") }},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": common::node_uid("n1"), "phase": "running"},
    }))
    .unwrap();
    runtime.start(&inst, &[]).await.unwrap();

    let mut cfg = node_cfg(&e, "n1", "active").await;
    cfg.controller_url = format!("https://{a}");
    let refused = Duration::from_millis(1500);
    cfg.reconnect = torngat_agent::backoff::Policy {
        first: Duration::from_millis(100),
        max: Duration::from_millis(200),
        healthy: Duration::from_secs(2),
        refused,
    };
    cfg.follow = Some(torngat_agent::controllers::Follow {
        node: "n1".into(),
        dir: dir.path().to_path_buf(),
        own: None,
        loopback: true,
        member: false,
        speaks: torngat_proto::protocol::Speaks::THIS_RELEASE,
    });
    let ready = dir.path().join("ready");
    let agent = tokio::spawn(torngat_agent::run_with(
        cfg,
        runtime.clone(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        torngat_agent::import::QemuImg::default(),
        torngat_agent::net::Off,
        Some(ready.clone()),
    ));
    // Four tries of the controller it dials first.
    let tries = |at: &Arc<Mutex<Vec<Instant>>>| at.lock().unwrap().clone();
    let deadline = Instant::now() + Duration::from_secs(30);
    while tries(&at_a).len().max(tries(&at_b).len()) < 4 {
        assert!(Instant::now() < deadline, "not tried again");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (first, other) = if tries(&at_a).len() >= 4 {
        (tries(&at_a), tries(&at_b))
    } else {
        (tries(&at_b), tries(&at_a))
    };
    // The round ends at the refusal: the other controller of the list is never dialed.
    assert!(other.is_empty(), "{other:?}");
    // No sooner than the slow wait.
    for w in first.windows(2) {
        let gap = w[1] - w[0];
        assert!(gap >= refused, "{gap:?} between two tries");
    }
    // Said once (once a minute), as numbers and the side to update.
    assert_eq!(
        log.count("control protocol refused: this node is not served until it is updated"),
        1
    );
    assert_eq!(log.count("no session with this controller"), 0);
    // Nothing stopped, nothing kept changed, no ready marker; the agent goes on.
    assert!(runtime.running().await.contains(&uid));
    assert_eq!(runtime.starts(uid), 1);
    assert_eq!(files(), kept);
    assert!(!ready.exists());
    assert!(!agent.is_finished());
    agent.abort();
    e.store.shutdown().await.unwrap();
}

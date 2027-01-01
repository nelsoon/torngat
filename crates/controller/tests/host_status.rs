//! A node's host status (`status.host`: OS and platform versions, `/usr` slots, last host
//! update) over `Register`: stored only once `NodeStatus::validate` and the version parse
//! accepted it, refused whole otherwise, and shown by the API as stored.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Env, env, env_with_time, n, node_cfg};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use torngat_agent::{AgentConfig, Kept};
use torngat_api::node::{HostStatus, HostUpdate, Node};
use torngat_proto::API_VERSION;
use torngat_proto::v1::RegisterRequest;
use tower::ServiceExt;

fn host(update: Value) -> Value {
    json!({
        "os_version": "2026.1.0",
        "platform_version": "2026.1.1",
        "slots": {"booted": "a", "a": {"contents": "image", "version": "2026.1.0"},
                  "b": {"contents": "image", "version": "2026.2.0"}},
        "last_update": update,
    })
}

fn failed() -> Value {
    host(json!({"state": "failed", "version": "2026.2.0", "reason": "not_marked_good"}))
}

async fn register(cfg: &AgentConfig, host: Value) -> Result<(), tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: serde_json::to_vec(&json!({"host": host})).unwrap(),
        ..Default::default()
    })
    .await
    .map(|_| ())
}

async fn stored(e: &Env, node: &str) -> (Node, u64) {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap();
    (serde_json::from_slice(&v.value).unwrap(), v.revision)
}

/// `GET /v1/platform/nodes/{node}` on the API, over the controller's store.
async fn api_node(e: &Env, node: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let app = torngat_apiserver::testing::both_sides(torngat_apiserver::testing::state(
        &e.store,
        dir.path(),
    ));
    let req = Request::builder()
        .uri(format!("/v1/platform/nodes/{node}"))
        .extension(torngat_apiserver::testing::admin())
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_host_update_is_stored_and_shown() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, failed()).await.unwrap();
    let (node, _) = stored(&e, "n1").await;
    let h = node.status.host.unwrap();
    assert_eq!(h.os_version.as_deref(), Some("2026.1.0"));
    assert_eq!(
        h.last_update,
        HostUpdate::Failed {
            version: "2026.2.0".into(),
            reason: "not_marked_good".into()
        }
    );
    // The API shows it as stored.
    let v = api_node(&e, "n1").await;
    assert_eq!(v["status"]["host"], failed());

    // Fields the API does not know are not kept.
    let mut extra = failed();
    extra["trusted"] = json!(true);
    extra["last_update"]["by"] = json!("controller");
    register(&cfg, extra).await.unwrap();
    assert_eq!(api_node(&e, "n1").await["status"]["host"], failed());

    // A node that could not tell how its last update went says so, with the rest.
    let unknown = host(json!({"state": "unknown", "reason": "boot_unreadable"}));
    register(&cfg, unknown.clone()).await.unwrap();
    assert_eq!(api_node(&e, "n1").await["status"]["host"], unknown);
    e.store.shutdown().await.unwrap();
}

fn staged(version: &str) -> Value {
    host(json!({"state": "staged", "version": version}))
}

/// A staged update (`torngatd host-update stage` wrote it and the node waits for its restart) is
/// stored and shown as the node sent it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staged_host_update_is_stored_and_shown() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, staged("2026.2.0")).await.unwrap();
    let (node, _) = stored(&e, "n1").await;
    assert_eq!(
        node.status.host.unwrap().last_update,
        HostUpdate::Staged {
            version: "2026.2.0".into()
        }
    );
    assert_eq!(
        api_node(&e, "n1").await["status"]["host"],
        staged("2026.2.0")
    );
    // A write that did not finish is the failed state, with its reason.
    let interrupted =
        host(json!({"state": "failed", "version": "2026.2.0", "reason": "write_interrupted"}));
    register(&cfg, interrupted.clone()).await.unwrap();
    assert_eq!(api_node(&e, "n1").await["status"]["host"], interrupted);
    e.store.shutdown().await.unwrap();
}

/// A staged version that is not newer than the one the node runs contradicts itself: it is
/// stored as `unknown` (`not_accepted`), never as `staged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staged_update_not_newer_than_the_running_version_is_not_accepted() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, staged("2026.2.0")).await.unwrap();
    for version in ["2026.1.0", "2025.9.0"] {
        // The node runs 2026.1.0: the same version (which the API refuses) and an older one (which
        // the shared check refuses) are both kept out.
        register(&cfg, staged(version)).await.unwrap();
        let (node, _) = stored(&e, "n1").await;
        assert_eq!(
            node.status.host,
            Some(HostStatus::unknown("not_accepted")),
            "{version}"
        );
        assert_eq!(
            api_node(&e, "n1").await["status"]["host"],
            json!({"last_update": {"state": "unknown", "reason": "not_accepted"}}),
            "{version}"
        );
        register(&cfg, staged("2026.2.0")).await.unwrap();
        assert_eq!(
            api_node(&e, "n1").await["status"]["host"],
            staged("2026.2.0")
        );
    }
    e.store.shutdown().await.unwrap();
}

/// `Register` with `body` as the node status, as bytes.
async fn register_raw(cfg: &AgentConfig, body: &[u8]) -> Result<(), tonic::Status> {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: body.to_vec(),
        ..Default::default()
    })
    .await
    .map(|_| ())
}

/// A host status the controller does not accept (a state or shape it does not know, or one its
/// check refuses) does not refuse the report: the rest is stored, and the host status is stored as
/// `unknown` (`not_accepted`). One write per `Register`, as for any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_status_that_is_not_accepted_is_stored_as_unknown() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let not_accepted = Some(HostStatus::unknown("not_accepted"));

    let with = |path: &[&str], v: Value| {
        let mut h = failed();
        let mut at = &mut h;
        for p in &path[..path.len() - 1] {
            at = &mut at[*p];
        }
        at[path[path.len() - 1]] = v;
        h
    };
    let bad = [
        // Not version text: control characters, a bidi override, too long, another form.
        with(&["os_version"], json!("2026.1.0\u{1b}[2J")),
        with(&["platform_version"], json!("2026.1.\u{202e}1")),
        with(&["platform_version"], json!("9".repeat(100_000))),
        with(&["platform_version"], json!("2026.1.1-rc1")),
        // Version text, but not a release version (only the shared check's parse refuses these).
        with(&["platform_version"], json!("2026.01.1")),
        with(&["slots", "b", "version"], json!("2026.0.0")),
        // A reason that is not a short token.
        with(
            &["last_update", "reason"],
            json!("ok\nnode n2: update failed"),
        ),
        with(&["last_update", "reason"], json!("x".repeat(33))),
        with(
            &["last_update"],
            json!({"state": "unknown", "reason": "Unknown\u{1b}[2J"}),
        ),
        with(&["last_update"], json!({"state": "unknown"})),
        // Contradictions that would mislead an operator: hiding the failure behind the running
        // version, a failed update older than the running one, a booted slot of another version.
        with(&["last_update", "version"], json!("2026.1.0")),
        with(&["last_update", "version"], json!("2025.9.0")),
        with(&["slots", "booted"], json!("b")),
        with(
            &["last_update"],
            json!({"state": "confirmed", "version": "2026.2.0"}),
        ),
        // A state, a slot or a shape this controller does not know (a newer agent's).
        with(
            &["last_update"],
            json!({"state": "rebooting", "version": "2026.2.0"}),
        ),
        with(&["slots", "b"], json!({"contents": "partial"})),
        with(&["slots", "booted"], json!("c")),
        json!("2026.1.0"),
        json!(42),
        json!([failed()]),
    ];
    let mut watch = e
        .store
        .watch(torngat_store::Prefix::new("platform", ["nodes"]).unwrap());
    for host in &bad {
        let body = json!({"agent_version": "2026.1.1", "host": host});
        register_raw(&cfg, &serde_json::to_vec(&body).unwrap())
            .await
            .unwrap_or_else(|s| panic!("{host}: {s}"));
        let (node, _) = stored(&e, "n1").await;
        assert_eq!(
            node.status.agent_version.as_deref(),
            Some("2026.1.1"),
            "{host}"
        );
        assert_eq!(node.status.host, not_accepted, "{host}");
        // The API shows it as stored.
        assert_eq!(
            api_node(&e, "n1").await["status"]["host"],
            json!({"last_update": {"state": "unknown", "reason": "not_accepted"}}),
            "{host}"
        );
    }
    // Only the first `Register` writes: the others set the same thing aside, so what would be
    // stored is what is stored, and nothing is written.
    let mut writes = 0;
    while let Ok(Ok(ev)) =
        tokio::time::timeout(std::time::Duration::from_millis(500), watch.next()).await
    {
        writes += usize::from(ev.key == key);
    }
    assert_eq!(writes, 1);

    // A valid host status is stored as before, and replaces the unknown one.
    register(&cfg, failed()).await.unwrap();
    assert_eq!(api_node(&e, "n1").await["status"]["host"], failed());
    e.store.shutdown().await.unwrap();
}

/// The host status text the controller parses is at most this long (`MAX_HOST_LEN` in
/// `service.rs`); a longer one is not parsed at all.
const HOST_CAP: usize = 4096;

/// The valid host status as `len` bytes of JSON text, the rest spaces inside it (spaces around a
/// value are not part of its text).
fn spaced(len: usize) -> String {
    let h = failed().to_string();
    format!("{{{}{}", " ".repeat(len - h.len()), &h[1..])
}

/// A host status over the cap is stored as `unknown` (`not_accepted`) and the rest of the report is
/// kept; nothing of it is stored. One exactly at the cap is parsed and accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_host_status_is_stored_as_unknown_without_its_content() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let report = |host: &str| format!(r#"{{"agent_version": "2026.1.1", "host": {host}}}"#);

    // A huge array, and a valid host status padded past the cap with spaces.
    let marker = "MARKER-4f1c";
    let huge = format!("[{}]", format!("\"{marker}\",").repeat(HOST_CAP) + "1");
    let padded = spaced(HOST_CAP + 1);
    for host in [huge, padded] {
        assert!(host.len() > HOST_CAP);
        register_raw(&cfg, report(&host).as_bytes()).await.unwrap();
        let (node, _) = stored(&e, "n1").await;
        assert_eq!(node.status.agent_version.as_deref(), Some("2026.1.1"));
        assert_eq!(node.status.host, Some(HostStatus::unknown("not_accepted")));
        let shown = api_node(&e, "n1").await.to_string();
        assert!(!shown.contains(marker), "{shown}");
        assert!(!shown.contains("not_marked_good"), "{shown}");
    }

    // Exactly at the cap: parsed, accepted.
    let exact = spaced(HOST_CAP);
    assert_eq!(exact.len(), HOST_CAP);
    register_raw(&cfg, report(&exact).as_bytes()).await.unwrap();
    assert_eq!(api_node(&e, "n1").await["status"]["host"], failed());
    e.store.shutdown().await.unwrap();
}

/// Every other field is checked as before: a bad one refuses the whole report, whatever the host
/// status, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_bad_field_still_refuses_the_whole_report() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, failed()).await.unwrap();
    let (before, rev) = stored(&e, "n1").await;
    for body in [
        json!({"agent_version": "v\n", "host": failed()}).to_string(),
        json!({"agent_version": 5, "host": failed()}).to_string(),
        json!({"held_certificate_expire_time": "yesterday", "host": failed()}).to_string(),
        json!({"inventory": {"cpu_model": "x\u{1b}[31m"}, "host": failed()}).to_string(),
        json!({"phase": "flying", "host": failed()}).to_string(),
        // A top-level field twice: refused as before (a JSON value would keep the last one; a
        // key twice inside `host` is refused by its typed decode: `does_not_decode`).
        format!(
            r#"{{"agent_version": "a", "agent_version": "b", "host": {}}}"#,
            failed()
        ),
        "not json".into(),
    ] {
        let Err(s) = register_raw(&cfg, body.as_bytes()).await else {
            panic!("accepted: {body}");
        };
        assert_eq!(s.code(), tonic::Code::InvalidArgument, "{body}: {s}");
        let (after, after_rev) = stored(&e, "n1").await;
        assert_eq!(after_rev, rev, "{body}");
        assert_eq!(after.status, before.status, "{body}");
    }
    e.store.shutdown().await.unwrap();
}

/// A host image tree as the agent reads it: os-release and the platform's extension-release
/// (no disk, no image programs: the boot state stays unknown, which is deterministic).
fn host_tree(platform: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let put = |path: &str, text: &str| {
        let p = t.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put(
        "usr/lib/os-release",
        "VARIANT_ID=torngat-host\nIMAGE_VERSION=2026.1.0\n",
    );
    put(
        "usr/lib/extension-release.d/extension-release.torngat-platform",
        &format!("SYSEXT_VERSION_ID={platform}\n"),
    );
    t
}

/// One agent session with `kept`, as `torngat_agent::run` runs them; ended by aborting it.
fn session(cfg: &AgentConfig, kept: &Kept) -> tokio::task::JoinHandle<()> {
    let (cfg, kept) = (cfg.clone(), kept.clone());
    tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let uid = torngat_agent::cluster_uid(&cfg.ca_pem).unwrap();
        let mut storage = torngat_agent::Storage::new(
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            uid,
        );
        let mut importer =
            torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
        let mut network = torngat_agent::net::Off;
        let runtime = torngat_agent::FakeRuntime::default();
        let _ = torngat_agent::session(
            &connector,
            &cfg,
            &runtime,
            &mut storage,
            &mut importer,
            &mut network,
            &kept,
        )
        .await;
    })
}

/// Runs one session until its refresh finished its first look (the host status, then the full
/// inventory), and returns the writes made to node `n1` meanwhile.
async fn writes_in_one_session(e: &Env, cfg: &AgentConfig, kept: &Kept) -> Vec<Node> {
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let mut watch = e
        .store
        .watch(torngat_store::Prefix::new("platform", ["nodes"]).unwrap());
    let looks = kept.looks();
    let task = session(cfg, kept);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while kept.looks() == looks {
        assert!(tokio::time::Instant::now() < deadline, "no look");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    task.abort();
    let _ = task.await;
    // Every write is published once applied, before the `Register` that made it returns.
    let mut writes = Vec::new();
    while let Ok(Ok(ev)) =
        tokio::time::timeout(std::time::Duration::from_millis(500), watch.next()).await
    {
        if ev.key == key {
            writes.push(serde_json::from_slice(&ev.value.unwrap()).unwrap());
        }
    }
    writes
}

/// `writes`, the first made to `before`, without those that say only that the memory of the machine
/// the test runs on drifted: that of a virtual machine can, every few seconds, and the node then
/// rightly reports it.
fn but_for_the_memory(mut before: Node, mut writes: Vec<Node>) -> Vec<Node> {
    writes.retain(|node| !only_drifted(&std::mem::replace(&mut before, node.clone()), node));
    writes
}

/// Whether `node` differs from `last` in the size of its memory and in nothing else, and that by at
/// most a twentieth on each NUMA node. A drift is what the machine's kernel or its host takes for
/// itself or gives back, far less than that; more, or a size of 0 on either side, is a wrong size
/// that was reported, or the correction of one.
fn only_drifted(last: &Node, node: &Node) -> bool {
    let (old, new) = (&last.status.inventory, &node.status.inventory);
    let near = old.numa_nodes.iter().zip(&new.numa_nodes).all(|(a, b)| {
        let (a, b) = (a.memory_bytes, b.memory_bytes);
        a == b || (a.min(b) > 0 && a.abs_diff(b) <= a.max(b) / 20)
    });
    let mut same = last.status.clone();
    for (numa, now) in same.inventory.numa_nodes.iter_mut().zip(&new.numa_nodes) {
        numa.memory_bytes = now.memory_bytes;
    }
    near && last.status != node.status && same == node.status
}

/// What [`but_for_the_memory`] leaves out is a small drift of the memory alone: a size that was 0 or
/// far off and is put right by a second write is a write that counts, and so is one that changes
/// nothing.
#[test]
fn only_a_small_drift_of_the_memory_is_not_counted() {
    let node = |memory: u64, version: &str| -> Node {
        serde_json::from_value(json!({
            "metadata": {"name": "n1", "uid": uuid::Uuid::from_u128(1), "scope": {"kind": "platform"}},
            "spec": {"roles": []},
            "status": {"agent_version": version, "inventory": {
                "arch": "x86_64",
                "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": memory}]
            }},
        }))
        .unwrap()
    };
    let counted = |a: &Node, b: Node| but_for_the_memory(a.clone(), vec![b]).len();
    let last = node(1000, "1");
    for (memory, version, counts) in [
        (1000, "1", 1),
        (1050, "1", 0),
        (950, "1", 0),
        (1053, "1", 1),
        (949, "1", 1),
        (0, "1", 1),
        (1050, "2", 1),
    ] {
        assert_eq!(
            counted(&last, node(memory, version)),
            counts,
            "{memory} {version}"
        );
    }
    assert_eq!(
        counted(&node(0, "1"), node(1000, "1")),
        1,
        "first reported as 0"
    );
}

/// A session starts with the host status last reported (a controller restarted, the agent kept
/// running): one `Register`, with the same `host`, and nothing more unless it changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnect_sends_the_host_status_once() {
    // A report that failed is sent again by the next session: that nothing changed is only true
    // of reports that were all taken.
    let e = env_with_time().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let tree = host_tree("2026.1.1");
    let kept = Kept::with_host_root(tree.path().to_path_buf());

    // The agent's first session: the host status is in its first `Register`.
    let first = writes_in_one_session(&e, &cfg, &kept).await;
    assert!(!first.is_empty());
    let host = first[0].status.host.clone();
    assert_eq!(
        host.as_ref().and_then(|h| h.platform_version.as_deref()),
        Some("2026.1.1")
    );
    assert!(
        first.iter().all(|n| n.status.host == host),
        "host never missing"
    );

    // A reconnect, nothing changed: its `Register` carries the same host and writes nothing.
    let (before, _) = stored(&e, "n1").await;
    let again = writes_in_one_session(&e, &cfg, &kept).await;
    let again = but_for_the_memory(before, again);
    assert!(again.is_empty(), "{again:?}");

    // A reconnect after the platform changed: the first `Register` still says what was
    // reported (nothing written), then the refresh sends the new one (one write).
    std::fs::write(
        tree.path()
            .join("usr/lib/extension-release.d/extension-release.torngat-platform"),
        "SYSEXT_VERSION_ID=2026.1.2\n",
    )
    .unwrap();
    let (before, _) = stored(&e, "n1").await;
    let changed = writes_in_one_session(&e, &cfg, &kept).await;
    let changed = but_for_the_memory(before, changed);
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(
        changed[0]
            .status
            .host
            .as_ref()
            .and_then(|h| h.platform_version.as_deref()),
        Some("2026.1.2")
    );
    e.store.shutdown().await.unwrap();
}
/// The agent's very first session waits at most `FIRST_HOST_WAIT` (5 s) for the host status:
/// with an image program slower than that, it registers without it, and the refresh sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_first_host_status_does_not_delay_the_first_register() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let tree = host_tree("2026.1.1");
    let program = |name: &str, text: &str| {
        let p = tree.path().join("usr/lib/torngat").join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    };
    // Slower than the first wait, within the programs' own timeout (10 s): not a trial.
    program("trial-boot", "#!/bin/sh\nsleep 7\nexit 1\n");
    program("loader-var", "#!/bin/sh\nexit 1\n");
    let kept = Kept::with_host_root(tree.path().to_path_buf());
    let started = std::time::Instant::now();
    let writes = writes_in_one_session(&e, &cfg, &kept).await;
    assert!(writes.len() >= 2, "{writes:?}");
    assert_eq!(writes[0].status.host, None, "registered without it");
    let last = writes.last().unwrap().status.host.as_ref();
    assert_eq!(
        last.and_then(|h| h.platform_version.as_deref()),
        Some("2026.1.1")
    );
    assert_eq!(last.map(|h| &h.last_update), Some(&HostUpdate::None));
    assert!(started.elapsed() >= std::time::Duration::from_secs(7));
    e.store.shutdown().await.unwrap();
}

/// Longest `decides-nothing` region, in lines between its markers: a marker cannot be moved to
/// exempt more than a small check.
const MAX_REGION_LINES: usize = 20;

/// Where the block whose opening brace is just before `body` closes (the index of its `}`).
fn closing_brace(body: &str) -> Option<usize> {
    let mut depth = 1usize;
    body.char_indices().find_map(|(j, c)| {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(j)
    })
}

/// `text` without its `#[cfg(test)] mod tests { … }` blocks (brace-balanced; the rest is kept).
fn without_test_modules(text: &str, file: &std::path::Path) -> String {
    const START: &str = "#[cfg(test)]\nmod tests {";
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(START) {
        out.push_str(&rest[..i]);
        let body = &rest[i + START.len()..];
        let end = closing_brace(body)
            .unwrap_or_else(|| panic!("{}: unbalanced test module", file.display()));
        rest = &body[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Whether `code` holds a `NodeStatus { … }` (a literal or a pattern) that names `host`: in
/// `NodeStatus { host, .. }` or `NodeStatus { host: h, .. }`.
fn destructures_host(code: &str) -> bool {
    code.match_indices("NodeStatus {").any(|(i, m)| {
        let body = &code[i + m.len()..];
        body[..closing_brace(body).unwrap_or(body.len())]
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == "host")
    })
}

/// In every workspace crate but those that make or show the host status (the agent, the CLI,
/// `api/` itself), `third_party/` included, outside each crate's top-level `tests/` directory (and
/// `target/`), its `#[cfg(test)] mod tests { … }` blocks and `//` comment lines: no code names the
/// host status (`HostStatus`, `HostUpdate`, `HostSlots`, `SlotContents`, `SlotName`, the field
/// `.host`, `"host"`, `/status/host`, `last_update`, `os_version`, `platform_version`, `"slots"`,
/// `/slots`, or `host` inside a `NodeStatus { … }`) except inside `decides-nothing` regions, which
/// are exactly nine, each at most [`MAX_REGION_LINES`] lines: `reported` in
/// `crates/seam/src/node_record.rs`, which lets the serving program write it (#571), and the field in
/// the test of that, `crates/seam/src/tests/node_record.rs`; the shared check
/// (`crates/hostupdate/src/status.rs`) and, in `crates/controller/src/service.rs`,
/// `host_versions`, `accept_host`, the `host` field of `Report` and its line in `Report::split`,
/// and their use in the `Register` handler, and, in `crates/controller/src/level.rs`,
/// `member_release` (read only to hold the cluster level). A new use fails here; it needs a
/// reason, and a change to the "node host status" entry of `docs/SECURITY-NOTES.md`.
#[test]
fn nothing_decides_from_host_status() {
    let names = [
        "HostStatus",
        "HostUpdate",
        "HostSlots",
        "SlotContents",
        "SlotName",
        ".host",
        "\"host\"",
        "/status/host",
        "last_update",
        "os_version",
        "platform_version",
        "\"slots\"",
        "/slots",
    ];
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let skipped = ["api", "crates/agent", "crates/cli"].map(|d| workspace.join(d));
    let crates: Vec<_> = ["crates", "third_party"]
        .iter()
        .flat_map(|d| std::fs::read_dir(workspace.join(d)).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir() && !skipped.contains(p))
        .collect();
    let mut files = Vec::new();
    for krate in &crates {
        let mut dirs = vec![krate.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    if p != krate.join("tests") && p != krate.join("target") {
                        dirs.extend([p]);
                    }
                } else if p.extension().is_some_and(|x| x == "rs") {
                    files.extend([p]);
                }
            }
        }
    }
    assert!(files.len() > 50, "{} files", files.len());
    let mut regions = Vec::new();
    for f in &files {
        let text = without_test_modules(&std::fs::read_to_string(f).unwrap(), f);
        // Only what is outside the regions, and not in comments.
        let mut code = String::new();
        let mut inside: Option<usize> = None;
        for line in text.lines() {
            let t = line.trim_start();
            if t.starts_with("// decides-nothing: begin") {
                assert!(inside.is_none(), "{}: nested region", f.display());
                inside = Some(0);
                regions.extend([f.clone()]);
            } else if t.starts_with("// decides-nothing: end") {
                assert!(inside.is_some(), "{}: end without begin", f.display());
                inside = None;
            } else if let Some(n) = &mut inside {
                *n += 1;
                assert!(
                    *n <= MAX_REGION_LINES,
                    "{}: a region longer than {MAX_REGION_LINES} lines",
                    f.display()
                );
            } else if !t.starts_with("//") {
                code.extend([line, "\n"]);
            }
        }
        assert!(inside.is_none(), "{}: region not closed", f.display());
        for name in names {
            // `.host` as a field, not `.hostname` or `.host_networks`.
            let used = code.match_indices(name).any(|(i, _)| {
                !code[i + name.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
            });
            assert!(!used, "{} names {name}", f.display());
        }
        assert!(
            !destructures_host(&code),
            "{} names host in a NodeStatus",
            f.display()
        );
    }
    let service = workspace.join("crates/controller/src/service.rs");
    let shared = workspace.join("crates/hostupdate/src/status.rs");
    let level = workspace.join("crates/controller/src/level.rs");
    regions.sort();
    let rule = workspace.join("crates/seam/src/node_record.rs");
    let its_test = workspace.join("crates/seam/src/tests/node_record.rs");
    let mut want = vec![shared, level, rule, its_test];
    want.extend(std::iter::repeat_n(service, 5));
    want.sort();
    assert_eq!(regions, want, "the exempt regions");
}

/// The scan's own helpers: a destructuring is seen; only the test block is cut.
#[test]
fn the_scan_sees_destructuring_and_cuts_only_test_blocks() {
    assert!(destructures_host("let NodeStatus { host, .. } = s;"));
    assert!(destructures_host(
        "match s { NodeStatus { phase, host: Some(h), .. } => {} }"
    ));
    assert!(!destructures_host(
        "NodeStatus { phase, ..Default::default() }"
    ));
    assert!(!destructures_host("fn f(host: &str) {}"));
    let p = std::path::Path::new("x.rs");
    let text = "a\n#[cfg(test)]\nmod tests {\n fn t() { x.host }\n}\nb.host\n";
    assert_eq!(without_test_modules(text, p), "a\n\nb.host\n");
}

/// The ready marker (the image's boot check waits for it) is written at the first completed
/// comparison of a run, never before: not after a registration alone, not when the stream ends
/// before its `Compared`. A start of the agent removes one left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ready_marker_is_written_after_the_first_comparison_only() {
    let e = env(Vec::new(), false).await;
    let tree = host_tree("2026.1.1");
    let marker = tree.path().join("run/torngat/ready");
    let kept = Kept::with_ready_file(tree.path().to_path_buf(), marker.clone());

    // A marker of an earlier run is removed at the start.
    torngat_agent::ready::mark(&marker).unwrap();
    kept.clear_ready();
    assert!(!marker.exists());

    // A session whose `Register` is refused (a certificate of the CA for a node not enrolled)
    // leaves none.
    let issued = e.ca.issue_node(&n("ghost")).unwrap();
    let ghost = AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), session(&ghost, &kept))
        .await
        .unwrap()
        .unwrap();
    assert!(!marker.exists(), "written for a refused registration");

    // A node that registers, but whose stream is refused (it used up its openings): the stream
    // ends before its `Compared`, and the marker is not written. (The session ends by itself.)
    let cfg2 = node_cfg(&e, "n2", "active").await;
    let mut client = torngat_agent::connect(&cfg2).await.unwrap();
    // Open streams until the controller refuses one (its allowance per node is used up). The
    // allowance refills one opening per 10 seconds, so what remains time-dependent is that the
    // session below starts within that time of the refusal (a few milliseconds here).
    let mut refused = false;
    for _ in 0..32 {
        if common::sync(&mut client).await.is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused, "the stream openings were never refused");
    tokio::time::timeout(std::time::Duration::from_secs(30), session(&cfg2, &kept))
        .await
        .unwrap()
        .unwrap();
    let registered = e
        .store
        .get(&torngat_controller::keys::node(&n("n2")).unwrap())
        .await
        .unwrap()
        .map(|v| serde_json::from_slice::<Node>(&v.value).unwrap());
    assert!(
        registered.is_some_and(|n| n.status.host.is_some()),
        "the node did not register"
    );
    assert!(!marker.exists(), "written for a stream cut before Compared");

    // An enrolled node's whole stream: written once its comparison is complete, empty.
    let cfg = node_cfg(&e, "n1", "active").await;
    let task = session(&cfg, &kept);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while !marker.exists() {
        assert!(tokio::time::Instant::now() < deadline, "no marker");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    task.abort();
    let _ = task.await;
    assert_eq!(std::fs::metadata(&marker).unwrap().len(), 0);
    e.store.shutdown().await.unwrap();
}

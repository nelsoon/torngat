//! A node's host status (`status.host`: OS and platform versions, `/usr` slots, last host
//! update) over `Register`: stored only once `NodeStatus::validate` and the version parse
//! accepted it, refused whole otherwise, and shown by the API as stored.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Env, env, n, node_cfg};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use torngat_agent::AgentConfig;
use torngat_api::node::{HostUpdate, Node};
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
    let app = torngat_apiserver::router(torngat_apiserver::testing::state(&e.store, dir.path()));
    let req = Request::builder()
        .uri(format!("/v1/platform/nodes/{node}"))
        .header(
            "authorization",
            format!("Bearer {}", torngat_apiserver::testing::TOKEN),
        )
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_host_status_is_refused_whole() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, failed()).await.unwrap();
    let (before, rev) = stored(&e, "n1").await;

    let with = |path: &[&str], v: Value| {
        let mut h = failed();
        let mut at = &mut h;
        for p in &path[..path.len() - 1] {
            at = &mut at[*p];
        }
        at[path[path.len() - 1]] = v;
        h
    };
    for bad in [
        // Not version text: control characters, a bidi override, too long, another form.
        with(&["os_version"], json!("2026.1.0\u{1b}[2J")),
        with(&["platform_version"], json!("2026.1.\u{202e}1")),
        with(&["platform_version"], json!("9".repeat(100_000))),
        with(&["platform_version"], json!("2026.1.1-rc1")),
        // Version text, but not a release version (only the controller's parse refuses these).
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
        // Not the shape at all.
        with(
            &["last_update"],
            json!({"state": "succeeded", "version": "2026.2.0"}),
        ),
        with(&["slots", "booted"], json!("c")),
    ] {
        let s = register(&cfg, bad.clone()).await.unwrap_err();
        assert_eq!(s.code(), tonic::Code::InvalidArgument, "{bad}: {s}");
        // Nothing was written: not the host status, not the rest.
        let (after, after_rev) = stored(&e, "n1").await;
        assert_eq!(after_rev, rev, "{bad}");
        assert_eq!(after.status, before.status, "{bad}");
    }
    e.store.shutdown().await.unwrap();
}

/// Scans every workspace crate but those that make or show the host status (the agent, the CLI,
/// `api/` itself), outside test code (`tests/` directories, `#[cfg(test)] mod tests` blocks) and
/// comments: no code names the host status (its types, the `.host` field, `"host"`, the JSON
/// pointer `/status/host`, `last_update`, `os_version`, `platform_version`, `"slots"` or
/// `/slots`) except inside the `decides-nothing` regions, which are exactly three: the shared
/// check (`crates/hostupdate/src/status.rs`), the controller's `host_versions` and its call in
/// the `Register` handler (`crates/controller/src/service.rs`). A new use fails here; it needs a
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
    let mut dirs: Vec<_> = ["crates", "third_party"]
        .iter()
        .flat_map(|d| std::fs::read_dir(workspace.join(d)).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir() && !skipped.contains(p))
        .collect();
    let mut files = Vec::new();
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if p.is_dir() && !matches!(name, "tests" | "target") {
                dirs.extend([p]);
            } else if name.ends_with(".rs") {
                files.extend([p]);
            }
        }
    }
    assert!(files.len() > 50, "{} files", files.len());
    let mut regions = Vec::new();
    for f in &files {
        let mut text = std::fs::read_to_string(f).unwrap();
        if let Some(i) = text.find("#[cfg(test)]\nmod tests {") {
            text.truncate(i);
        }
        // Only what is outside the regions, and not in comments.
        let mut code = String::new();
        let mut inside = false;
        for line in text.lines() {
            let t = line.trim_start();
            if t.starts_with("// decides-nothing: begin") {
                assert!(!inside, "{}: nested region", f.display());
                inside = true;
                regions.extend([f.clone()]);
            } else if t.starts_with("// decides-nothing: end") {
                assert!(inside, "{}: end without begin", f.display());
                inside = false;
            } else if !inside && !t.starts_with("//") {
                code.extend([line, "\n"]);
            }
        }
        assert!(!inside, "{}: region not closed", f.display());
        for name in names {
            // `.host` as a field, not `.hostname` or `.host_networks`.
            let used = code.match_indices(name).any(|(i, _)| {
                !code[i + name.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
            });
            assert!(!used, "{} names {name}", f.display());
        }
    }
    let service = workspace.join("crates/controller/src/service.rs");
    let shared = workspace.join("crates/hostupdate/src/status.rs");
    regions.sort();
    let mut want = vec![shared, service.clone(), service];
    want.sort();
    assert_eq!(regions, want, "the exempt regions");
}

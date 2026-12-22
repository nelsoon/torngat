//! The agent never logs a volume's key, nor writes it to its files. A test program of its own: the
//! log subscriber is the process's, and takes every line of every crate from the start.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{env, keeping, n, node_cfg, node_uid};
use serde_json::{Value, json};
use torngat_agent::storage::{FakeCrypt, FileDriver};
use torngat_api::Scope;
use torngat_controller::keys;
use torngat_store::{Key, Precondition, Store};
use uuid::Uuid;

const GIB: u64 = 1 << 30;

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

async fn put(store: &Store, key: Key, name: &str, scope: &Scope, spec: Value, status: Value) {
    let o = json!({
        "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": spec, "status": status,
    });
    store
        .put(key, serde_json::to_vec(&o).unwrap(), Precondition::None)
        .await
        .unwrap();
}

async fn until(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Every file under `dir` that holds `what`.
fn files_with(dir: &Path, what: &[u8], out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_with(&path, what, out);
        } else if let Ok(data) = std::fs::read(&path)
            && data.windows(what.len()).any(|w| w == what)
        {
            out.push(path.display().to_string());
        }
    }
}

/// A volume is formatted, opened and grown, each with its key, with every log line of every crate
/// kept, `trace` ones too: none holds the key, as bytes, in hexadecimal or as `Debug` prints
/// bytes, and no file the agent keeps does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_never_logs_or_stores_a_volume_s_key() {
    let log = Log::default();
    let writer = log.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("trace"))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .unwrap();
    let e = env(Vec::new(), false).await;
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let cfg = keeping(&e, node_cfg(&e, "n1", "active").await, "n1");
    let kept = cfg.follow.as_ref().unwrap().dir.clone();
    let (pools, runtime) = (
        FileDriver::new(root.path(), 8 * GIB, false),
        torngat_agent::FakeRuntime::default(),
    );
    tokio::spawn(common::run_on(cfg, runtime, pools, crypt.clone()));
    let scope = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let p = Scope::Platform;
    put(
        &e.store,
        keys::storage_pool(&n("data")).unwrap(),
        "data",
        &p,
        json!({"node": "n1", "driver": "lvm", "source": "data"}),
        json!({"node_uid": node_uid("n1")}),
    )
    .await;
    let types = keys::volume_type(&n("fast")).unwrap();
    let spec = json!({"pools": ["data"]});
    put(&e.store, types, "fast", &p, spec, Value::Null).await;
    put(
        &e.store,
        keys::instance(&scope, &n("web")).unwrap(),
        "web",
        &scope,
        json!({"vcpus": 1, "memory_mib": 64,
               "boot_disk": {"volume_type": "fast", "size_gib": 1}}),
        json!({}),
    )
    .await;
    until("opened", || !crypt.state().open.is_empty()).await;

    // Grown while open: its key is asked for again.
    let vkey = keys::volume(&scope, &n("web-boot")).unwrap();
    loop {
        let v = e.store.get(&vkey).await.unwrap().unwrap();
        let mut o: Value = serde_json::from_slice(&v.value).unwrap();
        o["spec"]["size_gib"] = json!(2);
        let (value, at) = (
            serde_json::to_vec(&o).unwrap(),
            Precondition::Revision(v.revision),
        );
        if e.store.put(vkey.clone(), value, at).await.is_ok() {
            break;
        }
    }
    let uid = {
        let v = e.store.get(&vkey).await.unwrap().unwrap();
        let v: torngat_api::storage::Volume = serde_json::from_slice(&v.value).unwrap();
        v.metadata.uid
    };
    until("its key asked for to grow it", || {
        e.ctl.volume_key_asks(uid) >= 3
    })
    .await;

    let key = crypt.state().formatted.values().next().unwrap().clone();
    assert_eq!(key.len(), 32);
    // The agent's own lines are in the log.
    let text = log.text();
    assert!(text.contains("volume formatted") && text.contains("volume opened"));
    let hex = torngat_pki::hex(&key);
    // As `Debug` prints bytes, without the brackets: a longer list may hold them.
    let listed = format!("{key:?}");
    let listed = listed.trim_matches(['[', ']']);
    for (form, found) in [
        ("raw", log.0.lock().unwrap().windows(32).any(|w| w == key)),
        ("hex", text.to_lowercase().contains(&hex)),
        ("listed", text.contains(listed)),
    ] {
        assert!(!found, "the key is in the log: {form}");
    }
    let mut files = Vec::new();
    files_with(&kept, &key, &mut files);
    files_with(&kept, hex.as_bytes(), &mut files);
    assert!(files.is_empty(), "the key is in {files:?}");
    e.store.shutdown().await.unwrap();
}

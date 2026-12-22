//! Helpers shared by the store's integration tests.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use openraft::Config;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, NodeId, Store, Summary, stored_snapshot};

/// Opens replica `id` in `dir` without making it reachable on `net` yet.
pub async fn open_unregistered(net: &TestNet, dir: &Path, id: NodeId, config: Config) -> Store {
    Store::open(dir, id, config, net.factory(id)).await.unwrap()
}

/// Opens replica `id` in `dir` with the default configuration and registers it on `net`.
pub async fn open(net: &TestNet, dir: &Path, id: NodeId) -> Store {
    let s = open_unregistered(net, dir, id, torngat_store::default_config()).await;
    net.register(id, s.raft().clone());
    s
}

/// Copies the directory `from` (a stopped store) to `to`, file by file, as a plain copy of a
/// closed store would be made.
pub fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Every file under `dir` with its bytes, by path relative to `dir`.
pub fn files(dir: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<std::path::PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Whether replica `id`, gracefully stopped in `dir` (`seen`: its summary) with its applied entry
/// past its log's last one, was stopped between the install of a leader's snapshot and the purge
/// of its log: its stored snapshot is what it applied, and a leader sent it that snapshot on
/// `net`. The first alone proves nothing: a replica also builds snapshots itself, so a log that
/// lost its tail can end before one.
pub async fn stopped_before_purge(net: &TestNet, id: NodeId, dir: &Path, seen: &Summary) -> bool {
    stored_snapshot(dir).await.unwrap() == seen.applied
        && seen.applied.is_some_and(|a| net.sent_snapshot(id, a))
}

pub fn members(ids: &[NodeId]) -> BTreeMap<NodeId, Node> {
    ids.iter().map(|i| (*i, Node::default())).collect()
}

/// The leader that some store in `stores` (other than `exclude`) agrees on, if any.
pub async fn current_leader(stores: &[&Store], exclude: Option<NodeId>) -> Option<NodeId> {
    for s in stores {
        if Some(s.id()) == exclude {
            continue;
        }
        if let Some(l) = s.raft().current_leader().await
            && Some(l) != exclude
            && s.raft().is_leader() == (l == s.id())
        {
            return Some(l);
        }
    }
    None
}

/// Waits (up to 15 s of real time) for a leader other than `exclude`.
pub async fn wait_leader(stores: &[&Store], exclude: Option<NodeId>) -> NodeId {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(l) = current_leader(stores, exclude).await {
            return l;
        }
        assert!(Instant::now() < deadline, "no leader elected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

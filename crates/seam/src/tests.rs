//! The seam's checks and the three operations, in one process (spec-144-step2 10.1 test 2, H2,
//! H3; owner's decisions Q320 a to Q332 a on #144).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::node::Role;
use torngat_members::removal::{self, Removal};
use torngat_store::testnet::TestNet;
use torngat_store::{
    Condition, Key, Operation, Precondition, Prefix, Store, StoreError, Transaction, default_config,
};
use uuid::Uuid;

use super::*;

mod api_callers;
mod customers_write;
pub(crate) mod members;
mod node_record;
mod organization_state;
mod passed_on;
pub(crate) mod project_end;
mod quotas;
mod scheduler_state;
mod scheduling;

/// Where an operation is stored, a format at rest: under its project's names, or the platform. Its
/// key is `ops/operations/` and its resource name without the kind.
#[test]
fn the_operation_keys_known_answer() {
    let id: Uuid = "0193B2A4-5C6D-7E8F-9A0B-1C2D3E4F5A6B".parse().unwrap();
    let web = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    };
    for (scope, key) in [
        (
            web,
            "ops/operations/orgs/acme/projects/web/0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
        ),
        (
            Scope::Platform,
            "ops/operations/platform/0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
        ),
    ] {
        assert_eq!(operation_key(&scope, id).unwrap().as_str(), key);
    }
}

/// Held by a test that reads the log of its own thread. With one subscriber in the process, `tracing`
/// asks only the thread that first reaches a log line whether the line is wanted, and keeps the
/// answer for all threads: another test's thread, without a subscriber, turns the line off. With
/// this one beside the test's own it asks both (#139).
pub(crate) fn second_subscriber() -> tracing::Dispatch {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
}

/// Whether `text` names `word` as a whole word (not a part of a longer name).
pub(crate) fn names(text: &str, word: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(ident)
            && !text[i + word.len()..].chars().next().is_some_and(ident)
    })
}

/// A source scan of the files of `dir` (under the crate), `tests.rs` left out and comments
/// left out: every line that names one of `banned`, and every `torngat_store` path or import
/// (up to its `;`, also over several lines) that names `Store` as a whole word. The files read,
/// and what was found.
pub(crate) fn scan(dir: &str, banned: &[&str]) -> (usize, Vec<String>) {
    let code = code_of(dir);
    let mut found = vec![];
    for (path, code) in &code {
        for line in code.lines() {
            for name in banned.iter().filter(|n| line.contains(**n)) {
                found.extend([format!("{}: names {name}: {line}", path.display())]);
            }
        }
        for (i, _) in code.match_indices("torngat_store::") {
            let import = code[i..].split(';').next().unwrap_or_default();
            if names(import, "Store") {
                found.extend([format!("{}: names Store: {import}", path.display())]);
            }
        }
    }
    (code.len(), found)
}

/// The same files as [`scan`]'s, without comments: every line that names one of `words` as a
/// whole word (so `PlatformKey` is found, also brought in by an import and named bare, and
/// `PlatformKeyOperations` is not).
pub(crate) fn scan_words(dir: &str, words: &[&str]) -> (usize, Vec<String>) {
    let code = code_of(dir);
    let mut found = vec![];
    for (path, code) in &code {
        for line in code.lines() {
            for word in words.iter().filter(|w| names(line, w)) {
                found.extend([format!("{}: names {word}: {line}", path.display())]);
            }
        }
    }
    (code.len(), found)
}

/// The files of `dir` (under the crate), `tests.rs` and the directory of its modules (`tests/`)
/// left out, each without its comment lines; `dir` may be one file too.
fn code_of(dir: &str) -> Vec<(std::path::PathBuf, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    let uncommented = |text: &str| {
        text.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    if dir.is_file() {
        let text = std::fs::read_to_string(&dir).unwrap();
        return vec![(dir, uncommented(&text))];
    }
    let mut code = vec![];
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|n| n == "tests.rs")
            || (path.is_dir() && path.file_name().is_some_and(|n| n == "tests"))
        {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        code.push((path, uncommented(&text)));
    }
    code
}

/// The scan's matcher: a whole word, in a list over several lines; not a longer name.
#[test]
fn the_scan_finds_store_as_a_whole_word() {
    assert!(names("torngat_store::{\n    Key,\n    Store,\n}", "Store"));
    assert!(names("torngat_store::{Key, Store as S}", "Store"));
    assert!(!names(
        "torngat_store::{StoreError, Stored, MyStore}",
        "Store"
    ));
}

/// A store of one node, in `dir`, with itself as leader.
pub(crate) async fn open(dir: &std::path::Path) -> Store {
    let net = TestNet::default();
    let store = Store::open(dir, 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, torngat_store::Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    store
}

pub(crate) fn key(path: &str) -> Key {
    Key::try_from(path.to_string()).unwrap()
}

fn prefix(path: &str) -> Prefix {
    Prefix::from(&key(path))
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn refused<T: std::fmt::Debug>(r: Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Refused(_)))
}

/// Keys the serving program may not write, one per part of the store that the controller program
/// keeps to itself or to its operations (H2): `keys/`, the identities, the boot checks, every part
/// of `platform/raft`, the administrator keys, the level, the TPM vendor roots, a former admin
/// token.
const NOT_WRITABLE: &[&str] = &[
    "keys/platform",
    "keys/recovery",
    "keys/projects/orgs/o",
    "keys/projects/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b",
    "keys/volumes/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b",
    "platform/nodeidentities/n1",
    "platform/bootchecks/n1",
    "platform/raft/members/1",
    "platform/raft/nextid",
    "platform/raft/first",
    "platform/raft/cleared/1",
    "platform/raft/peerkeys/1",
    "platform/raft/recovery",
    "platform/settings/adminkeys",
    "platform/settings/level",
    "platform/settings/tpmroots",
    "platform/settings/admintoken",
];

/// Keys the serving program may not read (H3): key records, the recovery record, the TPM vendor
/// roots, a former admin token.
const NOT_READABLE: &[&str] = &[
    "keys/platform",
    "keys/recovery",
    "keys/projects/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b",
    "keys/volumes/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b",
    "platform/raft/recovery",
    "platform/settings/tpmroots",
    "platform/settings/admintoken",
];

/// Prefixes wider than the read list, or with a key outside it below them: refused, never cut
/// down to what the list holds.
const WIDER: &[&str] = &[
    "keys",
    "keys/volumes",
    "platform",
    "platform/raft",
    "platform/settings",
];

/// S6-N6 (#144 S2-6e): what the scheduling program may write and the serving program may not, since
/// the API went from the latter (#571), and the reverse. Until then a serving program that was taken
/// over wrote nothing more if it reached the scheduling caller's calls as well; now this is what the
/// wall between their two sockets keeps from it (S2-8c).
#[test]
fn what_each_of_the_serving_and_the_scheduling_callers_alone_writes() {
    let alone = |one: &List, other: &List| -> Vec<&str> {
        let not = |w: &&&str| !other.holds_prefix(w);
        one.allowed.iter().filter(not).copied().collect()
    };
    assert_eq!(
        alone(&SCHEDULING_WRITES, &SERVING_WRITES),
        ["network", "ops", "platform/roleremovals"]
    );
    assert_eq!(
        alone(&SERVING_WRITES, &SCHEDULING_WRITES),
        ["platform/synchistory"]
    );
}

/// The lists by whole segments: a key next to a listed one with a longer last segment is not on
/// it; a key under an exception is not either.
#[test]
fn the_lists_go_by_whole_segments() {
    let reads = Caller::Serving.reads();
    assert!(reads.holds_key("platform/nodes/n1") && reads.holds_key("platform/nodes"));
    assert!(!reads.holds_key("platform/nodesx/n1"));
    assert!(!reads.holds_key("platform/raft/recovery"));
    assert!(reads.holds_prefix("platform/raft/members"));
    assert!(!reads.holds_prefix("platform/raft"));
    assert!(!reads.holds_prefix("platform/settings"));
    let writes = Caller::Serving.writes();
    assert!(writes.holds_key("platform/nodes/n1") && !writes.holds_key("platform/nodesx/n1"));
    assert!(!writes.holds_key("platform/settings/adminkeys"));
    assert!(!writes.holds_key("platform/nodeidentities/n1"));
    // The exceptions: the operators' lists have some, the serving program's none.
    let (operators, written) = (Caller::Platform.reads(), Caller::Platform.writes());
    assert!(operators.holds_key("platform/settings/tpm"));
    assert!(!operators.holds_key("platform/settings/tpmroots"));
    assert!(!operators.holds_prefix("platform/settings"));
    assert!(written.holds_key("platform/settings/tpm"));
    assert!(!written.holds_key("platform/settings/adminkeys"));
    // Every key the serving program may write it may read: a write on a condition reads its key.
    for w in SERVING_WRITES.allowed {
        assert!(reads.holds_prefix(w) || reads.holds_key(w), "{w}");
    }
}

/// H2: a put, a delete and a transaction's operation on a key outside the write list are each
/// refused, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_outside_the_list_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    for path in NOT_WRITABLE {
        let k = key(path);
        assert!(
            refused(seam.put(k.clone(), b"x".to_vec(), Precondition::None).await),
            "put {path}"
        );
        assert!(
            refused(seam.delete(k.clone(), Precondition::None).await),
            "delete {path}"
        );
        let txn = Transaction::new(
            vec![],
            vec![Operation::Put {
                key: k.clone(),
                value: b"x".to_vec(),
            }],
        );
        assert!(refused(seam.transact(txn).await), "transact {path}");
        assert_eq!(store.get(&k).await.unwrap(), None, "{path} written");
    }
    // A key there already stays as it is under a delete.
    let k = key("platform/nodeidentities/n1");
    let rev = store
        .put(k.clone(), b"kept".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert!(refused(seam.delete(k.clone(), Precondition::None).await));
    assert_eq!(store.get(&k).await.unwrap().unwrap().revision, rev);
    store.shutdown().await.unwrap();
}

/// A transaction with one operation outside the write list writes nothing, its other operations
/// included; one whose condition is on a key outside the read list is refused too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mixed_transaction_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let allowed = key("platform/nodes/n1");
    let txn = Transaction::new(
        vec![],
        vec![
            Operation::Put {
                key: allowed.clone(),
                value: b"{}".to_vec(),
            },
            Operation::Delete {
                key: key("platform/nodeidentities/n1"),
            },
        ],
    );
    assert!(refused(seam.transact(txn).await));
    let txn = Transaction::new(
        vec![Condition::Absent {
            key: key("keys/volumes/0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b"),
        }],
        vec![Operation::Put {
            key: allowed.clone(),
            value: b"{}".to_vec(),
        }],
    );
    assert!(refused(seam.transact(txn).await));
    assert_eq!(store.get(&allowed).await.unwrap(), None);
    store.shutdown().await.unwrap();
}

/// A transaction whose conditions are on keys the serving program, or the operators', may read but not
/// write (an identity, a role's removal, a boot check), and whose operations are on its write list, is
/// taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conditions_on_readable_keys_are_accepted() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let serving = Seam::serving(store.clone(), None);
    for (seam, node, third) in [
        // A record that is under no rule of its own, as a node's is (`node_record.rs`).
        (
            &serving,
            "platform/storagepools/p1",
            "platform/roleremovals/n1",
        ),
        (
            &serving.for_operators(),
            "platform/nodes/n2",
            "platform/bootchecks/n1",
        ),
    ] {
        let node = key(node);
        let conditions = [
            "platform/nodeidentities/n1",
            third,
            "platform/raft/members/1",
        ];
        let txn = Transaction::new(
            conditions
                .map(|path| Condition::Absent { key: key(path) })
                .into(),
            vec![Operation::Put {
                key: node.clone(),
                value: b"{}".to_vec(),
            }],
        );
        for path in conditions {
            assert!(!seam.caller().writes().holds_key(path), "{path}");
        }
        seam.transact(txn).await.unwrap();
        assert!(store.get(&node).await.unwrap().is_some());
    }
    store.shutdown().await.unwrap();
}

/// H3: a read of a key record (and of the recovery record, the TPM vendor roots, a former admin
/// token) is refused by every reading method; so is a prefix wider than the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_of_a_key_record_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    for path in NOT_READABLE {
        let k = key(path);
        assert!(refused(seam.get(&k).await), "get {path}");
        assert!(
            refused(seam.list(&prefix(path), None, 10).await),
            "list {path}"
        );
        assert!(
            refused(seam.list_within(&prefix(path), None, 10, 10).await),
            "list within {path}"
        );
        assert!(
            refused(seam.read_prefixes(&[prefix(path)]).await),
            "read_prefixes {path}"
        );
        assert!(
            refused(seam.watch_any(vec![prefix(path)]).await),
            "watch {path}"
        );
        assert!(refused(seam.local_get(&k).await), "local_get {path}");
    }
    for path in WIDER {
        let p = prefix(path);
        assert!(refused(seam.list(&p, None, 10).await), "list {path}");
        assert!(refused(seam.list_within(&p, None, 10, 10).await), "{path}");
        assert!(
            refused(seam.read_prefixes(std::slice::from_ref(&p)).await),
            "{path}"
        );
        assert!(refused(seam.watch_any(vec![p]).await), "watch {path}");
    }
    // One prefix refused refuses the read of all of them.
    assert!(refused(
        seam.read_prefixes(&[prefix("platform/nodes"), prefix("keys")])
            .await
    ));
    // What the list holds is read.
    seam.get(&key("platform/nodes/n1")).await.unwrap();
    seam.read_prefixes(&torngat_members::view_prefixes().unwrap())
        .await
        .unwrap();
    // `LocalGet` serves the administrator keys alone, also of what the read list holds, and the API's
    // programs alone (#571).
    let (keys, node) = (key("platform/settings/adminkeys"), key("platform/nodes/n1"));
    for api in [seam.for_operators(), seam.for_customers()] {
        api.local_get(&keys).await.unwrap();
        assert!(refused(api.local_get(&node).await));
    }
    assert!(refused(seam.local_get(&keys).await));
    assert!(refused(seam.local_get(&node).await));
    store.shutdown().await.unwrap();
}

/// What the serving program reads of `platform/raft`: the member view's four parts (Q324 a); no
/// pin and no recovery record in what [`torngat_members::read_view`] gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_view_reads_no_pin_and_no_recovery_record() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let pin = torngat_members::pin_key(1).unwrap();
    let value = torngat_members::peerkeys::encode_pin(&"ab".repeat(32)).unwrap();
    store.put(pin, value, Precondition::Absent).await.unwrap();
    let members = torngat_members::read_view(&Seam::serving(store.clone(), None))
        .await
        .unwrap();
    assert_eq!(members.pin(1), None);
    assert_eq!(
        torngat_members::read(&store).await.unwrap().pin(1),
        Some(&*"ab".repeat(32))
    );
    for p in torngat_members::view_prefixes().unwrap() {
        assert!(
            !p.as_str().starts_with("platform/raft/peerkeys")
                && !p.as_str().starts_with("platform/raft/recovery"),
            "{p:?}"
        );
    }
    store.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// The operations.

const UID: &str = "0b8d3c2a-5b8f-4e0e-9f2a-6c1d2e3f4a5b";

fn volume(uid: Uuid, phase: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": "v1", "scope": {"kind": "platform"}, "uid": uid},
        "spec": {"volume_type": "standard", "size_gib": 1},
        "status": {"phase": phase},
    }))
    .unwrap()
}

/// A wrapped key's record, as `Volume.Key` writes one.
fn key_record() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "scope": {"kind": "platform"}, "name": "v1",
        "project_key": Uuid::nil(), "wrapped": "00ff",
    }))
    .unwrap()
}

async fn key_of(store: &Store, uid: Uuid) -> Option<VolumeKeyRecord> {
    let at = key(&format!("keys/volumes/{uid}"));
    store
        .get(&at)
        .await
        .unwrap()
        .map(|v| serde_json::from_slice(&v.value).unwrap())
}

/// `Volume.DestroyKey` (Q320 a): refused, nothing written, for a volume that is not being deleted
/// or is under another uid; for one being deleted under that uid, the wrapped key is cleared and
/// the record kept; for a volume that is gone, a record without a key is written (none is ever
/// made for that uid again).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_key_needs_a_volume_being_deleted_or_gone() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let uid: Uuid = UID.parse().unwrap();
    let v = key("storage/volumes/v1");
    let at = key(&format!("keys/volumes/{uid}"));
    store
        .put(at.clone(), key_record(), Precondition::Absent)
        .await
        .unwrap();
    let rev = store
        .put(v.clone(), volume(uid, "ready"), Precondition::Absent)
        .await
        .unwrap();
    let scope = torngat_api::Scope::Platform;
    for (value, why) in [
        (volume(uid, "ready"), "not being deleted"),
        (volume(Uuid::new_v4(), "deleting"), "another uid"),
    ] {
        store
            .put(v.clone(), value, Precondition::None)
            .await
            .unwrap();
        match seam.destroy_volume_key(&scope, &n("v1"), uid).await {
            Err(OpError::Refused(_)) => {}
            other => panic!("{why}: {other:?}"),
        }
        assert!(
            key_of(&store, uid).await.unwrap().wrapped.is_some(),
            "{why}"
        );
    }
    assert!(rev > 0);
    store
        .put(v.clone(), volume(uid, "deleting"), Precondition::None)
        .await
        .unwrap();
    seam.destroy_volume_key(&scope, &n("v1"), uid)
        .await
        .unwrap();
    let rec = key_of(&store, uid).await.unwrap();
    assert!(rec.wrapped.is_none() && rec.name == n("v1"));
    // Asked again: nothing changes.
    let before = store.get(&at).await.unwrap().unwrap().revision;
    seam.destroy_volume_key(&scope, &n("v1"), uid)
        .await
        .unwrap();
    assert_eq!(store.get(&at).await.unwrap().unwrap().revision, before);
    // A volume that is gone, whose key record names it: its key is destroyed (as the leader's pass
    // would). One gone with no key record gets no tombstone
    // (`no_tombstone_for_a_uid_whose_volume_is_not_being_deleted`).
    store.delete(v.clone(), Precondition::None).await.unwrap();
    let other = Uuid::new_v4();
    store
        .put(
            key(&format!("keys/volumes/{other}")),
            key_record(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    seam.destroy_volume_key(&scope, &n("v1"), other)
        .await
        .unwrap();
    let rec = key_of(&store, other).await.unwrap();
    assert!(rec.wrapped.is_none() && rec.name == n("v1"));
    // A tombstone where the volume is being deleted and never had a key.
    let third = Uuid::new_v4();
    store
        .put(v.clone(), volume(third, "deleting"), Precondition::None)
        .await
        .unwrap();
    seam.destroy_volume_key(&scope, &n("v1"), third)
        .await
        .unwrap();
    let rec = key_of(&store, third).await.unwrap();
    assert!(rec.wrapped.is_none() && rec.project_key.is_nil());
    store.shutdown().await.unwrap();
}

/// Round 1 (senior review): the key of a live volume is not destroyed when asked under another
/// name, one with no volume record: the key record names its own volume, and that one is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_volume_s_key_is_not_destroyed_under_another_name() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let uid: Uuid = UID.parse().unwrap();
    let at = key(&format!("keys/volumes/{uid}"));
    store
        .put(at.clone(), key_record(), Precondition::Absent)
        .await
        .unwrap();
    store
        .put(
            key("storage/volumes/v1"),
            volume(uid, "ready"),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let before = store.get(&at).await.unwrap().unwrap().revision;
    let r = seam
        .destroy_volume_key(&torngat_api::Scope::Platform, &n("no-such-name"), uid)
        .await;
    assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
    assert!(key_of(&store, uid).await.unwrap().wrapped.is_some());
    assert_eq!(store.get(&at).await.unwrap().unwrap().revision, before);
    store.shutdown().await.unwrap();
}

/// Round 1 (senior review): no tombstone is written for a uid whose volume is not being deleted,
/// asked under its own name or under one with no volume record: a uid without a key record needs
/// its volume present, under that uid, being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_tombstone_for_a_uid_whose_volume_is_not_being_deleted() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let uid: Uuid = UID.parse().unwrap();
    store
        .put(
            key("storage/volumes/v1"),
            volume(uid, "pending"),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let scope = torngat_api::Scope::Platform;
    for name in ["v1", "no-such-name"] {
        let r = seam.destroy_volume_key(&scope, &n(name), uid).await;
        assert!(matches!(r, Err(OpError::Refused(_))), "{name}: {r:?}");
        assert!(key_of(&store, uid).await.is_none(), "{name}");
    }
    // Nor for a uid that no volume has.
    let other = Uuid::new_v4();
    let r = seam.destroy_volume_key(&scope, &n("v2"), other).await;
    assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
    assert!(key_of(&store, other).await.is_none());
    store.shutdown().await.unwrap();
}

/// Not covered, pinned (S2-N7, owner's decision Q330 a): a serving program that writes a volume as
/// being deleted, through its own handle, then asks `Volume.DestroyKey`, has the key destroyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serving_program_that_marks_a_volume_deleting_has_its_key_destroyed() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let uid: Uuid = UID.parse().unwrap();
    store
        .put(
            key(&format!("keys/volumes/{uid}")),
            key_record(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let v = key("storage/volumes/v1");
    store
        .put(v.clone(), volume(uid, "ready"), Precondition::Absent)
        .await
        .unwrap();
    // Its own write, on its list.
    seam.put(v, volume(uid, "deleting"), Precondition::None)
        .await
        .unwrap();
    seam.destroy_volume_key(&torngat_api::Scope::Platform, &n("v1"), uid)
        .await
        .unwrap();
    assert!(key_of(&store, uid).await.unwrap().wrapped.is_none());
    store.shutdown().await.unwrap();
}

fn node(uid: Uuid, phase: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid},
        "spec": {"roles": ["compute"]}, "status": {"phase": phase},
    }))
    .unwrap()
}

fn identity(uid: Uuid) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "spki_sha256": "cd".repeat(32), "key_storage": "file",
        "issue_time": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z",
        "node_uid": uid,
    }))
    .unwrap()
}

fn token() -> torngat_pki::RenewalTokenRecord {
    torngat_pki::RenewalToken::generate(n("n1"))
        .unwrap()
        .record(time::OffsetDateTime::now_utc(), time::Duration::hours(1))
}

/// The operators' program's handle on `store`, for the controller on node `node`: what an
/// administrator asks (#571).
fn operators(store: &Store, node: Option<Name>) -> Seam {
    Seam::serving(store.clone(), node).for_operators()
}

/// `Node.RenewalToken` (Q322 a): refused for a node with no record, one being removed, one with no
/// identity, and for a record that is not one the API makes; otherwise only the token field of
/// the identity changes, and a second token replaces the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_token_is_recorded_only_for_an_enrolled_node() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = operators(&store, None);
    let uid = Uuid::new_v4();
    let (nk, ik) = (key("platform/nodes/n1"), key("platform/nodeidentities/n1"));
    let is_refused = |r: Result<bool, OpError>| matches!(r, Err(OpError::Refused(_)));
    assert!(
        is_refused(
            seam.renewal_token(&n("n1"), token(), crate::Proof::default())
                .await
        ),
        "no record"
    );
    store
        .put(nk.clone(), node(uid, "active"), Precondition::Absent)
        .await
        .unwrap();
    assert!(
        is_refused(
            seam.renewal_token(&n("n1"), token(), crate::Proof::default())
                .await
        ),
        "no identity"
    );
    store
        .put(ik.clone(), identity(uid), Precondition::Absent)
        .await
        .unwrap();
    let mut bad = token();
    bad.secret_sha256 = "not a hash".into();
    assert!(
        is_refused(
            seam.renewal_token(&n("n1"), bad, crate::Proof::default())
                .await
        ),
        "a bad hash"
    );
    let mut long = token();
    long.expire_time =
        long.create_time + time::Duration::seconds(torngat_api::join::MAX_TTL_SECONDS as i64 + 1);
    assert!(
        is_refused(
            seam.renewal_token(&n("n1"), long, crate::Proof::default())
                .await
        ),
        "too long"
    );
    let first = token();
    assert!(
        !seam
            .renewal_token(&n("n1"), first.clone(), crate::Proof::default())
            .await
            .unwrap()
    );
    let stored: torngat_pki::NodeIdentity =
        serde_json::from_slice(&store.get(&ik).await.unwrap().unwrap().value).unwrap();
    let mut without = stored.clone();
    without.renewal_token = None;
    let before: torngat_pki::NodeIdentity = serde_json::from_slice(&identity(uid)).unwrap();
    assert_eq!(without, before, "only the token field changes");
    assert_eq!(stored.renewal_token, Some(first));
    assert!(
        seam.renewal_token(&n("n1"), token(), crate::Proof::default())
            .await
            .unwrap(),
        "replaced"
    );
    store
        .put(nk, node(uid, "decommissioned"), Precondition::None)
        .await
        .unwrap();
    assert!(
        is_refused(
            seam.renewal_token(&n("n1"), token(), crate::Proof::default())
                .await
        ),
        "being removed"
    );
    store.shutdown().await.unwrap();
}

/// The two operations that take what their request was decided from (#556) write only while it
/// holds: with a condition that does not, alone or beside one that does, they answer `ProofMoved`
/// and write nothing; with all that hold they write, and a change of the key they write is still a
/// `Conflict`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_writes_only_while_its_proof_holds() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = operators(&store, None);
    let put = async |at: &str, value: Vec<u8>| {
        let done = store.put(key(at), value, Precondition::None).await;
        done.unwrap()
    };
    let uid = Uuid::new_v4();
    let (state, identity_at) = ("iam/platform/state", "platform/nodeidentities/n1");
    put("platform/nodes/n1", node(uid, "active")).await;
    put(identity_at, identity(uid)).await;
    let level = torngat_members::level::Level::new(2026, 1).unwrap();
    torngat_members::level::write_first(&store, level)
        .await
        .unwrap();
    let old = put(state, b"1".to_vec()).await;
    let now = put(state, b"1".to_vec()).await;
    let at = |revision| Condition::Revision {
        key: key(state),
        revision,
    };
    let absent = |k: &str| Condition::Absent { key: key(k) };
    let written = async || {
        let keys = [identity_at, "platform/settings/level"];
        let mut revisions = Vec::new();
        for k in keys {
            revisions.push(store.get(&key(k)).await.unwrap().unwrap().revision);
        }
        revisions
    };
    let before = written().await;
    let gone = || absent("iam/orgs/o/state");
    for moved in [vec![at(old)], vec![absent(state)], vec![gone(), at(old)]] {
        let proof = crate::Proof::new(moved);
        let token = seam.renewal_token(&n("n1"), token(), proof.clone()).await;
        assert!(matches!(token, Err(OpError::ProofMoved)), "{token:?}");
        let held = seam.set_level_hold(true, proof).await;
        assert!(matches!(held, Err(OpError::ProofMoved)), "{held:?}");
    }
    assert_eq!(written().await, before);
    let proof = crate::Proof::new(vec![gone(), at(now)]);
    // The identity changes between the operation's read and its write: no reason to decide again.
    let (read, go) = store.pause_after_next_get(key(identity_at));
    let meanwhile = async {
        read.await.unwrap();
        put(identity_at, identity(uid)).await;
        go.send(()).unwrap();
    };
    let node = n("n1");
    let asked = seam.renewal_token(&node, token(), proof.clone());
    let (r, ()) = tokio::join!(asked, meanwhile);
    assert!(matches!(r, Err(OpError::Conflict(_))), "{r:?}");
    let before = written().await;
    assert!(
        !seam
            .renewal_token(&n("n1"), token(), proof.clone())
            .await
            .unwrap()
    );
    assert!(seam.set_level_hold(true, proof).await.unwrap().hold);
    let after = written().await;
    assert!(after.iter().zip(&before).all(|(a, b)| a > b), "{after:?}");
    store.shutdown().await.unwrap();
}

/// A storage pool of node `n1`, of id `uid`.
fn pool(uid: Uuid) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": Uuid::new_v4()},
        "spec": {"node": "n1", "driver": "lvm", "source": "vg0"},
        "status": {"node_uid": uid},
    }))
    .unwrap()
}

/// Node `n1` decommissioned, enrolled, with a boot record and an ended removal of `compute`.
async fn removable(store: &Store, uid: Uuid) {
    for (k, v) in [
        ("platform/nodes/n1", node(uid, "decommissioned")),
        ("platform/nodeidentities/n1", identity(uid)),
        ("platform/bootchecks/n1", b"{}".to_vec()),
    ] {
        store.put(key(k), v, Precondition::Absent).await.unwrap();
    }
}

/// The node's four records are gone.
async fn gone(store: &Store) -> bool {
    let mut all = true;
    for k in [
        "platform/nodes/n1",
        "platform/nodeidentities/n1",
        "platform/bootchecks/n1",
        "platform/roleremovals/compute/n1",
    ] {
        all &= store.get(&key(k)).await.unwrap().is_none();
    }
    all
}

/// `Seam::with_node` (#144 S2-6d): a handle made without a node and given one later refuses to
/// remove that node or to make a renewal token for it, as one made with it does, and keeps the
/// operations it was given; the handle it was made from keeps no node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handle_given_its_node_later_refuses_it_as_one_made_with_it() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    removable(&store, Uuid::new_v4()).await;
    let without = operators(&store, None);
    let own = without.clone().with_node(n("n1"));
    assert_eq!(own.node(), Some(&n("n1")));
    assert_eq!(without.node(), None);
    assert!(matches!(
        own.remove_node(&n("n1")).await,
        Err(OpError::Refused(_))
    ));
}

/// `Node.Remove` (Q323 a, Q332 a): refused for the controller's own node, for a node that is not
/// decommissioned and while anything is on it (a pool, a removal of `compute` not over), nothing
/// written; then the identity, the boot record, the record and the removal record go in one
/// write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_removed_only_when_decommissioned_and_empty() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let uid = Uuid::new_v4();
    removable(&store, uid).await;
    let own = operators(&store, Some(n("n1")));
    assert!(matches!(
        own.remove_node(&n("n1")).await,
        Err(OpError::Refused(_))
    ));
    let seam = operators(&store, None);
    store
        .put(
            key("platform/nodes/n1"),
            node(uid, "active"),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(matches!(
        seam.remove_node(&n("n1")).await,
        Err(OpError::Conflict(_))
    ));
    store
        .put(
            key("platform/nodes/n1"),
            node(uid, "decommissioned"),
            Precondition::None,
        )
        .await
        .unwrap();
    let p = key("platform/storagepools/p1");
    store
        .put(p.clone(), pool(uid), Precondition::Absent)
        .await
        .unwrap();
    match seam.remove_node(&n("n1")).await {
        Err(OpError::Holds(left)) => assert_eq!(left, vec!["storage pools"]),
        other => panic!("{other:?}"),
    }
    store.delete(p, Precondition::None).await.unwrap();
    let now = time::OffsetDateTime::now_utc();
    removal::change(&store, &n("n1"), Role::Compute, |_| {
        Some(Removal::open(1, now))
    })
    .await
    .unwrap();
    assert!(matches!(
        seam.remove_node(&n("n1")).await,
        Err(OpError::Holds(_))
    ));
    assert!(!gone(&store).await);
    store
        .delete(
            removal::removal_key(&n("n1"), Role::Compute).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    seam.remove_node(&n("n1")).await.unwrap();
    assert!(gone(&store).await);
    // Asked again: removed already, nothing to do.
    seam.remove_node(&n("n1")).await.unwrap();
    store.shutdown().await.unwrap();
}

/// Not covered, pinned (S2-N7, owner's decision Q330 a): an operators' program that decommissions a
/// node and deletes what is on it, through its own handle, then asks `Node.Remove`, has the node
/// removed. The serving program writes both too, and may not ask the removal (#571).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_program_that_empties_a_node_has_it_removed() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (serving, seam) = (Seam::serving(store.clone(), None), operators(&store, None));
    let uid = Uuid::new_v4();
    removable(&store, uid).await;
    store
        .put(
            key("platform/nodes/n1"),
            node(uid, "active"),
            Precondition::None,
        )
        .await
        .unwrap();
    let p = key("platform/storagepools/p1");
    store
        .put(p.clone(), pool(uid), Precondition::Absent)
        .await
        .unwrap();
    // Its own writes, on its list.
    seam.put(
        key("platform/nodes/n1"),
        node(uid, "decommissioned"),
        Precondition::None,
    )
    .await
    .unwrap();
    seam.delete(p, Precondition::None).await.unwrap();
    let asked = serving.remove_node(&n("n1")).await;
    assert!(
        matches!(asked, Err(OpError::Store(StoreError::Refused(_)))),
        "{asked:?}"
    );
    assert!(!gone(&store).await);
    seam.remove_node(&n("n1")).await.unwrap();
    assert!(gone(&store).await);
    store.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Round 1: the own node, the retries, a project's volume.

/// No renewal token for the controller's own node (the node its handle is made for), however
/// enrolled: `torngatd run` renews its certificate. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_renewal_token_for_the_controller_s_own_node() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let uid = Uuid::new_v4();
    let ik = key("platform/nodeidentities/n1");
    store
        .put(
            key("platform/nodes/n1"),
            node(uid, "active"),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let rev = store
        .put(ik.clone(), identity(uid), Precondition::Absent)
        .await
        .unwrap();
    let own = operators(&store, Some(n("n1")));
    assert_eq!(own.node(), Some(&n("n1")));
    let r = own
        .renewal_token(&n("n1"), token(), crate::Proof::default())
        .await;
    assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
    assert_eq!(store.get(&ik).await.unwrap().unwrap().revision, rev);
    // Another node, through the same handle: recorded.
    let seam = operators(&store, Some(n("n2")));
    assert!(
        !seam
            .renewal_token(&n("n1"), token(), crate::Proof::default())
            .await
            .unwrap()
    );
    store.shutdown().await.unwrap();
}

/// `Node.Remove` reads again when the node's record changed between its reads and its write: once,
/// it then removes the node; every time, it gives up with `Conflict`, nothing deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_changed_during_its_removal_is_read_again() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let uid = Uuid::new_v4();
    removable(&store, uid).await;
    let nk = key("platform/nodes/n1");
    let bump = async || {
        store
            .put(nk.clone(), node(uid, "decommissioned"), Precondition::None)
            .await
            .unwrap();
    };
    let r = operations::remove_between(&store, None, &n("n1"), bump).await;
    assert!(matches!(r, Err(OpError::Conflict(_))), "{r:?}");
    assert!(store.get(&nk).await.unwrap().is_some());
    assert!(
        store
            .get(&key("platform/nodeidentities/n1"))
            .await
            .unwrap()
            .is_some()
    );
    let mut once = true;
    let bump_once = async || {
        if std::mem::take(&mut once) {
            store
                .put(nk.clone(), node(uid, "decommissioned"), Precondition::None)
                .await
                .unwrap();
        }
    };
    operations::remove_between(&store, None, &n("n1"), bump_once)
        .await
        .unwrap();
    assert!(gone(&store).await);
    store.shutdown().await.unwrap();
}

/// `Volume.DestroyKey` reads again when the key record changed between its reads and its write:
/// once, it then destroys the key; every time, it gives up with `Conflict`, the key kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_record_changed_during_its_destruction_is_read_again() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let uid: Uuid = UID.parse().unwrap();
    let at = key(&format!("keys/volumes/{uid}"));
    store
        .put(at.clone(), key_record(), Precondition::Absent)
        .await
        .unwrap();
    store
        .put(
            key("storage/volumes/v1"),
            volume(uid, "deleting"),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let scope = torngat_api::Scope::Platform;
    let bump = async || {
        store
            .put(at.clone(), key_record(), Precondition::None)
            .await
            .unwrap();
    };
    let r = operations::destroy_between(&store, &scope, &n("v1"), uid, bump).await;
    assert!(matches!(r, Err(OpError::Conflict(_))), "{r:?}");
    assert!(key_of(&store, uid).await.unwrap().wrapped.is_some());
    let mut once = true;
    let bump_once = async || {
        if std::mem::take(&mut once) {
            store
                .put(at.clone(), key_record(), Precondition::None)
                .await
                .unwrap();
        }
    };
    operations::destroy_between(&store, &scope, &n("v1"), uid, bump_once)
        .await
        .unwrap();
    assert!(key_of(&store, uid).await.unwrap().wrapped.is_none());
    store.shutdown().await.unwrap();
}

/// The seam's own copy of the volume key paths (the controller's `keys::volume` and
/// `keys::volume_key`) for a project's volume: its record at
/// `storage/orgs/<org>/projects/<project>/volumes/<name>`, its key at `keys/volumes/<uid>`. The key
/// of a project's volume that is live is kept (its record is found there, and read), and once it
/// is being deleted, destroyed; asked as the platform's volume of that name, it is refused (the key
/// record names the project's).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_s_volume_key_is_found_by_the_seam_s_paths() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let uid: Uuid = UID.parse().unwrap();
    let scope = torngat_api::Scope::Project {
        org: n("o1"),
        project: n("p1"),
    };
    let record = serde_json::to_vec(&json!({
        "scope": {"kind": "project", "org": "o1", "project": "p1"}, "name": "v1",
        "project_key": Uuid::new_v4(), "wrapped": "00ff",
    }))
    .unwrap();
    store
        .put(
            key(&format!("keys/volumes/{uid}")),
            record,
            Precondition::Absent,
        )
        .await
        .unwrap();
    let value = |phase: &str| {
        serde_json::to_vec(&json!({
            "metadata": {"name": "v1", "scope": {"kind": "project", "org": "o1", "project": "p1"},
                         "uid": uid},
            "spec": {"volume_type": "standard", "size_gib": 1},
            "status": {"phase": phase},
        }))
        .unwrap()
    };
    let at = key("storage/orgs/o1/projects/p1/volumes/v1");
    store
        .put(at.clone(), value("ready"), Precondition::Absent)
        .await
        .unwrap();
    for asked in [scope.clone(), torngat_api::Scope::Platform] {
        let r = seam.destroy_volume_key(&asked, &n("v1"), uid).await;
        assert!(matches!(r, Err(OpError::Refused(_))), "{asked:?}: {r:?}");
        assert!(key_of(&store, uid).await.unwrap().wrapped.is_some());
    }
    store
        .put(at, value("deleting"), Precondition::None)
        .await
        .unwrap();
    let r = seam
        .destroy_volume_key(&torngat_api::Scope::Platform, &n("v1"), uid)
        .await;
    assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
    seam.destroy_volume_key(&scope, &n("v1"), uid)
        .await
        .unwrap();
    let rec = key_of(&store, uid).await.unwrap();
    assert!(rec.wrapped.is_none() && rec.scope == scope);
    store.shutdown().await.unwrap();
}

/// #144 S2-3a-1: a handle given no operations that sign (a controller without the cluster CA, a
/// test's handle) refuses both, with the refusal the control service gave before
/// (`UNIMPLEMENTED`), and reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handle_without_operations_refuses_them() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let unimplemented = |r: Result<(), OpError>, message: &str| match r {
        Err(OpError::Unimplemented(m)) => assert_eq!(m, message),
        r => panic!("{r:?}"),
    };
    unimplemented(
        seam.renews_certificates(),
        "this controller does not renew certificates",
    );
    unimplemented(
        seam.issues_member_certificates(),
        "this controller does not issue member certificates",
    );
    let r = seam
        .renew_certificate(n("n1"), Uuid::now_v7(), b"csr".to_vec())
        .await
        .map(drop);
    unimplemented(r, "this controller does not renew certificates");
    let r = seam
        .first_certificates(n("n1"), b"cert".to_vec(), b"csr".to_vec(), Vec::new())
        .await
        .map(drop);
    unimplemented(r, "this controller does not issue member certificates");
    // Its `Debug` names its caller only, as before.
    assert_eq!(format!("{seam:?}"), "Seam { caller: Serving, .. }");
    store.shutdown().await.unwrap();
}

/// #144 S2-3a-2: a handle given no operations (a controller without the cluster CA, a test's
/// handle) refuses the join's five, `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume`
/// and `Join.RenewWithToken`, with one refusal (`UNIMPLEMENTED` to the node), and reads
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handle_without_operations_refuses_the_join() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None);
    let unimplemented = |r: Result<(), OpError>| match r {
        Err(OpError::Unimplemented(m)) => assert_eq!(m, "this controller does not enroll nodes"),
        r => panic!("{r:?}"),
    };
    let file_key = FileKeyJoin {
        node: n("n1"),
        token_id: "0123456789abcdef".into(),
        token_secret: Secret::new(b"secret".to_vec()),
        csr_der: b"csr".to_vec(),
        peer: None,
    };
    unimplemented(seam.join_file_key(file_key).await.map(drop));
    let begin = TpmJoin {
        node: n("n1"),
        token_id: "0123456789abcdef".into(),
        token_secret: Secret::new(b"secret".to_vec()),
        csr_der: b"csr".to_vec(),
        ek_cert_der: b"ek".to_vec(),
        ak_public: b"ak".to_vec(),
        node_key_public: b"key".to_vec(),
        root_disk: 0,
    };
    unimplemented(seam.join_begin(begin).await.map(drop));
    let finish = TpmAnswer {
        challenge_id: "c1".into(),
        activated_secret: Secret::new(b"activated".to_vec()),
        certify_attest: b"attest".to_vec(),
        certify_signature: b"signature".to_vec(),
        boot: None,
        peer: None,
    };
    unimplemented(seam.join_finish(finish).await.map(drop));
    unimplemented(
        seam.join_resume(n("n1"), b"csr".to_vec(), None)
            .await
            .map(drop),
    );
    let token = Secret::from("torngatr1.n1.secret".to_owned());
    unimplemented(
        seam.join_renew_with_token(token, b"csr".to_vec(), None)
            .await
            .map(drop),
    );
    store.shutdown().await.unwrap();
}

/// #144 S2-3b: a handle not given the operation that uses the platform key (the API's, a test's)
/// refuses `Volume.Key` (`UNIMPLEMENTED` to a node), counts no write and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handle_without_the_platform_key_s_operation_refuses_a_volume_key() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let before = store.local_dump().unwrap();
    let seam = Seam::serving(store.clone(), None);
    let scope = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let answer = seam
        .volume_key(n("n1"), Uuid::now_v7(), scope, n("v1"), Uuid::now_v7(), 1)
        .await;
    assert_eq!(answer.writes, 0);
    match answer.key {
        Err(OpError::Unimplemented(m)) => {
            assert_eq!(m, "this controller does not give volume keys")
        }
        r => panic!("{r:?}"),
    }
    assert_eq!(store.local_dump().unwrap(), before, "nothing written");
    store.shutdown().await.unwrap();
}

/// #144 S2-3b: `Volume.Key`'s answer shows its count and nothing of its key, neither as hex nor
/// as the numbers a byte array's `Debug` would show; the handle's `Debug` is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_volume_key_s_answer_shows_no_key() {
    let key = torngat_keys::Secret::generate().unwrap();
    let bytes = *key.expose();
    let answer = VolumeKeyAnswer {
        writes: 2,
        key: Ok(key),
    };
    let shown = format!("{answer:?}");
    assert_eq!(
        shown,
        "VolumeKeyAnswer { writes: 2, key: Ok(Secret(<redacted>)) }"
    );
    assert!(!shown.contains(&torngat_pki::hex(&bytes)));
    let numbers = format!("{:?}", &bytes[..4]);
    assert!(!shown.contains(&numbers[1..numbers.len() - 1]));
    // The handle's `Debug` names its caller only, with the operation as without it.
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    struct Never;
    impl PlatformKeyOperations for Never {
        fn volume_key(
            &self,
            _: Name,
            _: Uuid,
            _: torngat_api::Scope,
            _: Name,
            _: Uuid,
            _: u64,
        ) -> KeyFuture<'_> {
            Box::pin(std::future::pending())
        }
    }
    let seam =
        Seam::serving(store.clone(), None).with_platform_key_operations(std::sync::Arc::new(Never));
    assert_eq!(format!("{seam:?}"), "Seam { caller: Serving, .. }");
    store.shutdown().await.unwrap();
}

/// #144 Q364 c: a handle given no operations (a controller without the cluster CA, a test's
/// handle) refuses `Server.Certificate` for either role, with its own refusal, and reads
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handle_without_operations_refuses_the_server_certificate() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let serving = Seam::serving(store.clone(), None);
    for (seam, role) in [
        (&serving, torngat_pki::ServerRole::Controller),
        (&operators(&store, None), torngat_pki::ServerRole::Platform),
    ] {
        match seam.server_certificate(role, b"csr".to_vec()).await {
            Err(OpError::Unimplemented(m)) => {
                assert_eq!(m, "this controller does not sign server certificates");
            }
            r => panic!("{role:?}: {r:?}"),
        }
    }
    store.shutdown().await.unwrap();
}

/// #144 S2-3a-2: the join's arguments and its challenge hide their secrets. The `Debug` of a
/// join token's secret, a renewal token's text and a TPM's activated secret shows none of their
/// bytes, alone or in the request that carries them; nor does the challenge's credential (its
/// two parts), as `TpmChallenge`'s does not. The request's other fields are named, its CSR and
/// the TPM's blobs by their length.
#[test]
fn the_join_s_arguments_hide_their_secrets() {
    let secret = "s3cr3t-j01n-t0k3n";
    let text = "torngatr1.n1.r3n3w4l-s3cr3t";
    let activated = "4ct1v4t3d-s3cr3t";
    let shown = [
        format!("{:?}", Secret::new(secret.as_bytes().to_vec())),
        format!("{:?}", Secret::from(text.to_owned())),
        format!(
            "{:?}",
            FileKeyJoin {
                node: n("n1"),
                token_id: "0123456789abcdef".into(),
                token_secret: Secret::new(secret.as_bytes().to_vec()),
                csr_der: secret.as_bytes().to_vec(),
                peer: Some("192.0.2.1:4000".parse().unwrap()),
            }
        ),
        format!(
            "{:?}",
            TpmJoin {
                node: n("n1"),
                token_id: "0123456789abcdef".into(),
                token_secret: Secret::new(secret.as_bytes().to_vec()),
                csr_der: secret.as_bytes().to_vec(),
                ek_cert_der: secret.as_bytes().to_vec(),
                ak_public: secret.as_bytes().to_vec(),
                node_key_public: secret.as_bytes().to_vec(),
                root_disk: 2,
            }
        ),
        format!(
            "{:?}",
            TpmAnswer {
                challenge_id: "c1".into(),
                activated_secret: Secret::new(activated.as_bytes().to_vec()),
                certify_attest: activated.as_bytes().to_vec(),
                certify_signature: activated.as_bytes().to_vec(),
                boot: Some(BootQuote {
                    quote: activated.as_bytes().to_vec(),
                    signature: activated.as_bytes().to_vec(),
                    pcr7: activated.as_bytes().to_vec(),
                    pcr11: activated.as_bytes().to_vec(),
                    event_log: activated.as_bytes().to_vec(),
                }),
                peer: None,
            }
        ),
        format!(
            "{:?}",
            Challenge {
                challenge_id: "c1".into(),
                id_object: activated.as_bytes().to_vec(),
                encrypted_secret: activated.as_bytes().to_vec(),
                nonce: vec![7; 4],
            }
        ),
    ];
    for s in &shown {
        for (what, bytes) in [("secret", secret), ("text", text), ("activated", activated)] {
            assert!(!s.contains(bytes), "{what} shown: {s}");
            // Nor as the numbers a `Vec<u8>`'s `Debug` would show.
            let numbers = format!("{:?}", &bytes.as_bytes()[..4]);
            let numbers = &numbers[1..numbers.len() - 1];
            assert!(!s.contains(numbers), "{what} shown as numbers: {s}");
        }
    }
    assert!(shown[2].contains("n1") && shown[2].contains("0123456789abcdef"));
    assert!(shown[2].contains("192.0.2.1:4000"), "{}", shown[2]);
    assert!(shown[5].contains("c1"), "{}", shown[5]);
}
// ---------- The handle's two forms (#144 S2-5d) ----------

/// A handle of the first form on `store`, for node `n1`, and the same handle over a socket
/// (`testing::over_socket`): the second form. A value is written at the one key of the local
/// reads, so that both forms read one.
async fn two_forms(store: &Store) -> (Seam, crate::testing::OverSocket) {
    two_forms_of(Seam::serving(store.clone(), Some(n("n1"))), store).await
}

/// [`two_forms`] of the handle `here` on `store`.
async fn two_forms_of(here: Seam, store: &Store) -> (Seam, crate::testing::OverSocket) {
    store
        .put(
            key("platform/settings/adminkeys"),
            b"a value not to be shown".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    let records: torngat_members::leader::Records =
        std::sync::Arc::new(|id| (id == 1).then(|| (n("n1"), "127.0.0.1:7000".parse().unwrap())));
    let over = crate::testing::over_socket(
        here.clone(),
        std::sync::Arc::new(crate::testing::LeaderReads(store.clone())),
        records,
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    (here, over)
}

/// S2-5d S1: on one store, every store call, a watch and the view give the same answers through
/// either form of the handle, and so do `node` and `caller`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_two_forms_of_the_handle_give_the_same_answers() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = two_forms(&store).await;
    let there = &over.seam;
    assert!(here.client().is_none() && there.client().is_some());
    // A watch through each form, opened before the writes.
    let mut watches = [
        here.watch_any(vec![prefix("compute")]).await.unwrap(),
        there.watch_any(vec![prefix("compute")]).await.unwrap(),
    ];
    // Writes through each form, the second form's after the first's.
    for (i, seam) in [&here, there].into_iter().enumerate() {
        let a = key(&format!("compute/{i}/a"));
        let b = key(&format!("compute/{i}/b"));
        let at = seam
            .put(a.clone(), b"1".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        // A precondition that fails, the same in both.
        assert!(matches!(
            seam.put(a.clone(), b"2".to_vec(), Precondition::Absent)
                .await,
            Err(StoreError::PreconditionFailed { .. })
        ));
        let txn = Transaction::new(
            vec![Condition::Revision {
                key: a.clone(),
                revision: at,
            }],
            vec![
                Operation::Put {
                    key: a.clone(),
                    value: b"3".to_vec(),
                },
                Operation::Put {
                    key: b.clone(),
                    value: b"4".to_vec(),
                },
            ],
        );
        seam.transact(txn).await.unwrap();
        seam.delete(b, Precondition::None).await.unwrap();
    }
    // The same groups, in the same order, through both watches.
    let mut groups = [vec![], vec![]];
    for (w, g) in watches.iter_mut().zip(groups.iter_mut()) {
        for _ in 0..6 {
            g.push(w.next_group().await.unwrap());
        }
    }
    assert!(groups[0] == groups[1]);
    // The same reads.
    let k = key("compute/0/a");
    assert!(here.get(&k).await.unwrap() == there.get(&k).await.unwrap());
    assert!(
        here.list(&prefix("compute"), None, 10).await.unwrap()
            == there.list(&prefix("compute"), None, 10).await.unwrap()
    );
    assert!(
        here.read_prefixes(&[prefix("compute")]).await.unwrap()
            == there.read_prefixes(&[prefix("compute")]).await.unwrap()
    );
    // The read of this replica's copy, which the API's programs alone make.
    let (api, api_over) = two_forms_of(operators(&store, None), &store).await;
    let admin = key("platform/settings/adminkeys");
    assert_eq!(
        api.local_get(&admin).await.unwrap(),
        api_over.seam.local_get(&admin).await.unwrap()
    );
    drop(api_over);
    assert_eq!(
        here.confirm_leader_index().await.unwrap(),
        there.confirm_leader_index().await.unwrap()
    );
    here.confirm_leader().await.unwrap();
    there.confirm_leader().await.unwrap();
    let within = Duration::from_secs(5);
    assert_eq!(
        here.confirm_leader_index_within(within, within)
            .await
            .unwrap(),
        there
            .confirm_leader_index_within(within, within)
            .await
            .unwrap()
    );
    // The same view.
    let (v1, v2) = (here.view(), there.view());
    assert_eq!(v1.id(), v2.id());
    assert_eq!(v1.known_leader(), Some(1));
    assert_eq!(v1.known_leader(), v2.known_leader());
    assert_eq!(v1.believes_leader(), v2.believes_leader());
    assert_eq!(v1.votes(), v2.votes());
    assert_eq!(v1.group().leader, v2.group().leader);
    assert_eq!(v1.group().voters, v2.group().voters);
    assert_eq!(v1.election_timeout_max(), v2.election_timeout_max());
    let applied = v1.progress().1;
    let soon = tokio::time::Instant::now() + Duration::from_secs(5);
    assert!(v1.applied_up_to(applied, soon).await && v2.applied_up_to(applied, soon).await);
    assert!(!v1.changes().stopped() && !v2.changes().stopped());
    assert_eq!(here.node(), there.node());
    assert_eq!(here.caller(), there.caller());
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d S2: the second form checks no list itself, and its server's handle refuses what the
/// first form refuses, with the first form's text, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handle_over_the_socket_is_refused_what_the_lists_refuse() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = two_forms(&store).await;
    let there = &over.seam;
    let text = |r: Result<u64, StoreError>| match r {
        Err(StoreError::Refused(m)) => m,
        r => panic!("{r:?}"),
    };
    // A write off the list.
    let off = key("platform/raft/members/9");
    assert_eq!(
        text(
            here.put(off.clone(), b"x".to_vec(), Precondition::None)
                .await
        ),
        text(
            there
                .put(off.clone(), b"x".to_vec(), Precondition::None)
                .await
        )
    );
    // A read of a key record.
    let record = key("keys/volumes/x");
    for r in [here.get(&record).await, there.get(&record).await] {
        assert!(
            matches!(&r, Err(StoreError::Refused(m)) if m == "Serving may not read keys/volumes/x"),
            "{r:?}"
        );
    }
    assert!(refused(there.local_get(&key("platform/nodes/n1")).await));
    assert!(refused(there.watch_any(vec![prefix("keys")]).await));
    // A mixed transaction: one key off the list refuses the whole of it.
    let mixed = || {
        Transaction::new(
            vec![],
            vec![
                Operation::Put {
                    key: key("compute/x"),
                    value: b"1".to_vec(),
                },
                Operation::Put {
                    key: key("platform/settings/level"),
                    value: b"1".to_vec(),
                },
            ],
        )
    };
    assert_eq!(
        text(here.transact(mixed()).await),
        text(there.transact(mixed()).await)
    );
    assert!(store.get(&off).await.unwrap().is_none());
    assert!(store.get(&key("compute/x")).await.unwrap().is_none());
    drop(over);
    store.shutdown().await.unwrap();
}
/// Operations that sign, as a test gives them: each answers "a fake".
struct Signs;

fn a_fake<T>() -> OpFuture<'static, T> {
    Box::pin(async { Err(OpError::Invalid("a fake".into())) })
}

impl Operations for Signs {
    fn renew_certificate(&self, _: Name, _: Uuid, _: Vec<u8>) -> OpFuture<'_, Certificate> {
        a_fake()
    }
    fn first_certificates(
        &self,
        _: Name,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
    ) -> OpFuture<'_, FirstCertificates> {
        a_fake()
    }
    fn join_file_key(&self, _: FileKeyJoin) -> OpFuture<'_, Certificate> {
        a_fake()
    }
    fn join_begin(&self, _: TpmJoin) -> OpFuture<'_, Challenge> {
        a_fake()
    }
    fn join_finish(&self, _: TpmAnswer) -> OpFuture<'_, Certificate> {
        a_fake()
    }
    fn join_resume(&self, _: Name, _: Vec<u8>, _: Option<SocketAddr>) -> OpFuture<'_, Certificate> {
        a_fake()
    }
    fn join_renew_with_token(
        &self,
        _: Secret,
        _: Vec<u8>,
        _: Option<SocketAddr>,
    ) -> OpFuture<'_, Certificate> {
        a_fake()
    }
    fn server_certificate(
        &self,
        _: torngat_pki::ServerRole,
        _: Vec<u8>,
    ) -> OpFuture<'_, Certificate> {
        a_fake()
    }
}

impl PlatformKeyOperations for Signs {
    fn volume_key(&self, _: Name, _: Uuid, _: Scope, _: Name, _: Uuid, _: u64) -> KeyFuture<'_> {
        Box::pin(async {
            VolumeKeyAnswer {
                writes: 0,
                key: Err(OpError::Invalid("a fake".into())),
            }
        })
    }
}

impl BackupOperations for Signs {
    fn make_backup(&self) -> BackupFuture<'_> {
        Box::pin(async { Err(OpError::Invalid("a fake".into())) })
    }
}

fn is_fake<T>(r: &Result<T, OpError>) -> bool {
    matches!(r, Err(OpError::Invalid(m)) if m == "a fake")
}

/// S2-5d S3: the second form takes no operation of its own: `with_operations` and the two others
/// return it unchanged (its server's handle has none, so each is refused there with the first
/// form's text), and whether it signs follows what `Describe` said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handle_over_the_socket_takes_no_operations_of_its_own() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, over) = two_forms(&store).await;
    let signs = std::sync::Arc::new(Signs);
    let there = over
        .seam
        .clone()
        .with_operations(signs.clone())
        .with_platform_key_operations(signs.clone())
        .with_backup_operations(signs.clone());
    let unimplemented = |r: Result<(), OpError>, text: &str| {
        assert!(
            matches!(&r, Err(OpError::Unimplemented(m)) if m == text),
            "{r:?}"
        );
    };
    unimplemented(there.renews_certificates(), operations::NO_RENEWAL);
    unimplemented(
        there.issues_member_certificates(),
        operations::NO_MEMBER_CERTIFICATES,
    );
    let renewed = there
        .renew_certificate(n("n2"), Uuid::nil(), vec![1])
        .await
        .map(drop);
    unimplemented(renewed, operations::NO_RENEWAL);
    let key = there
        .volume_key(
            n("n2"),
            Uuid::nil(),
            Scope::Platform,
            n("v"),
            Uuid::nil(),
            1,
        )
        .await;
    assert_eq!(key.writes, 0);
    unimplemented(key.key.map(drop), operations::NO_VOLUME_KEYS);
    drop(over);
    let (_here, over) = two_forms_of(operators(&store, None), &store).await;
    let there = over.seam.clone().with_backup_operations(signs.clone());
    unimplemented(there.make_backup().await.map(drop), operations::NO_BACKUPS);
    drop(over);
    // A server whose handle has them: `Describe` says it signs, and each crosses to it.
    let here = Seam::serving(store.clone(), Some(n("n1")))
        .with_operations(signs.clone())
        .with_platform_key_operations(signs.clone())
        .with_backup_operations(signs);
    let backup = two_forms_of(here.for_operators(), &store).await;
    assert!(is_fake(&backup.1.seam.make_backup().await));
    drop(backup);
    let signing = crate::testing::over_socket(
        here,
        std::sync::Arc::new(crate::testing::LeaderReads(store.clone())),
        std::sync::Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    let there = &signing.seam;
    assert!(there.renews_certificates().is_ok());
    assert!(there.issues_member_certificates().is_ok());
    assert!(is_fake(
        &there.renew_certificate(n("n2"), Uuid::nil(), vec![1]).await
    ));
    let key = there
        .volume_key(
            n("n2"),
            Uuid::nil(),
            Scope::Platform,
            n("v"),
            Uuid::nil(),
            1,
        )
        .await;
    assert!(is_fake(&key.key));
    drop(signing);
    store.shutdown().await.unwrap();
}

/// #144 S2-6e, review round 1: describing itself to the scheduling program, whose list holds no
/// certificate operation, is no refusal and logs none (it says that it does not sign); the
/// operation asked for by that caller is refused, and logged.
#[tokio::test]
async fn a_description_is_no_refusal_and_a_refusal_is_logged() {
    #[derive(Clone, Default)]
    struct Logged(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    // This test's runtime runs on this thread alone, its server included.
    let _second = second_subscriber();
    let _on = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let refusals = || {
        let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
        text.matches("a call outside the caller's list was refused")
            .count()
    };
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let here = Seam::scheduling(store.clone()).with_operations(std::sync::Arc::new(Signs));
    // Another test's refusal, on a thread without a subscriber, reaches the log line first.
    let elsewhere = here.clone();
    let refused = std::thread::spawn(move || elsewhere.renews_certificates().is_err());
    assert!(refused.join().unwrap());
    let over = crate::testing::over_socket(
        here.clone(),
        std::sync::Arc::new(crate::testing::LeaderReads(store.clone())),
        std::sync::Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    assert!(!over.seam.client().unwrap().signs());
    assert_eq!(refusals(), 0, "a description logged as a refusal");
    assert!(matches!(
        here.renews_certificates(),
        Err(OpError::Store(StoreError::Refused(_)))
    ));
    assert_eq!(refusals(), 1);
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d S4: `Debug` of the handle shows its caller only, in both forms; a local read shows no
/// value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_handle_shows_its_caller_only_in_both_forms() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = two_forms(&store).await;
    for seam in [&here, &over.seam] {
        assert_eq!(format!("{seam:?}"), "Seam { caller: Serving, .. }");
    }
    drop(over);
    let (here, over) = two_forms_of(operators(&store, None), &store).await;
    for seam in [&here, &over.seam] {
        assert_eq!(format!("{seam:?}"), "Seam { caller: Platform, .. }");
    }
    let admin = key("platform/settings/adminkeys");
    for read in [
        here.local_get(&admin).await.unwrap(),
        over.seam.local_get(&admin).await.unwrap(),
    ] {
        let shown = format!("{read:?}");
        let value = read.into_stale_value().unwrap().value;
        assert!(shown.contains("value_present: true"), "{shown}");
        assert!(
            shown.contains(&format!("value_len: Some({})", value.len())),
            "{shown}"
        );
        assert!(
            !shown.contains(&*String::from_utf8_lossy(&value)),
            "{shown}"
        );
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d S5: through `Seam::view`, the second form without a connection knows no leader, does
/// not lead and does not vote; its changes wake when the connection is lost and when it is back;
/// Raft did not stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_connection_the_handle_s_view_knows_no_leader() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let view = over.seam.view();
    let mut changes = view.changes();
    assert_eq!(view.known_leader(), Some(1));
    over.stop_server().await;
    let wait = Duration::from_secs(20);
    tokio::time::timeout(wait, async {
        while view.known_leader().is_some() {
            assert!(changes.changed().await);
        }
    })
    .await
    .unwrap();
    assert!(!view.believes_leader() && !view.votes());
    assert!(!changes.stopped());
    over.start_server();
    tokio::time::timeout(wait, async {
        while view.known_leader().is_none() {
            assert!(changes.changed().await);
        }
    })
    .await
    .unwrap();
    assert!(view.believes_leader() && view.votes());
    assert!(!changes.stopped());
    drop(over);
    store.shutdown().await.unwrap();
}

/// The answer of a get through `over`'s handle once its client connected again after a cut (a
/// call sent before the client saw the cut is `Unavailable`, an unknown outcome), or the first
/// one sent once the client met a fault (a refusal is `Unavailable` too): at most 20 s.
async fn after_cut(
    over: &crate::testing::OverSocket,
) -> Result<Option<torngat_store::Versioned>, StoreError> {
    let client = over.seam.client().unwrap().clone();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match over.seam.get(&key("compute/a")).await {
                Err(StoreError::Unavailable) if client.fault().is_none() => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                r => return r,
            }
        }
    })
    .await
    .unwrap()
}

/// #144 S2-6b, S6-N3, Q519 a (fails first: a connection made again took any run): a client whose
/// controller program was started again (the same store, another run) meets a fault its program
/// ends on, `Fault::OtherRun`, at its next call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_to_another_run_is_a_fault() {
    use crate::client::Fault;
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    over.seam.get(&key("compute/a")).await.unwrap();
    over.stop_server().await;
    over.start_another_run();
    assert!(after_cut(&over).await.is_err());
    match client.fault() {
        Some(Fault::OtherRun(m)) => assert!(m.starts_with("another run: "), "{m}"),
        f => panic!("{f:?}"),
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// #144 S2-6b, S6-N3: a client whose controller program's server was stopped and started again
/// as the same run (the same program) connects again and goes on, with no fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_to_the_same_run_goes_on() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    over.seam.get(&key("compute/a")).await.unwrap();
    over.stop_server().await;
    over.start_server();
    assert!(after_cut(&over).await.is_ok());
    assert_eq!(client.fault(), None);
    drop(over);
    store.shutdown().await.unwrap();
}

/// The fault `client` meets, within 20 s, with no call made: its view's stream meets it.
async fn fault_met(client: &crate::client::Client) -> crate::client::Fault {
    let mut faulted = client.faulted();
    let met = tokio::time::timeout(Duration::from_secs(20), faulted.wait_for(Option::is_some));
    met.await.expect("no fault met").unwrap().clone().unwrap()
}

/// #144 S2-6e, S6-N3, Q519 a (fails first: the client tried again for ever): once `Describe`
/// answered, nobody listening on the socket is a fault its program ends on: the controller
/// program ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_listening_once_connected_is_a_fault() {
    use crate::client::Fault;
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    assert_eq!(client.fault(), None);
    over.end_server().await;
    assert_eq!(fault_met(&client).await, Fault::NoServer);
    drop(over);
    store.shutdown().await.unwrap();
}

/// #144 S2-6e: a socket bound and dropped before it was served (a controller program started
/// again whose start failed) resets the connections waiting on it; the client then finds nobody
/// listening, a fault, and does not wait on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socket_dropped_unserved_is_a_fault() {
    use crate::client::Fault;
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    // Bound over the server's, so that the client never finds the path empty before it.
    let next = over.socket().with_extension("next");
    let unserved = std::os::unix::net::UnixListener::bind(&next).unwrap();
    std::fs::rename(&next, over.socket()).unwrap();
    over.end_server().await;
    // The client's connection, taken from the queue here to know that it came.
    let taken = tokio::task::spawn_blocking(move || {
        let (c, _) = unserved.accept().unwrap();
        (c, unserved)
    });
    let taken = tokio::time::timeout(Duration::from_secs(20), taken).await;
    assert_eq!(client.fault(), None);
    std::fs::remove_file(over.socket()).unwrap();
    drop(taken);
    assert_eq!(fault_met(&client).await, Fault::NoServer);
    drop(over);
    store.shutdown().await.unwrap();
}

/// #144 S2-6e: before `Describe` answered, nobody listening is no fault: the serving program
/// waits for its controller program and tries again.
#[tokio::test]
async fn nobody_listening_before_the_first_answer_is_no_fault() {
    use crate::client::{Client, Config, ConnectError};
    let dir = TempDir::new().unwrap();
    let r = Client::connect(Config {
        path: dir.path().join("seam.sock"),
        server_uid: rustix::process::geteuid().as_raw(),
        caller: Caller::Serving,
    })
    .await;
    assert!(matches!(r, Err(ConnectError::Unavailable(_))), "{r:?}");
}

/// #144 S2-6e: since when a client is connected without a break: nothing while it is not, and a
/// later instant once it is again, so that what listens through it counts nothing it missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_is_connected_since_its_last_break() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    let first = client.connected_since().unwrap();
    // A new view of the same stream keeps it.
    over.seam
        .put(key("compute/since"), b"v".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(client.connected_since(), Some(first));
    over.stop_server().await;
    let until = async |there: bool| {
        tokio::time::timeout(Duration::from_secs(20), async {
            while client.connected_since().is_some() != there {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    until(false).await;
    let broken = std::time::Instant::now();
    over.start_server();
    until(true).await;
    assert!(client.connected_since().unwrap() > broken);
    drop(over);
    store.shutdown().await.unwrap();
}

/// #144 S2-5d-1 review, M1: a client that finds another store behind its socket (the controller
/// program came back restored, or joined again) meets a fault its program ends on: it can be
/// awaited (`Client::faulted`), the view's stream is not made again, and the view's changes end.
/// The path of the socket is never empty between the two stores: the client, which tries again by
/// itself, would find nobody listening there, a fault of its own
/// (`nobody_listening_once_connected_is_a_fault`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_finds_another_store_stops_following_it() {
    use crate::client::Fault;
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, mut over) = two_forms(&store).await;
    let client = over.seam.client().unwrap().clone();
    let mut changes = over.seam.view().changes();
    let mut faulted = client.faulted();
    assert_eq!(client.fault(), None);
    over.stop_server().await;
    // Another store behind the same socket, the same run of its controller program: only the
    // store differs.
    over.start_another_store(torngat_store::ClusterUid::from_bytes([8; 16]));
    let wait = Duration::from_secs(20);
    tokio::time::timeout(wait, faulted.wait_for(Option::is_some))
        .await
        .unwrap()
        .unwrap();
    let met = client.fault();
    assert!(matches!(met, Some(Fault::OtherStore(_))), "met: {met:?}");
    // No view any more: its changes end, and its stream is not made again.
    tokio::time::timeout(wait, async { while changes.changed().await {} })
        .await
        .unwrap();
    // Its task ends at its next step after the changes end.
    tokio::time::timeout(wait, async {
        while client.following() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(over.seam.view().known_leader(), None);
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d round 1: a fault met by a call, while the view's stream still delivers, ends the view at
/// once: no leader is believed after it, and the stream is not followed any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fault_met_by_a_call_ends_the_client_s_view() {
    use crate::client::Fault;
    let root = TempDir::new().unwrap();
    let store = open(root.path()).await;
    let over = crate::testing::over_socket(
        Seam::serving(store.clone(), None),
        std::sync::Arc::new(crate::testing::LeaderReads(store.clone())),
        std::sync::Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    let client = over.seam.client().unwrap().clone();
    let wait = Duration::from_secs(20);
    tokio::time::timeout(wait, async {
        while over.seam.view().known_leader().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let mut changes = over.seam.view().changes();
    client.raise(Fault::Version("protocol 9".into()));
    tokio::time::timeout(wait, async { while changes.changed().await {} })
        .await
        .unwrap();
    assert_eq!(over.seam.view().known_leader(), None);
    // Its task ends at its next step after the changes end.
    tokio::time::timeout(wait, async {
        while client.following() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d round 2: only a lost answer (`Store(Unavailable)`) is asked again (Q450 b). The other
/// unknown outcomes (`Closed`, `Raft`, `Io`) and `OpError::Unavailable` are not, on purpose.
#[test]
fn only_a_store_that_did_not_answer_is_a_lost_answer() {
    assert!(OpError::Store(StoreError::Unavailable).is_lost_answer());
    for e in [
        OpError::Store(StoreError::Closed),
        OpError::Store(StoreError::Raft("raft stopped".into())),
        OpError::Store(StoreError::Io(std::io::Error::other("disk"))),
        OpError::Unavailable("no answer now".into()),
    ] {
        assert!(!e.is_lost_answer(), "{e:?}");
    }
}

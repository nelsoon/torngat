//! What the customers' caller writes of an instance, a volume, an image or a network (#571): on the
//! exact state of its key, what its key says, its uid kept, and a new one with a uid it was given.
//! Both forms of the handle.

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::{Name, Scope};
use torngat_store::{
    Condition, Key, KeyError, Operation, Precondition, Store, StoreError, Transaction,
};
use uuid::Uuid;

use super::api_callers::forms;
use super::project_end::{keep_the_log, logged_by};
use super::{n, open, refused};
use crate::record::{image_key, instance_key, network_key, volume_key};
use crate::{Caller, Seam};

/// One of the four kinds: what builds its key, and a spec.
pub(super) struct Kind(fn(&Scope, &Name) -> Result<Key, KeyError>, Value);

pub(super) fn kinds() -> [Kind; 4] {
    let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
    [
        Kind(instance_key, json!({"vcpus": 1, "memory_mib": 64})),
        Kind(volume_key, json!({"volume_type": "fast", "size_gib": 1})),
        Kind(image_key, json!({"source": source, "volume_type": "fast"})),
        Kind(network_key, json!({"private": {"cidr": "10.0.0.0/24"}})),
    ]
}

fn project(org: &str) -> Scope {
    Scope::Project {
        org: n(org),
        project: n("web"),
    }
}

impl Kind {
    pub(super) fn key(&self, name: &str) -> Key {
        self.0(&project("acme"), &n(name)).unwrap()
    }

    /// The record `name` of `acme/web` with `uid`, made at the start of 2026, its metadata
    /// changed by `with`.
    fn record(&self, name: &str, uid: Uuid, with: Value) -> Vec<u8> {
        let mut metadata = json!({"name": name, "scope": project("acme"), "uid": uid,
            "generation": 1, "create_time": "2026-01-01T00:00:00Z"});
        for (field, value) in with.as_object().unwrap() {
            metadata[field] = value.clone();
        }
        serde_json::to_vec(&json!({"metadata": metadata, "spec": self.1})).unwrap()
    }

    pub(super) fn new_record(&self, name: &str, uid: Uuid) -> Vec<u8> {
        self.record(name, uid, json!({}))
    }

    /// Stores the record `name` behind the seam's back; its uid and its revision.
    async fn stored(&self, store: &Store, name: &str) -> (Uuid, u64) {
        let uid = Uuid::now_v7();
        let record = self.record(name, uid, json!({}));
        let put = store.put(self.key(name), record, Precondition::None);
        (uid, put.await.unwrap())
    }

    pub(super) async fn make(&self, seam: &Seam, name: &str, uid: Uuid) -> Result<u64, StoreError> {
        let record = self.record(name, uid, json!({}));
        seam.put(self.key(name), record, Precondition::Absent).await
    }
}

pub(super) async fn issued(seam: &Seam) -> Uuid {
    seam.fresh_uid().await.unwrap().uid()
}

fn not_issued(answer: &Result<u64, StoreError>) -> bool {
    matches!(answer, Err(StoreError::UidNotIssued))
}

fn on(key: &Key, revision: u64) -> Condition {
    Condition::Revision {
        key: key.clone(),
        revision,
    }
}

/// The uid of a network or a machine of the platform's own organization, of a platform image, of a
/// node, or one of its own making: a create that says one is refused and writes nothing, also at a
/// name that is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_caller_makes_nothing_with_a_uid_it_was_not_given() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    for kind in &kinds() {
        kind.stored(&store, "taken").await;
        for of in [project("system"), Scope::Platform] {
            let uid = Uuid::now_v7();
            let theirs = kind.record("theirs", uid, json!({"scope": of}));
            let at = kind.0(&of, &n("theirs")).unwrap();
            store.put(at, theirs, Precondition::None).await.unwrap();
            let before = store.op_counts().1;
            for seam in [&here, &over.seam] {
                for name in ["a", "taken"] {
                    let made = kind.make(seam, name, uid).await;
                    assert!(not_issued(&made), "{name}: {made:?}");
                }
            }
            assert_eq!(store.op_counts().1, before, "nothing was sent");
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A uid that was given makes one object. A create that a condition refused gives it back; one that is
/// refused among a transaction's writes uses none of the others'.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_uid_that_was_given_makes_one_object() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    for (seam, form) in [(&here, "here"), (&over.seam, "over")] {
        for kind in &kinds() {
            let [first, second, third, taken] =
                ["a", "b", "c", "taken"].map(|name| format!("{name}-{form}"));
            kind.stored(&store, &taken).await;
            let uid = issued(seam).await;
            let made = kind.make(seam, &taken, uid).await;
            let conflict = matches!(made, Err(StoreError::PreconditionFailed { .. }));
            assert!(conflict, "{made:?}");

            let create = |name: &str, uid| {
                let (key, value) = (kind.key(name), kind.record(name, uid, json!({})));
                let absent = Condition::Absent { key: key.clone() };
                (absent, Operation::Put { key, value })
            };
            let both = |other| {
                let made = [create(&first, uid), create(&second, other)];
                let (conditions, writes) = made.into_iter().unzip();
                seam.transact(Transaction::new(conditions, writes))
            };
            for other in [Uuid::now_v7(), uid] {
                let answer = both(other).await;
                assert!(not_issued(&answer), "{answer:?}");
            }
            assert_eq!(store.get(&kind.key(&first)).await.unwrap(), None);
            both(issued(seam).await).await.unwrap();
            let again = kind.make(seam, &third, uid).await;
            assert!(not_issued(&again), "{again:?}");
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// The other callers are under no such rule: their uids are their own, and as nothing would refuse a
/// second object with one, none is given twice, used or not. The customers' caller is given an unused
/// one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_callers_make_uids_of_their_own() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    for caller in [Caller::Serving, Caller::Scheduling, Caller::Platform] {
        let here = Seam::serving(store.clone(), None).of_caller(caller);
        let first = here.new_uid().await.unwrap().uid();
        assert_ne!(here.new_uid().await.unwrap().uid(), first, "{caller:?}");
    }
    // The store gives no uid before its lead has an entry.
    kinds()[0].stored(&store, "first").await;
    let customers = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let first = customers.new_uid().await.unwrap().uid();
    assert_eq!(customers.new_uid().await.unwrap().uid(), first);
    // A customer's records are the scheduling caller's to write too, a network's among them, and the
    // serving caller's but for a network's: with a uid that nobody gave.
    let scheduling = Seam::scheduling(store.clone());
    let serving = Seam::serving(store.clone(), None);
    for kind in &kinds() {
        kind.make(&scheduling, "a", Uuid::now_v7()).await.unwrap();
        let made = kind.make(&serving, "b", Uuid::now_v7()).await;
        if kind.key("b").as_str().starts_with("network/") {
            assert!(refused(made));
        } else {
            made.unwrap();
        }
    }
    store.shutdown().await.unwrap();
}

/// A record written again keeps its uid and the time it was made, says its key's scope and name, and
/// decodes; and every write of one says the exact state of its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_written_again_stays_the_same_object() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    for kind in &kinds() {
        let (uid, mut revision) = kind.stored(&store, "a").await;
        let (_, others) = kind.stored(&store, "b").await;
        let key = kind.key("a");
        let honest = kind.record("a", uid, json!({"labels": {"x": "y"}}));
        let put = |value: &[u8]| Operation::Put {
            key: key.clone(),
            value: value.to_vec(),
        };
        for seam in [&here, &over.seam] {
            let before = store.op_counts().1;
            let forged = [
                json!({"uid": Uuid::now_v7()}),
                json!({"create_time": "2026-01-02T00:00:00Z"}),
                json!({"create_time": null}),
                json!({"scope": project("other")}),
                json!({"scope": Scope::Platform}),
                json!({"name": "b"}),
            ];
            let forged = forged.map(|with| kind.record("a", uid, with));
            for value in forged.into_iter().chain([b"{}".to_vec(), b"x".to_vec()]) {
                let among = Transaction::new(vec![on(&key, revision)], vec![put(&value)]);
                assert!(refused(seam.transact(among).await));
                let alone = seam.put(key.clone(), value, Precondition::Revision(revision));
                assert!(refused(alone.await));
            }
            let exists = Condition::Exists { key: key.clone() };
            for conditions in [vec![], vec![exists], vec![on(&kind.key("b"), others)]] {
                for write in [put(&honest), Operation::Delete { key: key.clone() }] {
                    let txn = Transaction::new(conditions.clone(), vec![write]);
                    assert!(refused(seam.transact(txn).await));
                }
            }
            let any = seam.put(key.clone(), honest.clone(), Precondition::None);
            assert!(refused(any.await));
            assert!(refused(seam.delete(key.clone(), Precondition::None).await));
            assert_eq!(store.op_counts().1, before, "nothing was sent");

            let again = seam.put(
                key.clone(),
                honest.clone(),
                Precondition::Revision(revision),
            );
            revision = again.await.unwrap();
        }
        let gone = here.delete(key, Precondition::Revision(revision));
        gone.await.unwrap();
    }
    // A key of none of the four kinds beside theirs.
    let odd = Key::new("compute", ["orgs", "acme", "odd"]).unwrap();
    let put = here.put(odd, b"{}".to_vec(), Precondition::Absent);
    assert!(refused(put.await));
    drop(over);
    store.shutdown().await.unwrap();
}

/// A write on a revision that its key does not have, before it or ahead of it, is answered as by the
/// store and never sent: at the revision of someone else's next write it would pass uncompared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_on_a_guessed_revision_is_never_sent() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    for kind in &kinds() {
        let (_, revision) = kind.stored(&store, "a").await;
        let before = store.op_counts().1;
        for (name, current) in [("a", Some(revision)), ("free", None)] {
            let key = kind.key(name);
            let value = kind.record(name, Uuid::now_v7(), json!({}));
            for seam in [&here, &over.seam] {
                for guess in [revision - 1, revision + 1, revision + 2] {
                    let guessed = Precondition::Revision(guess);
                    let alone = seam.put(key.clone(), value.clone(), guessed).await;
                    match alone {
                        Err(StoreError::PreconditionFailed { current: said }) => {
                            assert_eq!(said, current);
                        }
                        a => panic!("{a:?}"),
                    }
                    let other = Condition::Absent {
                        key: kind.key("other"),
                    };
                    let write = Operation::Put {
                        key: key.clone(),
                        value: value.clone(),
                    };
                    let txn = Transaction::new(vec![other, on(&key, guess)], vec![write]);
                    match seam.transact(txn).await {
                        Err(StoreError::ConditionFailed { failed }) => {
                            let said = failed.iter().map(|f| (f.position, f.current));
                            assert_eq!(said.collect::<Vec<_>>(), [(1, current)]);
                        }
                        a => panic!("{a:?}"),
                    }
                }
            }
        }
        assert_eq!(store.op_counts().1, before, "nothing was sent");
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A write on a revision that this replica did not have when the rule read its own copy is compared
/// with what the leader has at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_on_a_revision_that_came_meanwhile_is_compared_with_it() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let customers = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    for kind in &kinds() {
        for honest in [true, false] {
            let (uid, revision) = kind.stored(&store, "a").await;
            let key = kind.key("a");
            let (asked, answer) = store.pause_next_get(key.clone());
            let (seam, at) = (customers.clone(), key.clone());
            let says = if honest { uid } else { Uuid::now_v7() };
            let value = kind.record("a", says, json!({}));
            let next = Precondition::Revision(revision + 1);
            let write = tokio::spawn(async move { seam.put(at, value, next).await });
            asked.await.unwrap();
            let theirs = kind.record("a", uid, json!({"labels": {"x": "y"}}));
            let put = store.put(key, theirs, Precondition::None).await;
            assert_eq!(put.unwrap(), revision + 1);
            answer.send(()).unwrap();
            let written = write.await.unwrap();
            assert_eq!(written.is_ok(), honest, "{written:?}");
            assert_eq!(refused(written), !honest);
        }
    }
    store.shutdown().await.unwrap();
}

/// A create with a uid that was not given is logged as the other refusals are: its key and the part of
/// the rule, not the uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_uid_is_logged_with_its_key() {
    keep_the_log();
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let customers = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    for kind in &kinds() {
        let (uid, _) = kind.stored(&store, "theirs").await;
        assert!(not_issued(&kind.make(&customers, "forged-uid", uid).await));
        let key = kind.key("forged-uid");
        let lines = logged_by("customers_write", key.as_str());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("WARN") && lines[0].contains("\"uid\""),
            "{lines:?}"
        );
        assert!(!lines[0].contains(&uid.to_string()), "{lines:?}");
    }
    store.shutdown().await.unwrap();
}
impl Kind {
    /// The record `a` of `acme/web`, its generation 3, as [`Kind::record`] but with a `status`.
    fn with_status(&self, uid: Uuid, metadata: &Value, status: &Value) -> Vec<u8> {
        let mut record: Value = serde_json::from_slice(&self.record("a", uid, json!({}))).unwrap();
        let (first, all) = (json!({"generation": 3}), record.as_object_mut().unwrap());
        for changes in [&first, metadata] {
            for (field, value) in changes.as_object().unwrap() {
                all["metadata"][field] = value.clone();
            }
        }
        all.insert("status".into(), status.clone());
        serde_json::to_vec(&record).unwrap()
    }

    /// Stores that record behind the seam's back; its revision.
    async fn placed(&self, store: &Store, uid: Uuid, status: &Value) -> u64 {
        let record = self.with_status(uid, &json!({}), status);
        let put = store.put(self.key("a"), record, Precondition::None);
        put.await.unwrap()
    }

    fn segment(&self) -> String {
        self.key("a").as_str().split('/').next().unwrap().to_owned()
    }
}

/// The operation `id`, recorded in the project of `acme/web` as one on `target`.
fn operation(id: Uuid, target: &str) -> Operation {
    let at = crate::operation_key(&project("acme"), id).unwrap();
    let now = time::OffsetDateTime::UNIX_EPOCH;
    let o = torngat_api::operation::Operation::of_unknown_project(
        &project("acme"),
        id,
        torngat_api::operation::OperationVerb::Create,
        target.into(),
        now,
    );
    Operation::Put {
        key: at,
        value: serde_json::to_vec(&o).unwrap(),
    }
}

const NOW: &str = "2026-02-01T00:00:00Z";

/// Everything the customers' caller may write in a status, of all that is in one: when it makes a
/// record, changes one, and marks one as being deleted. A longer list is a decision of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_honest_list_is_pinned() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let (id, checked) = (Uuid::now_v7(), "2026-01-02T00:00:00Z");
    let port = json!([{"network": "a", "network_uid": id, "mac": "02:00:00:00:00:01"}]);
    let fields = [
        json!([
            {"phase": "running"}, {"phase": "stopped", "observed_generation": 9}, {"phase": "deleting"},
            {"node": "n1"}, {"node_uid": id}, {"runtime": "qemu"}, {"observed_generation": 3},
            {"message": "x"}, {"interfaces": port}, {"pending_operation": id}
        ]),
        json!([
            {"phase": "ready"}, {"phase": "deleting"}, {"pool": {"name": "p", "uid": id}},
            {"granted_bytes": 1}, {"size_bytes": 1}, {"formatted": true}, {"format_started": true},
            {"attached_to": id}, {"open": true}, {"epoch": 1},
            {"grants": [{"node_uid": id, "mode": "writer", "epoch": 1, "for": {"instance": id}}]},
            {"held": [{"node_uid": id, "mode": "writer", "epoch": 1}]}, {"owner": {"image": id}},
            {"owner": {"instance": id, "delete_with_it": true}},
            {"fill": {"image": id, "volume": id, "size_bytes": 1}}, {"filled": true}, {"message": "x"},
            {"pending_operation": id}
        ]),
        json!([
            {"phase": "ready"}, {"phase": "deleting"}, {"node": "n1"}, {"node_uid": id},
            {"download_bytes": 1}, {"format": "raw"}, {"size_bytes": 1}, {"message": "x"},
            {"uploaded": true}, {"uploaded": true, "download_bytes": 1},
            {"uploaded": true, "download_bytes": 1, "size_bytes": 1}, {"progress_time": checked},
            {"pending_operation": id}
        ]),
        json!([{"allocations": {"10.0.0.2": id}}, {"message": "x"}]),
    ];
    let mut passed = Vec::new();
    for (kind, fields) in kinds().iter().zip(&fields) {
        kind.stored(&store, "first").await;
        let key = kind.key("a");
        let raise = u64::from(kind.segment() == "compute");
        let marked = json!({"delete_time": NOW, "generation": 3 + raise});
        let made = issued(&seam).await;
        for status in fields.as_array().unwrap() {
            for (does, metadata) in [
                ("makes", json!({"generation": 1})),
                ("changes", json!({"labels": {"x": "y"}})),
                ("marks", marked.clone()),
            ] {
                let (uid, on) = if does == "makes" {
                    store.delete(key.clone(), Precondition::None).await.unwrap();
                    (made, Precondition::Absent)
                } else {
                    let uid = Uuid::now_v7();
                    let at = kind.placed(&store, uid, &json!({})).await;
                    (uid, Precondition::Revision(at))
                };
                let value = kind.with_status(uid, &metadata, status);
                match seam.put(key.clone(), value, on).await {
                    Ok(_) => passed.push(format!("{} {does} {status}", kind.segment())),
                    e => assert!(refused(e), "{does} {status}"),
                }
            }
        }
    }
    let honest = [
        r#"storage marks {"phase":"deleting"}"#,
        r#"images marks {"phase":"deleting"}"#,
        r#"images changes {"download_bytes":1,"uploaded":true}"#,
    ];
    assert_eq!(passed, honest);
    store.shutdown().await.unwrap();
}

/// What the platform wrote stays: a status is not cleared either. Two requests may end one upload:
/// the second clears the message again, and changes neither the size nor that it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_written_by_the_platform_stays() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let uid = Uuid::now_v7();
    let ended = json!({"uploaded": true, "download_bytes": 5, "message": "x", "node": "n1"});
    let [compute, storage, images, network] = kinds();
    for (kind, old, new, passes) in [
        (&compute, json!({"node": "n1"}), json!({}), false),
        (&storage, json!({"formatted": true}), json!({}), false),
        (
            &network,
            json!({"allocations": {"10.0.0.2": uid}}),
            json!({}),
            false,
        ),
        (&images, ended.clone(), json!({"message": null}), true),
        (
            &images,
            ended.clone(),
            json!({"message": null, "download_bytes": 6}),
            false,
        ),
        (
            &images,
            ended.clone(),
            json!({"message": null, "uploaded": false}),
            false,
        ),
        (&images, ended.clone(), json!({"message": "y"}), false),
    ] {
        let at = Precondition::Revision(kind.placed(&store, uid, &old).await);
        let mut status = if kind.segment() == "images" {
            old
        } else {
            json!({})
        };
        for (field, value) in new.as_object().unwrap() {
            status[field] = value.clone();
        }
        let value = kind.with_status(uid, &json!({}), &status);
        let put = seam.put(kind.key("a"), value, at).await;
        assert_eq!(put.is_ok(), passes, "{status}: {put:?}");
        assert_eq!(refused(put), !passes);
    }
    store.shutdown().await.unwrap();
}

/// An upload ends on an image that waits for one: not on one that a node downloads from its URL or has
/// begun with, whose size and content the node checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_ends_only_on_an_image_that_waits_for_one() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [_, _, kind, _] = kinds();
    for (url, status, passes) in [
        (None, json!({}), true),
        (Some("https://example.com/a.raw"), json!({}), false),
        (None, json!({"node": "n1"}), false),
        (None, json!({"phase": "importing"}), false),
        (None, json!({"phase": "ready"}), false),
        (None, json!({"phase": "failed", "message": "x"}), false),
    ] {
        let image = |status: &Value| {
            let record = kind.with_status(Uuid::nil(), &json!({}), status);
            let mut record: Value = serde_json::from_slice(&record).unwrap();
            if let Some(url) = url {
                record["spec"]["source"]["url"] = json!(url);
            }
            record.to_string().into_bytes()
        };
        let stored = store.put(kind.key("a"), image(&status), Precondition::None);
        let on = Precondition::Revision(stored.await.unwrap());
        let mut ended = status.clone();
        ended["uploaded"] = json!(true);
        ended["download_bytes"] = json!(1);
        ended["message"] = Value::Null;
        let put = seam.put(kind.key("a"), image(&ended), on).await;
        assert_eq!(put.is_ok(), passes, "{url:?} {status}: {put:?}");
        assert_eq!(refused(put), !passes);
    }
    store.shutdown().await.unwrap();
}

/// The operation an instance names is the one recorded for it in the same transaction, when it is made
/// and when it is marked; at no other write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_names_only_an_operation_recorded_with_it() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [kind, ..] = kinds();
    kind.stored(&store, "b").await;
    let (key, ours) = (kind.key("a"), "orgs/acme/projects/web/instances/a");
    let marked = json!({"delete_time": NOW, "generation": 4});
    let made = issued(&seam).await;
    for (metadata, makes, may) in [
        (json!({"generation": 1}), true, true),
        (marked, false, true),
        (json!({"labels": {"x": "y"}}), false, false),
    ] {
        let id = Uuid::now_v7();
        let theirs = "orgs/acme/projects/web/instances/b";
        for (operations, its_own) in [
            (vec![], false),
            (vec![operation(id, theirs)], false),
            (vec![operation(Uuid::now_v7(), ours)], false),
            (vec![operation(id, ours)], true),
        ] {
            let (uid, on) = if makes {
                store.delete(key.clone(), Precondition::None).await.unwrap();
                (made, Condition::Absent { key: key.clone() })
            } else {
                let uid = Uuid::now_v7();
                (uid, on(&key, kind.placed(&store, uid, &json!({})).await))
            };
            let value = kind.with_status(uid, &metadata, &json!({"pending_operation": id}));
            let mut writes = vec![Operation::Put {
                key: key.clone(),
                value,
            }];
            writes.extend(operations);
            let answer = seam.transact(Transaction::new(vec![on], writes)).await;
            assert_eq!(answer.is_ok(), may && its_own, "{metadata}: {answer:?}");
            assert_eq!(refused(answer), !(may && its_own));
        }
    }
    store.shutdown().await.unwrap();
}

/// #145: this caller asks a start and never grants it. That one is asked goes with an operation of a
/// start, on one that is wanted stopped and that no operation is open on; a stop goes with its own, and
/// takes back a start that was asked. Neither is written of a marked one, nor taken away by anything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_is_asked_and_never_granted() {
    use torngat_api::operation::OperationVerb::{self, Create, Start, Stop};
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [kind, ..] = kinds();
    kind.stored(&store, "b").await;
    let (key, id, before) = (kind.key("a"), Uuid::now_v7(), Uuid::now_v7());
    let ours = "orgs/acme/projects/web/instances/a";
    let of = |verb: OperationVerb, target: &str| {
        let Operation::Put { key, value } = operation(id, target) else {
            unreachable!()
        };
        let mut op: Value = serde_json::from_slice(&value).unwrap();
        op["verb"] = json!(verb);
        let value = op.to_string().into_bytes();
        Operation::Put { key, value }
    };
    let (start, stop) = (|| of(Start, ours), || of(Stop, ours));
    let free = json!({});
    let (asked, open) = (
        json!({"start_asked": true, "pending_operation": before}),
        json!({"pending_operation": before}),
    );
    let (asks, ends) = (
        json!({"start_asked": true, "pending_operation": id}),
        json!({"pending_operation": id}),
    );
    let (parked, asks_parked, ends_parked) = (
        json!({"parked": true}),
        json!({"parked": true, "start_asked": true, "pending_operation": id}),
        json!({"parked": true, "pending_operation": id}),
    );
    let (on, off) = ("running", "stopped");
    // What is stored, what is written, what is recorded with it, and whether it passes.
    for (was, now, recorded, passes) in [
        ((off, &free), (off, &asks), Some(start()), true),
        // The wish is the platform's to turn to running, whatever goes with it.
        ((off, &free), (on, &free), None, false),
        ((off, &free), (on, &ends), Some(start()), false),
        ((off, &free), (on, &asks), Some(start()), false),
        ((off, &asked), (on, &asked), None, false),
        // Not beside its operation, or beside another.
        ((off, &free), (off, &asks), None, false),
        ((off, &free), (off, &asks), Some(of(Create, ours)), false),
        ((off, &free), (off, &asks), Some(stop()), false),
        (
            (off, &free),
            (off, &asks),
            Some(of(Start, "orgs/acme/projects/web/instances/b")),
            false,
        ),
        // One operation at a time, of one that is not wanted running already.
        ((off, &open), (off, &asks), Some(start()), false),
        ((off, &asked), (off, &asks), Some(start()), false),
        ((on, &free), (on, &asks), Some(start()), false),
        // The operation alone asks nothing.
        ((off, &free), (off, &ends), Some(start()), false),
        ((on, &free), (off, &ends), Some(stop()), true),
        ((on, &open), (off, &ends), Some(stop()), true),
        ((off, &asked), (off, &ends), Some(stop()), true),
        // What it is wanted for already is only waited for, where nothing is open.
        ((off, &free), (off, &ends), Some(stop()), true),
        ((off, &open), (off, &ends), Some(stop()), false),
        ((on, &free), (on, &ends), Some(start()), true),
        ((on, &open), (on, &ends), Some(start()), false),
        ((on, &free), (on, &ends), Some(stop()), false),
        ((on, &free), (on, &ends), None, false),
        ((off, &free), (off, &ends), None, false),
        ((on, &free), (off, &ends), Some(start()), false),
        ((on, &free), (off, &asks), Some(stop()), false),
        // A start that was asked is taken back by a stop alone.
        ((off, &asked), (off, &free), None, false),
        ((off, &asked), (off, &open), None, false),
        ((off, &asked), (off, &asked), None, true),
        // Whether it is parked is the platform's to say, beside a start or a stop too.
        ((off, &free), (off, &parked), None, false),
        ((off, &parked), (off, &free), None, false),
        ((off, &parked), (off, &asks), Some(start()), false),
        ((off, &parked), (off, &asks_parked), Some(start()), true),
        ((off, &free), (off, &asks_parked), Some(start()), false),
        ((on, &free), (off, &ends_parked), Some(stop()), false),
    ] {
        let record = |uid, (power, status): (&str, &Value), metadata: &Value| {
            let record = kind.with_status(uid, metadata, status);
            let mut record: Value = serde_json::from_slice(&record).unwrap();
            record["spec"]["power_state"] = json!(power);
            record.to_string().into_bytes()
        };
        let mark = json!({"delete_time": NOW});
        for marked in [false, true] {
            let uid = Uuid::now_v7();
            let was_marked = if marked { &mark } else { &free };
            let put = record(uid, was, was_marked);
            let put = store.put(key.clone(), put, Precondition::None).await;
            let mut metadata = json!({"generation": 3 + u64::from(was.0 != now.0)});
            if marked {
                metadata["delete_time"] = json!(NOW);
            }
            let mut writes = vec![Operation::Put {
                key: key.clone(),
                value: record(uid, now, &metadata),
            }];
            writes.extend(recorded.clone());
            let at = Condition::Revision {
                key: key.clone(),
                revision: put.unwrap(),
            };
            let answer = seam.transact(Transaction::new(vec![at], writes)).await;
            // Of a marked one, only what changes nothing of it passes.
            let passes = passes && (!marked || recorded.is_none());
            assert_eq!(
                answer.is_ok(),
                passes,
                "{was:?} {now:?} {marked}: {answer:?}"
            );
            assert_eq!(refused(answer), !passes);
        }
    }
    store.shutdown().await.unwrap();
}

/// Q845: this caller changes the size of an instance only while nothing of it can run: its node said that
/// it is stopped, at its present generation, and no start is asked; or it is on no node. Not in the write
/// of a stop either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_size_is_written_only_of_an_instance_at_rest() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [kind, ..] = kinds();
    let key = kind.key("a");
    let at = |phase: &str, observed: u64| json!({"node": "n1", "phase": phase, "observed_generation": observed});
    let mut asked = at("stopped", 2);
    asked["start_asked"] = json!(true);
    let (on, off) = ("running", "stopped");
    for ((was, status), now, may) in [
        ((off, at("stopped", 2)), off, true),
        ((on, json!({})), on, true),
        ((on, at("running", 2)), on, false),
        ((on, at("stopped", 2)), on, false),
        ((on, at("running", 2)), off, false),
        ((off, at("running", 2)), off, false),
        ((off, at("stopped", 1)), off, false),
        ((off, asked), off, false),
    ] {
        for (field, value) in [("vcpus", 2), ("memory_mib", 128)] {
            let uid = Uuid::now_v7();
            let record = |power: &str, generation: u64| {
                let record = kind.with_status(uid, &json!({"generation": generation}), &status);
                let mut record: Value = serde_json::from_slice(&record).unwrap();
                record["spec"]["power_state"] = json!(power);
                record
            };
            let put = record(was, 2).to_string().into_bytes();
            let put = store.put(key.clone(), put, Precondition::None).await;
            let mut new = record(now, 3);
            new["spec"][field] = json!(value);
            let on = Precondition::Revision(put.unwrap());
            let new = new.to_string().into_bytes();
            let answer = seam.put(key.clone(), new, on).await;
            assert_eq!(
                answer.is_ok(),
                may,
                "{was} {status} {now} {field}: {answer:?}"
            );
            assert_eq!(refused(answer), !may);
        }
    }
    store.shutdown().await.unwrap();
}

/// The operation a volume names is that of its delete, recorded in the same transaction: with the mark,
/// or later where a marked one has none. It is never another, nor taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_names_only_its_delete_s_operation() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [_, kind, ..] = kinds();
    kind.stored(&store, "b").await;
    let (key, before) = (kind.key("a"), Uuid::now_v7());
    let (free, marked) = (json!({}), json!({"delete_time": NOW}));
    let labels = json!({"labels": {"x": "y"}});
    let had = json!({"pending_operation": before});
    for (was, status, metadata, may) in [
        (&free, &free, &marked, true),
        (&free, &free, &labels, false),
        (&marked, &free, &marked, true),
        (&marked, &had, &marked, false),
    ] {
        let id = Uuid::now_v7();
        let its_own = operation(id, "orgs/acme/projects/web/volumes/a");
        let of_another = operation(id, "orgs/acme/projects/web/volumes/b");
        for (named, recorded, passes) in [
            (json!({"pending_operation": id}), vec![its_own.clone()], may),
            (json!({"pending_operation": id}), vec![of_another], false),
            (json!({"pending_operation": id}), vec![], false),
            (json!({}), vec![its_own], status == &free),
        ] {
            let uid = Uuid::now_v7();
            let stored = kind.with_status(uid, was, status);
            let put = store.put(key.clone(), stored, Precondition::None);
            let on = on(&key, put.await.unwrap());
            let mut writes = vec![Operation::Put {
                key: key.clone(),
                value: kind.with_status(uid, metadata, &named),
            }];
            writes.extend(recorded);
            let answer = seam.transact(Transaction::new(vec![on], writes)).await;
            assert_eq!(
                answer.is_ok(),
                passes,
                "{was} {metadata} {named}: {answer:?}"
            );
            assert_eq!(refused(answer), !passes);
        }
    }
    store.shutdown().await.unwrap();
}

/// The operation an image names is recorded for it in the same transaction: with its create, with its mark,
/// or later where a marked one has none. The end of its upload keeps the one it names, and no write takes
/// it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_names_only_an_operation_recorded_with_it() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [_, _, kind, _] = kinds();
    kind.stored(&store, "b").await;
    let (key, before) = (kind.key("a"), Uuid::now_v7());
    let made = issued(&seam).await;
    let (free, marked) = (json!({}), json!({"delete_time": NOW}));
    let labels = json!({"labels": {"x": "y"}});
    let had = json!({"pending_operation": before});
    // Of none: it is made. What is stored, what is written, and whether that may name another operation.
    for (was, metadata, may) in [
        (None, json!({"generation": 1}), true),
        (Some((&free, &free)), marked.clone(), true),
        (Some((&free, &had)), marked.clone(), true),
        (Some((&marked, &free)), marked.clone(), true),
        (Some((&free, &free)), labels, false),
        (Some((&marked, &had)), marked.clone(), false),
    ] {
        let id = Uuid::now_v7();
        let its_own = operation(id, "orgs/acme/projects/web/images/a");
        let of_another = operation(id, "orgs/acme/projects/web/images/b");
        for (recorded, its_own) in [
            (vec![its_own], true),
            (vec![of_another], false),
            (vec![], false),
        ] {
            let (uid, on) = match was {
                None => {
                    store.delete(key.clone(), Precondition::None).await.unwrap();
                    (made, Condition::Absent { key: key.clone() })
                }
                Some((metadata, status)) => {
                    let uid = Uuid::now_v7();
                    let stored = kind.with_status(uid, metadata, status);
                    let put = store.put(key.clone(), stored, Precondition::None);
                    (uid, on(&key, put.await.unwrap()))
                }
            };
            let named = json!({"pending_operation": id});
            let mut writes = vec![Operation::Put {
                key: key.clone(),
                value: kind.with_status(uid, &metadata, &named),
            }];
            writes.extend(recorded);
            let answer = seam.transact(Transaction::new(vec![on], writes)).await;
            let passes = may && its_own;
            assert_eq!(answer.is_ok(), passes, "{was:?} {metadata}: {answer:?}");
            assert_eq!(refused(answer), !passes);
        }
    }

    for (named, passes) in [(json!(before), true), (Value::Null, false)] {
        let uid = Uuid::now_v7();
        let at = kind.placed(&store, uid, &had).await;
        let ended =
            json!({"uploaded": true, "download_bytes": 1, "pending_operation": named.clone()});
        let value = kind.with_status(uid, &json!({}), &ended);
        let put = seam
            .put(key.clone(), value, Precondition::Revision(at))
            .await;
        assert_eq!(put.is_ok(), passes, "{named}: {put:?}");
        assert_eq!(refused(put), !passes);
    }
    store.shutdown().await.unwrap();
}

/// A mark stays, and is on no network; the generation is one more with a change of the spec and with an
/// instance's mark, else the same; the cell is kept, and nothing is made marked or in another cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_platform_reads_of_the_metadata_is_kept() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let mark = |generation: u64| json!({"delete_time": NOW, "generation": generation});
    for kind in &kinds() {
        kind.stored(&store, "first").await;
        let compute = kind.segment() == "compute";
        let marks = kind.segment() != "network";
        let key = kind.key("a");
        for (metadata, other_spec, passes) in [
            (json!({"generation": 3}), false, true),
            (json!({"generation": 2}), false, false),
            (json!({"generation": 4}), false, false),
            (json!({"generation": 3}), true, false),
            (json!({"generation": 4}), true, true),
            (json!({"generation": 5}), true, false),
            (json!({"cell": "c1"}), false, false),
            (mark(3), false, marks && !compute),
            (mark(4), false, compute),
            (mark(4), true, marks),
        ] {
            let uid = Uuid::now_v7();
            let at = Precondition::Revision(kind.placed(&store, uid, &json!({})).await);
            let mut value: Value =
                serde_json::from_slice(&kind.with_status(uid, &metadata, &json!({}))).unwrap();
            if other_spec {
                value["spec"] = match kind.segment().as_str() {
                    "compute" => json!({"vcpus": 2, "memory_mib": 64}),
                    "storage" => json!({"volume_type": "fast", "size_gib": 2}),
                    "images" => {
                        let source = json!({"checksum": {"sha256": "cd".repeat(32)}});
                        json!({"source": source, "volume_type": "fast"})
                    }
                    _ => json!({"private": {"cidr": "10.0.1.0/24"}}),
                };
            }
            let value = value.to_string().into_bytes();
            let put = seam.put(key.clone(), value, at).await;
            assert_eq!(
                put.is_ok(),
                passes,
                "{key} {metadata} {other_spec}: {put:?}"
            );
            assert_eq!(refused(put), !passes);
        }
        let uid = Uuid::now_v7();
        let marked = kind.with_status(uid, &mark(3), &json!({}));
        let at = store.put(key.clone(), marked, Precondition::None).await;
        let cleared = kind.with_status(uid, &json!({}), &json!({}));
        let on = Precondition::Revision(at.unwrap());
        assert!(refused(seam.put(key.clone(), cleared, on).await));
        store.delete(key.clone(), Precondition::None).await.unwrap();
        for metadata in [
            mark(1),
            json!({"generation": 1, "cell": "c1"}),
            json!({"generation": 0}),
            json!({"generation": 2}),
            json!({"generation": u64::MAX}),
        ] {
            let value = kind.with_status(issued(&seam).await, &metadata, &json!({}));
            assert!(refused(
                seam.put(key.clone(), value, Precondition::Absent).await
            ));
        }
    }
    store.shutdown().await.unwrap();
}

/// A record of which something may be on a node is the controller's to remove, and so is one that does
/// not decode; also among honest writes, which are then refused with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_goes_only_while_nothing_of_it_is_on_a_node() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    let uid = Uuid::now_v7();
    let placed = [
        json!({"node": "n1"}),
        json!({"pool": {"name": "p", "uid": uid}}),
        json!({"node": "n1"}),
        json!({"allocations": {"10.0.0.2": uid}}),
    ];
    for (kind, placed) in kinds().iter().zip(placed) {
        let (key, other) = (kind.key("a"), kind.key("b"));
        for seam in [&here, &over.seam] {
            let delete = |key: &Key| Operation::Delete { key: key.clone() };
            for decodes in [false, true] {
                let at = if decodes {
                    kind.placed(&store, uid, &placed).await
                } else {
                    let junk = store.put(key.clone(), b"{}".to_vec(), Precondition::None);
                    junk.await.unwrap()
                };
                let alone = seam.delete(key.clone(), Precondition::Revision(at));
                assert!(refused(alone.await));
                let (_, theirs) = kind.stored(&store, "b").await;
                let both = Transaction::new(
                    vec![on(&other, theirs), on(&key, at)],
                    vec![delete(&other), delete(&key)],
                );
                assert!(refused(seam.transact(both).await));
                assert!(store.get(&other).await.unwrap().is_some());
            }
            let at = kind.placed(&store, uid, &json!({})).await;
            let guessed = seam
                .delete(key.clone(), Precondition::Revision(at + 1))
                .await;
            let conflict = matches!(guessed, Err(StoreError::PreconditionFailed { .. }));
            assert!(conflict, "{guessed:?}");
            let gone = seam.delete(key.clone(), Precondition::Revision(at));
            gone.await.unwrap();
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A boot volume changes its owner only in the write that removes the instance that owns it: to none, or
/// to go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_s_owner_changes_only_beside_its_instance_s_removal() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).of_caller(Caller::Tenant);
    let [instances, volumes, ..] = kinds();
    let volume = Uuid::now_v7();
    let of = |owner: Uuid, with_it: bool| json!({"instance": owner, "delete_with_it": with_it});
    for (owns, says_with_it, removes, passes) in [
        (true, None, true, true),
        (true, Some(true), true, true),
        (true, Some(false), true, false),
        (true, None, false, false),
        (true, Some(true), false, false),
        (false, None, true, false),
        (false, Some(true), true, false),
    ] {
        let (owner, instance) = (Uuid::now_v7(), instances.stored(&store, "a").await);
        let owner = if owns { instance.0 } else { owner };
        let pool = json!({"name": "p", "uid": volume});
        // Never a write that changes nothing.
        let old = json!({"owner": of(owner, says_with_it == Some(false)), "pool": pool});
        let at = volumes.placed(&store, volume, &old).await;
        let mut new = json!({"pool": pool});
        if let Some(with_it) = says_with_it {
            new["owner"] = of(owner, with_it);
        }
        let (ikey, vkey) = (instances.key("a"), volumes.key("a"));
        let mut writes = vec![Operation::Put {
            key: vkey.clone(),
            value: volumes.with_status(volume, &json!({}), &new),
        }];
        if removes {
            writes.push(Operation::Delete { key: ikey.clone() });
        }
        let conditions = vec![on(&ikey, instance.1), on(&vkey, at)];
        let answer = seam.transact(Transaction::new(conditions, writes)).await;
        assert_eq!(answer.is_ok(), passes, "{owns} {new} {removes}: {answer:?}");
        assert_eq!(refused(answer), !passes);
        assert_eq!(store.get(&ikey).await.unwrap().is_none(), passes);
    }
    store.shutdown().await.unwrap();
}

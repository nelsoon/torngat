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
            "create_time": "2026-01-01T00:00:00Z"});
        for (field, value) in with.as_object().unwrap() {
            metadata[field] = value.clone();
        }
        serde_json::to_vec(&json!({"metadata": metadata, "spec": self.1})).unwrap()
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
    let serving = Seam::serving(store.clone(), None);
    for kind in &kinds() {
        kind.make(&serving, "a", Uuid::now_v7()).await.unwrap();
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

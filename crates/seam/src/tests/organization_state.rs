//! An organization's state key under the customers' caller and a project's under the operators' (#571
//! AS-6): put again as it is, on the condition of its revision, and nothing else. Both forms of the
//! handle.

use tempfile::TempDir;
use torngat_api::Scope;
use torngat_api::tenancy::{State, StateKey};
use torngat_store::{Condition, Key, Operation, Precondition, Store, StoreError, Transaction};
use uuid::Uuid;

use super::api_callers::forms;
use super::{key, n, open, refused};
use crate::{Caller, tenancy_state_key};

fn state_of(org: &str) -> Key {
    tenancy_state_key(&Scope::Organization { org: n(org) }).unwrap()
}

fn state_of_project(project: &str) -> Key {
    state_in("acme", project)
}

fn state_in(org: &str, project: &str) -> Key {
    let (org, project) = (n(org), n(project));
    tenancy_state_key(&Scope::Project { org, project }).unwrap()
}

fn encoded(uid: Uuid, state: State) -> Vec<u8> {
    StateKey { uid, state }.encode().unwrap()
}

/// Puts `value` at `k` behind the seam's back; its revision.
async fn given(store: &Store, k: &Key, value: &[u8]) -> u64 {
    store
        .put(k.clone(), value.to_vec(), Precondition::None)
        .await
        .unwrap()
}

fn at(k: &Key, revision: u64) -> Condition {
    Condition::Revision {
        key: k.clone(),
        revision,
    }
}

fn put(k: &Key, value: &[u8]) -> Operation {
    Operation::Put {
        key: k.clone(),
        value: value.to_vec(),
    }
}

/// The one condition that failed: its position and its key's revision.
fn moved(answer: Result<u64, StoreError>) -> (usize, Option<u64>) {
    match answer {
        Err(StoreError::ConditionFailed { failed }) if failed.len() == 1 => {
            (failed[0].position, failed[0].current)
        }
        a => panic!("{a:?}"),
    }
}

/// What a write of a provider or a role does: its own keys and the state key again, all or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_caller_puts_an_organization_s_state_again_as_it_is() {
    puts_again(Caller::Tenant, state_of, "iam/orgs/acme/providers/p1").await;
}

/// What a suspension of a project does (#552), the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_caller_puts_a_project_s_state_again_as_it_is() {
    let suspension = "holds/orgs/acme/projects/web";
    puts_again(Caller::Platform, state_of_project, suspension).await;
}

async fn puts_again(caller: Caller, state_of: fn(&str) -> Key, beside: &str) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, caller, &Default::default()).await;
    let (k, beside) = (state_of("web"), key(beside));
    let active = encoded(Uuid::now_v7(), State::Active);
    let mut revision = given(&store, &k, &active).await;
    for seam in [&here, &over.seam] {
        let absent = Condition::Absent {
            key: beside.clone(),
        };
        let writes = vec![put(&beside, b"p"), put(&k, &active)];
        let again = Transaction::new(vec![absent, at(&k, revision)], writes);
        let done = seam.transact(again.clone()).await.unwrap();
        assert!(done > revision);
        let held = store.get(&k).await.unwrap().unwrap();
        assert_eq!((held.revision, held.value), (done, active.clone()));
        assert!(store.get(&beside).await.unwrap().is_some());
        // The same again: its revision has moved, and the caller is told so as by the store.
        store
            .delete(beside.clone(), Precondition::None)
            .await
            .unwrap();
        assert_eq!(moved(seam.transact(again).await), (1, Some(done)));
        assert_eq!(store.get(&beside).await.unwrap(), None);
        revision = done;
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// Every other write of it is refused and changes nothing: it can be neither marked, ended, freed
/// nor made, not even at a revision guessed ahead of its next write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_caller_changes_no_organization_s_state() {
    changes_none(Caller::Tenant, state_of).await;
}

/// Nor the operators' a project's, which its list alone would let it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_caller_changes_no_project_s_state() {
    changes_none(Caller::Platform, state_of_project).await;
    // An organization whose name only begins like `system`'s is under the rule as any other.
    changes_none(Caller::Platform, |project| state_in("systemx", project)).await;
}

async fn changes_none(caller: Caller, state_of: fn(&str) -> Key) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, caller, &Default::default()).await;
    let (uid, now) = (Uuid::now_v7(), time::OffsetDateTime::now_utc());
    let active = encoded(uid, State::Active);
    let (deleting, gone) = (
        encoded(uid, State::Deleting(now)),
        encoded(uid, State::Gone(now)),
    );
    let k = state_of("acme");
    let first = given(&store, &k, &active).await;
    let other = state_of("other");
    let others = given(&store, &other, &active).await;
    let (marked, ended, broken) = (state_of("marked"), state_of("ended"), state_of("broken"));
    let marked_at = given(&store, &marked, &deleting).await;
    let ended_at = given(&store, &ended, &gone).await;
    let broken_at = given(&store, &broken, b"{}").await;
    let free = state_of("free");
    let nothing_else = |conditions, operation| Transaction::new(conditions, vec![operation]);
    let another = encoded(Uuid::now_v7(), State::Active);
    for seam in [&here, &over.seam] {
        for (what, txn) in [
            ("no condition", nothing_else(vec![], put(&k, &active))),
            (
                "that it is there",
                nothing_else(vec![Condition::Exists { key: k.clone() }], put(&k, &active)),
            ),
            (
                "another key's revision",
                nothing_else(vec![at(&other, others)], put(&k, &active)),
            ),
            (
                "marked",
                nothing_else(vec![at(&k, first)], put(&k, &deleting)),
            ),
            ("ended", nothing_else(vec![at(&k, first)], put(&k, &gone))),
            (
                "another's uid",
                nothing_else(vec![at(&k, first)], put(&k, &another)),
            ),
            (
                "freed",
                nothing_else(vec![at(&k, first)], Operation::Delete { key: k.clone() }),
            ),
            (
                "one being deleted, as it is",
                nothing_else(vec![at(&marked, marked_at)], put(&marked, &deleting)),
            ),
            (
                "its delete undone",
                nothing_else(vec![at(&marked, marked_at)], put(&marked, &active)),
            ),
            (
                "one gone, as it is",
                nothing_else(vec![at(&ended, ended_at)], put(&ended, &gone)),
            ),
            (
                "one that does not decode, as it is",
                nothing_else(vec![at(&broken, broken_at)], put(&broken, b"{}")),
            ),
            (
                "made",
                nothing_else(
                    vec![Condition::Absent { key: free.clone() }],
                    put(&free, &active),
                ),
            ),
            (
                "as it is, then ended",
                Transaction::new(vec![at(&k, first)], vec![put(&k, &active), put(&k, &gone)]),
            ),
            (
                "as it is, then freed",
                Transaction::new(
                    vec![at(&k, first)],
                    vec![put(&k, &active), Operation::Delete { key: k.clone() }],
                ),
            ),
            (
                "two at once",
                Transaction::new(
                    vec![at(&k, first), at(&other, others)],
                    vec![put(&k, &active), put(&other, &active)],
                ),
            ),
        ] {
            assert!(refused(seam.transact(txn).await), "{what}");
        }
        for precondition in [Precondition::None, Precondition::Revision(first)] {
            let alone = seam.put(k.clone(), active.clone(), precondition).await;
            assert!(refused(alone), "put alone");
            assert!(refused(seam.delete(k.clone(), precondition).await));
        }
        // A revision it has not: the store's answer, whatever the value, with nothing sent.
        for (key, current) in [(&k, Some(first)), (&free, None)] {
            for value in [&active, &gone] {
                let ahead = nothing_else(vec![at(key, first + 100)], put(key, value));
                assert_eq!(moved(seam.transact(ahead).await), (0, current));
            }
        }
        for (key, revision) in [
            (&k, first),
            (&other, others),
            (&marked, marked_at),
            (&ended, ended_at),
            (&broken, broken_at),
        ] {
            assert_eq!(store.get(key).await.unwrap().unwrap().revision, revision);
        }
        assert_eq!(store.get(&free).await.unwrap(), None);
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// The limits stated in SECURITY-NOTES: a project's state key is the customers' caller's to write
/// whole, and an organization's is the operators'. So is a project's of the platform's own
/// organization the operators' (#553). None is the serving program's (#571).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_rule_on_an_organization_s_state_leaves_open() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let web = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let project = tenancy_state_key(&web).unwrap();
    let of_system = state_in("system", "web");
    let gone = encoded(Uuid::now_v7(), State::Gone(time::OffsetDateTime::now_utc()));
    let (serving, over) = forms(&store, Caller::Serving, &Default::default()).await;
    for k in [&project, &state_of("acme"), &of_system] {
        for seam in [&serving, &over.seam] {
            let marked = Transaction::new(vec![], vec![put(k, &gone)]);
            assert!(refused(seam.transact(marked).await), "{k:?}");
            let deleted = seam.delete(k.clone(), Precondition::None).await;
            assert!(refused(deleted), "{k:?}");
        }
    }
    drop(over);
    for (caller, k) in [
        (Caller::Tenant, project),
        (Caller::Platform, state_of("acme")),
        (Caller::Platform, of_system),
    ] {
        let (here, over) = forms(&store, caller, &Default::default()).await;
        for seam in [&here, &over.seam] {
            let marked = Transaction::new(vec![], vec![put(&k, &gone)]);
            seam.transact(marked).await.unwrap();
            seam.delete(k.clone(), Precondition::None).await.unwrap();
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

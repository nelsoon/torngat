//! I8: the first write of a request holds only while what decided it does (`crate::proof`). Each
//! request here is decided, stops at its handler's first read, and goes on once something changed.

use std::time::Duration;

use torngat_api::tenancy::State as Life;
use torngat_store::{Operation, Transaction};

use super::*;
use crate::admin_keys::{AdminKey, AdminKeys};
use crate::tenancy::race_tests::{Meanwhile, change_state};

const NETWORK: &str = "/v1/orgs/acme/projects/web/networks/n1";
const NETWORK_KEY: &str = "network/orgs/acme/projects/web/networks/n1";
const INSTANCE: &str = "/v1/orgs/acme/projects/web/instances/vm";
const INSTANCE_KEY: &str = "compute/orgs/acme/projects/web/instances/vm";
const IMAGE_KEY: &str = "images/orgs/acme/projects/web/images/i1";
const NEW_IMAGE: &str = "/v1/orgs/acme/projects/web/images?image_id=i1";
const TYPE: &str = "/v1/platform/volumeTypes/fast";
const TYPE_KEY: &str = "platform/volumetypes/fast";
const NODE: &str = "/v1/platform/nodes/n1";
const NODE_KEY: &str = "platform/nodes/n1";

/// A request: its method and URI, its body, and the first key its handler reads.
type Asked = (&'static str, &'static str, Value, &'static str);

fn labels() -> Value {
    json!({"labels": {"env": "dev"}})
}

fn image() -> Value {
    let checksum = json!({"sha256": "0".repeat(64)});
    let source = json!({"url": "https://images.example/i", "checksum": checksum});
    json!({"spec": {"source": source, "volume_type": "fast"}})
}

/// A create, changes and deletes in the project `web`, of what [`Env::fill`] made.
fn in_project() -> [Asked; 5] {
    [
        ("POST", NEW_IMAGE, image(), TYPE_KEY),
        ("PATCH", NETWORK, labels(), NETWORK_KEY),
        ("PATCH", INSTANCE, labels(), INSTANCE_KEY),
        ("DELETE", NETWORK, json!({}), NETWORK_KEY),
        ("DELETE", INSTANCE, json!({}), INSTANCE_KEY),
    ]
}

impl Env {
    /// [`Env::new`] with the volume type `fast`, and a network and an instance of `web`.
    async fn filled() -> Self {
        let e = Self::new().await;
        let object = |name: &str, scope: Scope, spec: Value| {
            let uid = Uuid::now_v7();
            let meta = json!({"name": name, "scope": scope, "uid": uid, "generation": 1});
            json!({"metadata": meta, "spec": spec})
        };
        let fast = object("fast", Scope::Platform, json!({"pools": []}));
        e.put(TYPE_KEY, fast).await;
        let spec = network()["spec"].take();
        e.put(NETWORK_KEY, object("n1", web(), spec)).await;
        let spec = json!({"vcpus": 1, "memory_mib": 64});
        e.put(INSTANCE_KEY, object("vm", web(), spec)).await;
        e
    }

    /// Everything a request of these tests could write.
    async fn values(&self) -> Vec<Option<Vec<u8>>> {
        let mut values = Vec::new();
        for key in [IMAGE_KEY, NETWORK_KEY, INSTANCE_KEY, TYPE_KEY, NODE_KEY] {
            values.push(self.value(key).await);
        }
        values
    }

    async fn value(&self, key: &str) -> Option<Vec<u8>> {
        self.store.get(&at(key)).await.unwrap().map(|v| v.value)
    }

    /// The answer to `asked`, with `change` made between its decision and its handler's first read.
    async fn call_then(
        &self,
        who: impl Evaluator + 'static,
        (method, uri, body, key): Asked,
        change: impl AsyncFnOnce(),
    ) -> (StatusCode, String) {
        let (reached, go) = self.store.pause_next_get(at(key));
        let meanwhile = async {
            reached.await.unwrap();
            change().await;
            drop(go);
        };
        let both = async { tokio::join!(self.call(who, method, uri, body), meanwhile).0 };
        let both = tokio::time::timeout(Duration::from_secs(60), both).await;
        let (status, _, body) = both.unwrap();
        (status, body)
    }

    /// Writes `on`'s state key as it is, with `and`, as every writer of a role binding is to.
    async fn moves(&self, on: &Scope, and: Vec<Operation>) {
        let key = match on {
            Scope::Platform => at("iam/platform/state"),
            on => state_key(on).unwrap(),
        };
        let value = self.store.get(&key).await.unwrap().unwrap().value;
        let mut writes = vec![Operation::Put { key, value }];
        writes.extend(and);
        let moved = self.store.transact(Transaction::new(Vec::new(), writes));
        moved.await.unwrap();
    }

    async fn revoke(&self, on: &Scope, binding: &str) {
        let gone = Operation::Delete { key: at(binding) };
        self.moves(on, vec![gone]).await;
    }
}

/// E2, E3, E8: a role taken away between the decision and the commit, on the project or above it,
/// refuses the write, which leaves everything as it was. A change of another's role does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_decided_before_its_grant_went_is_refused() {
    for on in [web(), org()] {
        for asked in in_project() {
            let what = format!("{} {} on {on:?}", asked.0, asked.1);
            let e = Env::filled().await;
            let before = e.values().await;
            let editor = e.grant(&on, "editor", "eddy").await;
            let taken = async || e.revoke(&on, &editor).await;
            let (status, body) = e.call_then(e.user("eddy"), asked.clone(), taken).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert_eq!(e.values().await, before, "{what}");
            e.grant(&on, "editor", "eddy").await;
            let other = async || e.moves(&on, Vec::new()).await;
            let (status, body) = e.call_then(e.user("eddy"), asked, other).await;
            assert_eq!(status, StatusCode::OK, "{what}: {body}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// E6, E7: a write decided on a project that was deleted since, and made again under its name, does
/// not land in the new one, whoever asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_does_not_land_in_a_project_made_again() {
    for asked in in_project() {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::filled().await;
        let old = uid(&e.store, &web()).await;
        let before = e.values().await;
        let again = async || change_state(&e.st, &web(), old, Meanwhile::MadeAgain).await;
        let (status, body) = e.call_then(Roles::default(), asked, again).await;
        assert_eq!(status, StatusCode::CONFLICT, "{what}: {body}");
        assert!(body.contains("ABORTED"), "{what}: {body}");
        assert_eq!(e.values().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// E34: the same as the first for what is the platform's, by the platform's own state key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_write_decided_before_its_grant_went_is_refused() {
    let olga = || As::operator("olga");
    for asked in [
        ("PATCH", TYPE, labels(), TYPE_KEY),
        ("DELETE", TYPE, json!({}), TYPE_KEY),
        ("PATCH", NODE, labels(), NODE_KEY),
        ("DELETE", NODE, json!({}), NODE_KEY),
    ] {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::filled().await;
        write_node(&e, &["compute"]).await;
        let before = e.values().await;
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert_eq!(e.values().await, before, "{what}");
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let other = async || e.moves(&Scope::Platform, Vec::new()).await;
        let (_, body) = e.call_then(olga(), asked, other).await;
        // Written, whatever this store, which has no members, then says of a node.
        assert_ne!(e.values().await, before, "{what}: {body}");
        e.store.shutdown().await.unwrap();
    }
}

/// An administrator's key taken off the list between the decision and the commit writes nothing, in
/// a project or on the platform; one still on the list, changed meanwhile, goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_removed_before_the_write_writes_nothing() {
    let named = |name: &str, fingerprint| AdminKey {
        name: Name::new(name).unwrap(),
        fingerprint,
    };
    let ours = named("test", testing::admin_key().1);
    let other = named("other", torngat_pki::admin::AdminFingerprint([9; 32]));
    let on_platform = ("PATCH", TYPE, labels(), TYPE_KEY);
    for asked in in_project().into_iter().chain([on_platform]) {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::filled().await;
        let before = e.values().await;
        let write = async |keys: Vec<AdminKey>| {
            testing::write_keys(&e.store, &AdminKeys::new(keys).unwrap()).await;
        };
        let removed = async || write(vec![other.clone()]).await;
        let (status, body) = e.call_then(Roles::default(), asked.clone(), removed).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
        assert_eq!(e.values().await, before, "{what}");
        write(vec![ours.clone()]).await;
        // A refusal is from a list kept for a second.
        e.st.admin_keys.forget().await;
        let added = async || write(vec![ours.clone(), other.clone()]).await;
        let (status, body) = e.call_then(Roles::default(), asked, added).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        e.store.shutdown().await.unwrap();
    }
}

/// A project whose delete begins between the decision and the commit takes no create and no change,
/// and what is in it can still be deleted: it could not be emptied otherwise. The same when the
/// delete had begun before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_being_deleted_takes_deletes_only() {
    for asked in in_project() {
        for before in [false, true] {
            let what = format!("{} {}, begun before: {before}", asked.0, asked.1);
            let e = Env::filled().await;
            let uid = uid(&e.store, &web()).await;
            let begins = async || change_state(&e.st, &web(), uid, Meanwhile::DeleteBegan).await;
            let (status, body) = if before {
                begins().await;
                let (method, uri, body, _) = asked.clone();
                let (status, _, body) = e.call(Roles::default(), method, uri, body).await;
                (status, body)
            } else {
                e.call_then(Roles::default(), asked.clone(), begins).await
            };
            if asked.0 == "DELETE" {
                assert_eq!(status, StatusCode::OK, "{what}: {body}");
                assert_eq!(e.value(asked.3).await, None, "{what}");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
                assert!(body.contains("is being deleted"), "{what}: {body}");
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// E30: what a project that is not there left behind (from before projects were objects) is changed
/// and deleted by the administrator's key: the proof is that there is no state key. A project made
/// meanwhile is not the one that was asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_missing_project_left_is_still_changed_and_deleted() {
    for asked in in_project().into_iter().skip(1) {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::filled().await;
        let state = StateKey {
            uid: Uuid::now_v7(),
            state: Life::Active,
        };
        let key = state_key(&web()).unwrap();
        e.delete(key.as_str()).await;
        let made = async || e.put_raw(key.as_str(), state.encode().unwrap()).await;
        let before = e.values().await;
        let (status, body) = e.call_then(Roles::default(), asked.clone(), made).await;
        assert_eq!(status, StatusCode::CONFLICT, "{what}: {body}");
        assert_eq!(e.values().await, before, "{what}");
        e.delete(key.as_str()).await;
        let nothing = async || {};
        let (status, body) = e.call_then(Roles::default(), asked, nothing).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        e.store.shutdown().await.unwrap();
    }
}

/// Allows everything, and changes the organization's state key after each decision.
#[derive(Debug)]
struct Storm(Store, AtomicUsize);

impl Evaluator for Storm {
    fn decide(
        &self,
        _: &Facts,
        _: &Who,
        _: Permission,
        _: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let key = state_key(&org()).unwrap();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let value = self.0.get(&key).await.unwrap().unwrap().value;
                let put = self.0.put(key, value, Precondition::None);
                put.await.unwrap();
            });
        });
        Ok(Outcome::Allow {
            by: torngat_iam::By::AdminKey,
        })
    }
}

/// E31: a write whose decision never holds is decided ten times in all, then told to be sent again,
/// also where its handler reads its object again after a conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_is_decided_again_ten_times_at_most() {
    for (method, uri, body, _) in in_project() {
        let what = format!("{method} {uri}");
        let e = Env::filled().await;
        let before = e.values().await;
        let storm = Arc::new(Storm(e.store.clone(), AtomicUsize::new(0)));
        let app = crate::router_with(e.st.clone(), storm.clone());
        let r = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(testing::admin())
            .body(Body::from(body.to_string()))
            .unwrap();
        let (head, body) = app.oneshot(r).await.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(head.status, StatusCode::CONFLICT, "{what}: {body}");
        assert!(body.contains("ABORTED"), "{what}: {body}");
        assert_eq!(storm.1.load(Ordering::SeqCst), 10, "{what}");
        assert_eq!(e.values().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// E25a: what a request writes after its first commit ends what that began, and is not undone by a
/// role taken away in between: a volume type marked for its delete is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_taken_away_after_the_first_commit_leaves_no_half_delete() {
    let e = Env::filled().await;
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (marked, go) = e.store.pause_after_next_put(at(TYPE_KEY));
    let meanwhile = async {
        marked.await.unwrap();
        e.revoke(&Scope::Platform, &admin).await;
        drop(go);
    };
    let delete = e.call(As::operator("olga"), "DELETE", TYPE, json!({}));
    let both = async { tokio::join!(delete, meanwhile).0 };
    let both = tokio::time::timeout(Duration::from_secs(60), both).await;
    let (status, _, body) = both.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(e.value(TYPE_KEY).await, None);
    e.store.shutdown().await.unwrap();
}

/// A change of a project moves its state key: the decision of a user reads its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_a_project_moves_its_state_key() {
    let e = Env::new().await;
    let state = async || {
        let read = e.store.get(&state_key(&web()).unwrap()).await;
        read.unwrap().unwrap()
    };
    let before = state().await;
    let uri = "/v1/orgs/acme/projects/web";
    let (status, _, body) = e.call(Roles::default(), "PATCH", uri, labels()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = state().await;
    assert_eq!(after.value, before.value);
    assert!(after.revision > before.revision);
    e.store.shutdown().await.unwrap();
}

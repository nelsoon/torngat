//! I8: the first write of a request holds only while what decided it does (`crate::auth::proof`). Each
//! request here is decided, stops at its handler's first read, and goes on once something changed.

use std::time::Duration;

use time::OffsetDateTime;
use torngat_api::node::{MemberKind, MemberState};
use torngat_api::tenancy::State as Life;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Operation, Transaction};

use super::*;
use crate::admin_keys::{AdminKey, AdminKeys};
use crate::tenancy::race_tests::{Meanwhile, change_state};

pub(super) const NETWORK: &str = "/v1/orgs/acme/projects/web/networks/n1";
const NETWORK_KEY: &str = "network/orgs/acme/projects/web/networks/n1";
pub(super) const INSTANCE: &str = "/v1/orgs/acme/projects/web/instances/vm";
const INSTANCE_KEY: &str = "compute/orgs/acme/projects/web/instances/vm";
const IMAGE_KEY: &str = "images/orgs/acme/projects/web/images/i1";
const NEW_IMAGE: &str = "/v1/orgs/acme/projects/web/images?image_id=i1";
const TYPE: &str = "/v1/platform/volumeTypes/fast";
const TYPE_KEY: &str = "platform/volumetypes/fast";
const NODE: &str = "/v1/platform/nodes/n1";
const NODE_KEY: &str = "platform/nodes/n1";
const IDENTITY_KEY: &str = "platform/nodeidentities/n1";
const LEVEL_KEY: &str = "platform/settings/level";
pub(super) const UPLOAD_KEY: &str = "images/orgs/acme/projects/web/images/up";
const FINISH: &str = "/v1/orgs/acme/projects/web/images/up/upload:finish";
pub(super) const CORP_KEY: &str = "iam/orgs/acme/providers/corp";
const NEW_OPS: &str = "/v1/platform/identityProviders?identity_provider_id=new";
const OPS: &str = "/v1/platform/identityProviders/ops";
const STOP_OPS: &str = "/v1/platform/identityProviders/ops:disable";
const START_OPS: &str = "/v1/platform/identityProviders/ops:enable";
const OPS_KEY: &str = "iam/platform/providers/ops";
const NEW_OPS_KEY: &str = "iam/platform/providers/new";
const GONE_OPS_KEY: &str = "iam/gone/platform/providers/ops";
const OPS_LAST_KEY: &str = "iam/platform/providerchange";
const VOLUME_KEY: &str = "storage/orgs/acme/projects/web/volumes/v1";

const ADDRESS: &str = "10.0.0.9:7445";
const FORCE: &str = "/v1/platform/nodes/n1:forceRemoveRole";
const SUSPENSIONS: &str = "/v1/platform/suspensions";
const WEB_SUSPENSION: &str = "holds/orgs/acme/projects/web";

const OTHER_KEY: AdminFingerprint = AdminFingerprint([9; 32]);

fn admin_key(name: &str, fingerprint: AdminFingerprint) -> AdminKey {
    let name = Name::new(name).unwrap();
    AdminKey { name, fingerprint }
}

/// A request: its method and URI, its body, and the first key its handler reads.
pub(super) type Asked = (&'static str, &'static str, Value, &'static str);

pub(super) fn labels() -> Value {
    json!({"labels": {"env": "dev"}})
}

fn image() -> Value {
    let checksum = json!({"sha256": "0".repeat(64)});
    let source = json!({"url": "https://images.example/i", "checksum": checksum});
    json!({"spec": {"source": source, "volume_type": "fast"}})
}

fn suspension_of_web() -> Value {
    json!({"organization": "acme", "project": "web", "level": "stopped", "reason": "unpaid"})
}

/// A create, changes and deletes in the project `web`, of what [`Env::fill`] made.
pub(super) fn in_project() -> [Asked; 5] {
    [
        ("POST", NEW_IMAGE, image(), TYPE_KEY),
        ("PATCH", NETWORK, labels(), NETWORK_KEY),
        ("PATCH", INSTANCE, labels(), INSTANCE_KEY),
        ("DELETE", NETWORK, json!({}), NETWORK_KEY),
        ("DELETE", INSTANCE, json!({}), INSTANCE_KEY),
    ]
}

/// [`Env::moves`] in `store`.
pub(super) async fn moves(store: &Store, on: &Scope, and: Vec<Operation>) {
    let key = match on {
        Scope::Platform => at("iam/platform/state"),
        on => state_key(on).unwrap(),
    };
    let value = store.get(&key).await.unwrap().unwrap().value;
    let mut writes = vec![Operation::Put { key, value }];
    writes.extend(and);
    let moved = store.transact(Transaction::new(Vec::new(), writes));
    moved.await.unwrap();
}

impl Env {
    /// [`Env::new`] with the volume type `fast`, and a network and an instance of `web`.
    pub(super) async fn filled() -> Self {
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

    /// The image `up` of `web`, all of it uploaded, for the finish of its upload.
    pub(super) async fn upload(&self) {
        let (disk, uid) = (&b"disk"[..], Uuid::now_v7());
        let source = json!({"checksum": {"sha256": torngat_pki::hex_sha256(disk)}});
        let meta = json!({"name": "up", "scope": web(), "uid": uid, "generation": 1});
        let spec = json!({"source": source, "volume_type": "fast"});
        let up = json!({"metadata": meta, "spec": spec});
        self.put(UPLOAD_KEY, up).await;
        let uploads = self.st.uploads.as_ref().unwrap();
        uploads.put_part(uid, 1, disk).await.unwrap();
    }

    /// The identity of the node `n1`, which has no record, and two join tokens bound to its name.
    async fn identity_left(&self) -> [String; 2] {
        self.put(IDENTITY_KEY, json!({})).await;
        let tokens = [1, 2].map(|i| format!("platform/jointokens/t{i}"));
        for token in &tokens {
            self.put(token, json!({"node": "n1"})).await;
        }
        tokens
    }

    /// The answer to `asked`, with `meanwhile` run beside it.
    pub(super) async fn call_beside(
        &self,
        who: impl Evaluator + 'static,
        (method, uri, body): (&str, &str, Value),
        meanwhile: impl Future<Output = ()>,
    ) -> (StatusCode, String) {
        let both = async { tokio::join!(self.call(who, method, uri, body), meanwhile).0 };
        let both = tokio::time::timeout(Duration::from_secs(60), both).await;
        let (status, _, body) = both.unwrap();
        (status, body)
    }

    /// Everything a request of these tests could write.
    pub(super) async fn values(&self) -> Vec<Option<Vec<u8>>> {
        let mut values = Vec::new();
        for key in [IMAGE_KEY, NETWORK_KEY, INSTANCE_KEY, TYPE_KEY, NODE_KEY] {
            values.push(self.value(key).await);
        }
        values
    }

    /// Moves the state key of `web` after each read of it, from now on: a write on what was read then
    /// is refused. Ends after `tries`, or once nothing has read it for 10 seconds.
    fn beaten(&self, tries: usize) -> impl Future<Output = ()> {
        let pause = || self.store.pause_after_next_get(at(WEB_STATE));
        let (mut read, mut go) = pause();
        async move {
            for _ in 0..tries {
                if tokio::time::timeout(Duration::from_secs(10), read)
                    .await
                    .is_err()
                {
                    break;
                }
                self.moves(&web(), Vec::new()).await;
                let next = pause();
                read = next.0;
                drop(std::mem::replace(&mut go, next.1));
            }
        }
    }

    /// Every suspension there is, those resumed, and the state of `web`.
    async fn held(&self) -> Vec<(Key, Vec<u8>)> {
        let all = self.store.export().await.unwrap().into_iter();
        all.filter(|(k, _)| k.as_str().starts_with("holds/") || k.as_str() == WEB_STATE)
            .map(|(k, v)| (k, v.value))
            .collect()
    }

    pub(super) async fn value(&self, key: &str) -> Option<Vec<u8>> {
        self.store.get(&at(key)).await.unwrap().map(|v| v.value)
    }

    /// The answer to `asked`, with `change` made between its decision and its handler's first read.
    pub(super) async fn call_then(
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
        self.call_beside(who, (method, uri, body), meanwhile).await
    }

    /// Writes `on`'s state key as it is, with `and`, as every writer of a role binding is to.
    pub(super) async fn moves(&self, on: &Scope, and: Vec<Operation>) {
        moves(&self.store, on, and).await;
    }

    pub(super) async fn revoke(&self, on: &Scope, binding: &str) {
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

/// The same for a provider's stop and its start: the role on the organization taken away between the
/// decision and the commit refuses them, and the provider stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_or_a_start_decided_before_its_grant_went_is_refused() {
    for (stop, uri) in [
        (true, "/v1/orgs/acme/identityProviders/corp:disable"),
        (false, "/v1/orgs/acme/identityProviders/corp:enable"),
    ] {
        let e = Env::new().await;
        let mut corp = provider(&org(), Uuid::from_u128(9));
        corp["metadata"]["name"] = json!("corp");
        corp["spec"]["disabled"] = json!(!stop);
        e.put(CORP_KEY, corp).await;
        let read = e.store.get(&at(CORP_KEY)).await.unwrap().unwrap();
        let etag = crate::revision::etag(e.st.cluster, read.revision);
        let body = if stop {
            json!({})
        } else {
            json!({"etag": etag})
        };
        let asked = ("POST", uri, body, CORP_KEY);
        let admin = e.grant(&org(), "admin", "ann").await;
        let taken = async || e.revoke(&org(), &admin).await;
        let (status, body) = e.call_then(e.user("ann"), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert_eq!(e.value(CORP_KEY).await, Some(read.value), "{uri}");
        e.grant(&org(), "admin", "ann").await;
        let other = async || e.moves(&org(), Vec::new()).await;
        let (status, body) = e.call_then(e.user("ann"), asked, other).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let now: Value = serde_json::from_slice(&e.value(CORP_KEY).await.unwrap()).unwrap();
        assert_eq!(now["spec"]["disabled"], json!(stop), "{uri}");
        e.store.shutdown().await.unwrap();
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

/// A suspension is made, changed and resumed by a decision on the platform: with the right to it gone between that
/// decision and the commit, nothing is written. Another write on the platform does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_decided_before_its_grant_went_is_refused() {
    let e = Env::new().await;
    let olga = || As::operator("olga");
    for step in ["made", "changed", "resumed", "made again", "resumed unread"] {
        let mut method = "POST";
        let (uri, body) = match step {
            "changed" | "resumed" => {
                let hold = e.value(WEB_SUSPENSION).await.unwrap();
                let hold: Value = serde_json::from_slice(&hold).unwrap();
                let id = hold["uid"].as_str().unwrap();
                if step == "changed" {
                    method = "PATCH";
                    let body = json!({"deletes": "allowed", "reason": "abuse"});
                    (format!("{SUSPENSIONS}/{id}"), body)
                } else {
                    (
                        format!("{SUSPENSIONS}/{id}:resume"),
                        json!({"reason": "paid"}),
                    )
                }
            }
            "resumed unread" => {
                e.put(WEB_SUSPENSION, json!("no record")).await;
                let body = json!({"organization": "acme", "project": "web", "reason": "x"});
                (format!("{SUSPENSIONS}:resume"), body)
            }
            _ => (SUSPENSIONS.to_owned(), suspension_of_web()),
        };
        let asked: Asked = (method, uri.leak(), body, WEB_SUSPENSION);
        let before = e.held().await;
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{step}: {body}");
        assert_eq!(e.held().await, before, "{step}");

        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let other = async || e.moves(&Scope::Platform, Vec::new()).await;
        let (status, body) = e.call_then(olga(), asked, other).await;
        assert_eq!(status, StatusCode::OK, "{step}: {body}");
        assert_ne!(e.held().await, before, "{step}");
        e.revoke(&Scope::Platform, &admin).await;
    }
    e.store.shutdown().await.unwrap();
}

/// The decision on a suspension reads nothing of what it suspends: what is written to the state key of
/// that between the suspension's last read of it and its commit is seen all the same. A project that is
/// being deleted, gone or made again by then takes no suspension; one put back does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_does_not_land_on_a_project_marked_or_made_again() {
    for (change, want) in [
        (Meanwhile::PutBack, StatusCode::OK),
        (Meanwhile::DeleteBegan, StatusCode::BAD_REQUEST),
        (Meanwhile::Deleted, StatusCode::NOT_FOUND),
        (Meanwhile::MadeAgain, StatusCode::CONFLICT),
        (Meanwhile::Unreadable, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let e = Env::new().await;
        let uid = uid(&e.store, &web()).await;
        let (looks, look) = e.store.pause_next_get(at(WEB_SUSPENSION));
        let meanwhile = async {
            // It read the state key before it looked for a suspension: the next read is its last.
            looks.await.unwrap();
            let (read, go) = e.store.pause_after_next_get(at(WEB_STATE));
            drop(look);
            read.await.unwrap();
            change_state(&e.st, &web(), uid, change).await;
            drop(go);
        };
        let asked = ("POST", SUSPENSIONS, suspension_of_web());
        let (status, body) = e.call_beside(Roles::default(), asked, meanwhile).await;
        assert_eq!(status, want, "{change:?}: {body}");
        let suspended = e.value(WEB_SUSPENSION).await.is_some();
        assert_eq!(suspended, want == StatusCode::OK, "{change:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// The same for a change of a suspension: on a project marked for deletion, gone or made again between
/// the change's read of its state key and its commit, the suspension stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_not_changed_on_a_project_marked_or_made_again() {
    for (change, want) in [
        (Meanwhile::PutBack, StatusCode::OK),
        (Meanwhile::DeleteBegan, StatusCode::BAD_REQUEST),
        (Meanwhile::Deleted, StatusCode::NOT_FOUND),
        (Meanwhile::MadeAgain, StatusCode::BAD_REQUEST),
        (Meanwhile::Unreadable, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let e = Env::new().await;
        let uid = uid(&e.store, &web()).await;
        let made = e.call(Roles::default(), "POST", SUSPENSIONS, suspension_of_web());
        assert_eq!(made.await.0, StatusCode::OK);
        let before = e.value(WEB_SUSPENSION).await.unwrap();
        let hold: Value = serde_json::from_slice(&before).unwrap();
        let uri = format!("{SUSPENSIONS}/{}", hold["uid"].as_str().unwrap());
        let (read, go) = e.store.pause_after_next_get(at(WEB_STATE));
        let meanwhile = async {
            read.await.unwrap();
            change_state(&e.st, &web(), uid, change).await;
            drop(go);
        };
        let body = json!({"deletes": "allowed", "reason": "abuse"});
        let asked = ("PATCH", uri.as_str(), body);
        let (status, body) = e.call_beside(Roles::default(), asked, meanwhile).await;
        assert_eq!(status, want, "{change:?}: {body}");
        let changed = e.value(WEB_SUSPENSION).await.unwrap() != before;
        assert_eq!(changed, want == StatusCode::OK, "{change:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// #557: the same for every write of a platform provider, the emergency stop too: a role or a key
/// taken away between the decision and the commit refuses it and leaves the providers as they were.
/// A change of another's does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_of_a_platform_provider_decided_before_its_grant_went_is_refused() {
    let ours = admin_key("test", testing::admin_key().1);
    let other = admin_key("other", OTHER_KEY);
    let olga = || As::operator("olga");
    for action in ["create", "update", "disable", "enable", "delete"] {
        let e = Env::new().await;
        let mut ops = provider(&Scope::Platform, Uuid::from_u128(9));
        ops["metadata"]["name"] = json!("ops");
        ops["spec"]["disabled"] = json!(matches!(action, "enable" | "delete"));
        let new = json!({"spec": {"issuer": "https://new.example", "audiences": ["ops"]}});
        let asked = async || -> Asked {
            e.put(OPS_KEY, ops.clone()).await;
            let read = e.store.get(&at(OPS_KEY)).await.unwrap().unwrap();
            let etag = crate::revision::etag(e.st.cluster, read.revision);
            match action {
                "create" => ("POST", NEW_OPS, new.clone(), OPS_LAST_KEY),
                "update" => ("PATCH", OPS, labels(), OPS_KEY),
                "disable" => ("POST", STOP_OPS, json!({}), OPS_KEY),
                "enable" => ("POST", START_OPS, json!({"etag": etag}), OPS_KEY),
                _ => ("DELETE", OPS, json!({}), OPS_KEY),
            }
        };
        let providers = async || {
            let mut values = Vec::new();
            for key in [OPS_KEY, NEW_OPS_KEY, GONE_OPS_KEY, OPS_LAST_KEY] {
                values.push(e.value(key).await);
            }
            values
        };
        let write_keys = async |keys: Vec<AdminKey>| {
            testing::write_keys(&e.store, &AdminKeys::new(keys).unwrap()).await;
        };

        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let ask = asked().await;
        let before = providers().await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), ask.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {body}");
        assert_eq!(providers().await, before, "{action}, a role");
        let removed = async || write_keys(vec![other.clone()]).await;
        let (status, body) = e.call_then(Roles::default(), ask, removed).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}: {body}");
        assert_eq!(providers().await, before, "{action}, a key");

        write_keys(vec![ours.clone()]).await;
        // A refusal is from a list kept for a second.
        e.st.admin_keys.forget().await;
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let moved = async || e.moves(&Scope::Platform, Vec::new()).await;
        let (status, body) = e.call_then(olga(), asked().await, moved).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
        assert_ne!(providers().await, before, "{action}");
        e.store.shutdown().await.unwrap();
    }
}

/// Whoever is to be suspended can move the state key that the suspension is written on, with every change of
/// a role, a provider, a tag key, a tag, a deny rule or the project: the suspension outlasts more of these
/// than any other write would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_outlasts_changes_of_what_it_is_on() {
    let e = Env::new().await;
    let beaten = e.beaten(4 * crate::crud::CAS_RETRIES);
    let asked = ("POST", SUSPENSIONS, suspension_of_web());
    let (status, body) = e.call_beside(Roles::default(), asked, beaten).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(e.value(WEB_SUSPENSION).await.is_some());
    e.store.shutdown().await.unwrap();
}

/// So does a change that makes a suspension stricter: it is against the same people.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stricter_suspension_outlasts_changes_of_what_it_is_on() {
    let e = Env::new().await;
    let mut allowed = suspension_of_web();
    allowed["deletes"] = json!("allowed");
    let made = e.call(Roles::default(), "POST", SUSPENSIONS, allowed).await;
    let made: Value = serde_json::from_str(&made.2).unwrap();
    let uri = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
    let beaten = e.beaten(4 * crate::crud::CAS_RETRIES);
    let refuse = json!({"deletes": "refused", "reason": "evidence"});
    let asked = ("PATCH", uri.as_str(), refuse);
    let (status, body) = e.call_beside(Roles::default(), asked, beaten).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let changed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(changed["deletes"], "refused");
    e.store.shutdown().await.unwrap();
}

/// A deny rule made between a suspension's read of its organization and its write: the suspension goes round
/// again, and both are there. Its read is the only one that waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_and_a_deny_rule_made_at_once_are_both_there() {
    const RULE: &str = "/v1/orgs/acme/denyRules?deny_rule_id=no-reads";
    let e = Env::new().await;
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "all"}], "permissions": ["network.networks.list"],
    }});
    let (reached, go) = e.store.pause_after_next_get(state_key(&org()).unwrap());
    let made = async {
        reached.await.unwrap();
        let (status, _, body) = e.call(Roles::default(), "POST", RULE, rule).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        drop(go);
    };
    let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
    let asked = ("POST", SUSPENSIONS, suspension);
    let (status, body) = e.call_beside(Roles::default(), asked, made).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(e.value("holds/orgs/acme").await.is_some());
    let rules = given_on(&org(), "denyrules").unwrap();
    assert_eq!(e.store.list(&rules, None, 10).await.unwrap().len(), 1);
    e.store.shutdown().await.unwrap();
}

/// A suspension that is beaten at every try ends with its time, and leaves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_that_does_not_land_ends_and_leaves_nothing() {
    let e = Env::new().await;
    let st = e.operators();
    let by = crate::auth::proof::let_in(&st, &Scope::Platform).await;
    let (by, before) = (by.unwrap(), e.held().await);
    let asked = serde_json::from_value(suspension_of_web()).unwrap();
    let within = Duration::from_millis(300);
    let ended = tokio::select! {
        ended = crate::platform::suspensions::create(&st, &by, asked, within) => Some(ended),
        () = e.beaten(usize::MAX) => None,
    };
    let refused = matches!(ended, Some(Err(crate::ApiError::Aborted(_))));
    assert!(refused, "{ended:?}");
    assert_eq!(e.held().await, before);
    e.store.shutdown().await.unwrap();
}

/// An administrator's key taken off the list between the decision and the commit writes nothing, in
/// a project or on the platform; one still on the list, changed meanwhile, goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_removed_before_the_write_writes_nothing() {
    let ours = admin_key("test", testing::admin_key().1);
    let other = admin_key("other", OTHER_KEY);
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

/// The same for a node of which only the identity is left, whose removal has no record to mark: it is
/// not revoked by a key or a role that is gone, and the join tokens bound to its name stay. With the
/// role still there all of it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_is_not_revoked_on_an_old_decision() {
    let ours = AdminKeys::new(vec![admin_key("test", testing::admin_key().1)]).unwrap();
    let other = AdminKeys::new(vec![admin_key("other", OTHER_KEY)]).unwrap();
    let asked = ("DELETE", NODE, json!({}), NODE_KEY);
    let olga = || As::operator("olga");
    for bound in [false, true] {
        let e = Env::new().await;
        let tokens = e.identity_left().await;
        if !bound {
            for token in &tokens {
                e.delete(token).await;
            }
        }
        let left = async || {
            let mut left = vec![e.value(IDENTITY_KEY).await];
            for token in &tokens {
                left.push(e.value(token).await);
            }
            left
        };
        let before = left().await;
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "bound: {bound}: {body}");
        assert_eq!(left().await, before, "bound: {bound}");
        let removed = async || testing::write_keys(&e.store, &other).await;
        let answer = e.call_then(Roles::default(), asked.clone(), removed);
        let (status, body) = answer.await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "bound: {bound}: {body}");
        assert_eq!(left().await, before, "bound: {bound}");
        testing::write_keys(&e.store, &ours).await;
        // A refusal is from a list kept for a second.
        e.st.admin_keys.forget().await;
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let (status, body) = e.call_then(olga(), asked.clone(), async || {}).await;
        assert_eq!(status, StatusCode::OK, "bound: {bound}: {body}");
        assert_eq!(left().await, [None, None, None], "bound: {bound}");
        e.store.shutdown().await.unwrap();
    }
}

/// A role taken away between two of the join tokens that go with a node's identity leaves no half
/// removal: what the first commit began is ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_taken_away_between_two_tokens_leaves_no_half_removal() {
    let e = Env::new().await;
    let tokens = e.identity_left().await;
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (deleted, go) = e.store.pause_after_next_put(at(&tokens[0]));
    let meanwhile = async {
        deleted.await.unwrap();
        assert!(e.value(&tokens[1]).await.is_some());
        e.revoke(&Scope::Platform, &admin).await;
        drop(go);
    };
    let delete = ("DELETE", NODE, json!({}));
    let answer = e.call_beside(As::operator("olga"), delete, meanwhile);
    let (status, body) = answer.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for key in [IDENTITY_KEY, &tokens[0], &tokens[1]] {
        assert_eq!(e.value(key).await, None, "{key}");
    }
    e.store.shutdown().await.unwrap();
}

/// A project whose delete begins between the decision and the commit takes no create and no change,
/// and what is in it can still be deleted: it could not be emptied otherwise. The same when the
/// delete had begun before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_being_deleted_takes_deletes_only() {
    let finish = ("POST", FINISH, json!({}), UPLOAD_KEY);
    for asked in in_project().into_iter().chain([finish]) {
        for before in [false, true] {
            let what = format!("{} {}, begun before: {before}", asked.0, asked.1);
            let e = Env::filled().await;
            e.upload().await;
            let up = e.value(UPLOAD_KEY).await;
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
            assert_eq!(e.value(UPLOAD_KEY).await, up, "{what}");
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

/// Allows everything, and changes the key after each decision.
#[derive(Debug)]
struct Storm(Store, Key, AtomicUsize);

impl Evaluator for Storm {
    fn decide(
        &self,
        _: &Facts,
        _: &Who,
        _: Permission,
        _: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        self.2.fetch_add(1, Ordering::SeqCst);
        let key = self.1.clone();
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
        e.gives_up(state_key(&org()).unwrap(), method, uri, body)
            .await;
        assert_eq!(e.values().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// The requests that the controller program writes for, on the proof of their decision
/// ([`crate::auth::Authorized::operate`]), and the key that each changes. The first key read once
/// the request was let in is the handler's or the operation's.
fn operations() -> [(Asked, &'static str); 2] {
    const TOKEN: &str = "/v1/platform/nodes/n1:renewalToken";
    const LEVEL: &str = "/v1/platform/settings/level";
    let hold = json!({"hold": true});
    [
        (("POST", TOKEN, json!({}), NODE_KEY), IDENTITY_KEY),
        (("PUT", LEVEL, hold, LEVEL_KEY), LEVEL_KEY),
    ]
}

impl Env {
    /// The request is `ABORTED` after ten decisions, each followed by a change of `state`.
    async fn gives_up(&self, state: Key, method: &str, uri: &str, body: Value) {
        let what = format!("{method} {uri}");
        let storm = Arc::new(Storm(self.store.clone(), state, AtomicUsize::new(0)));
        let app = self.app(storm.clone());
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
        assert_eq!(storm.2.load(Ordering::SeqCst), 10, "{what}");
    }

    /// [`Env::new`], whose cluster level is not held, with the node `n1`, enrolled.
    async fn enrolled() -> Self {
        let e = Self::new().await;
        write_node(&e, &["compute"]).await;
        let identity = json!({
            "spki_sha256": "cd".repeat(32), "key_storage": "file", "node_uid": Uuid::from_u128(1),
            "issue_time": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z",
        });
        e.put(IDENTITY_KEY, identity).await;
        e
    }
}

/// A role or a key taken away between the decision and an operation of the controller program: the
/// operation writes nothing, and the request is refused. A change of another's role does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_decided_before_its_grant_went_writes_nothing() {
    let olga = || As::operator("olga");
    let ours = AdminKeys::new(vec![admin_key("test", testing::admin_key().1)]).unwrap();
    let other = AdminKeys::new(vec![admin_key("other", OTHER_KEY)]).unwrap();
    for (asked, key) in operations() {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::enrolled().await;
        let before = e.value(key).await;
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert_eq!(e.value(key).await, before, "{what}");
        let removed = async || testing::write_keys(&e.store, &other).await;
        let answer = e.call_then(Roles::default(), asked.clone(), removed);
        let (status, body) = answer.await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
        assert_eq!(e.value(key).await, before, "{what}");
        testing::write_keys(&e.store, &ours).await;
        // A refusal is from a list kept for a second.
        e.st.admin_keys.forget().await;
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let moved = async || e.moves(&Scope::Platform, Vec::new()).await;
        let (status, body) = e.call_then(olga(), asked, moved).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_ne!(e.value(key).await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// An operation whose request's decision never holds is asked ten times in all, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_is_decided_again_ten_times_at_most() {
    for ((method, uri, body, _), key) in operations() {
        let e = Env::enrolled().await;
        let before = e.value(key).await;
        // What the key of an administrator is decided from on the platform: the list of the keys.
        let list = at("platform/settings/adminkeys");
        e.gives_up(list, method, uri, body).await;
        assert_eq!(e.value(key).await, before, "{uri}");
        e.store.shutdown().await.unwrap();
    }
}

impl Env {
    /// The node `n1`, a standby whose report is stamped at `reported`, and its member record, in
    /// state `state`: its id.
    async fn member(&self, state: MemberState, reported: OffsetDateTime) -> u64 {
        let spec = json!({"roles": ["standby-controller"], "peer_address": ADDRESS});
        self.node(spec, reported).await;
        self.record(state).await
    }

    /// The member record of `n1`, a standby's in state `state`: its id.
    async fn record(&self, state: MemberState) -> u64 {
        let now = OffsetDateTime::now_utc();
        let made = new_member("n1", MemberKind::NonVoting);
        let id = torngat_members::create(&self.store, &made, now)
            .await
            .unwrap();
        if state != MemberState::Adding {
            let from = [MemberState::Adding];
            let set = torngat_members::set_state(&self.store, id, &from, state, now);
            set.await.unwrap();
        }
        id
    }

    /// The node `n1` with `spec`, which passes a controller's checks, beside the first member.
    async fn node(&self, spec: Value, reported: OffsetDateTime) {
        let first = new_member("c0", MemberKind::Controller);
        torngat_members::init_first(&self.store, first, OffsetDateTime::now_utc())
            .await
            .unwrap();
        let list = ["ab".repeat(32)];
        let boot = json!({"version": 1, "required": false, "pk": list, "kek": list, "db": list,
            "boot": list});
        self.put("platform/settings/boot", boot).await;
        let rfc3339 = &time::format_description::well_known::Rfc3339;
        let tpm = json!({"required": false});
        self.put("platform/settings/tpm", tpm).await;
        let node = json!({
            "metadata": {"name": "n1", "scope": Scope::Platform, "uid": Uuid::from_u128(1)},
            "spec": spec,
            "status": {"phase": "active", "membership": {},
                "membership_time": reported.format(rfc3339).unwrap()},
        });
        self.put(NODE_KEY, node).await;
        let identity = json!({
            "spki_sha256": "cd".repeat(32), "key_storage": "tpm", "node_uid": Uuid::from_u128(1),
            "issue_time": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z",
        });
        self.put(IDENTITY_KEY, identity).await;
    }

    /// Puts `keys` in the place of the administrators' keys.
    async fn keys(&self, keys: Vec<AdminKey>) {
        testing::write_keys(&self.store, &AdminKeys::new(keys).unwrap()).await;
    }

    /// The nodes, and the members with their counter, as stored.
    async fn members(&self) -> Vec<(Key, Vec<u8>)> {
        let prefixes = [["raft"], ["nodes"]].map(|p| Prefix::new("platform", p).unwrap());
        let (rows, _) = self.store.read_prefixes(&prefixes).await.unwrap();
        rows.into_iter().map(|(k, v)| (k, v.value)).collect()
    }
}

fn new_member(node: &str, kind: MemberKind) -> torngat_members::NewMember {
    torngat_members::NewMember {
        node: Name::new(node).unwrap(),
        kind,
        address: Some(ADDRESS.parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    }
}

/// An update of a node that changes nothing makes no commit, and the member record is made to follow
/// the stored roles and address all the same: the first write of that rests on the decision. A role
/// taken away before it leaves the node and the members as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_changes_nothing_follows_the_roles_only_while_it_may() {
    let olga = || As::operator("olga");
    let other = "10.0.0.8:7445";
    let standby = json!(["standby-controller"]);
    let refused = StatusCode::BAD_REQUEST;
    for (what, roles, address, record, want) in [
        ("a record made", &standby, ADDRESS, None, StatusCode::OK),
        (
            "a record marked",
            &json!([]),
            ADDRESS,
            Some(MemberState::Ready),
            StatusCode::OK,
        ),
        (
            "an address set",
            &standby,
            other,
            Some(MemberState::Adding),
            StatusCode::OK,
        ),
        // The node's own spec is written: set back to the record's address.
        (
            "an address set back",
            &standby,
            other,
            Some(MemberState::Ready),
            refused,
        ),
    ] {
        let e = Env::new().await;
        let spec = json!({"roles": roles, "peer_address": address});
        e.node(spec, OffsetDateTime::now_utc()).await;
        if let Some(state) = record {
            e.record(state).await;
        }
        let before = e.members().await;
        let asked: Asked = ("PATCH", NODE, json!({"labels": {}}), NODE_KEY);
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert_eq!(e.members().await, before, "{what}");
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let moved = async || e.moves(&Scope::Platform, Vec::new()).await;
        let (status, body) = e.call_then(olga(), asked, moved).await;
        assert_eq!(status, want, "{what}: {body}");
        assert_ne!(e.members().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// A node with the role `controller` and no controller's record (an ask lost twice, a standby's record
/// that was being removed) gets one, and with it the cluster's keys, from an update that does not give
/// the role: only for who may make a controller, which no role allows, asked with that write and part
/// of its proof. A change of labels in the same update stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_s_record_is_made_only_for_who_may_make_one() {
    let ours = || admin_key("test", testing::admin_key().1);
    let other = || admin_key("other", OTHER_KEY);
    for record in [Some(MemberState::Ready), None] {
        for body in [json!({"labels": {}}), labels()] {
            let what = format!("record {record:?}, {body}");
            let e = Env::new().await;
            let spec = json!({"roles": ["controller"], "peer_address": ADDRESS});
            e.node(spec, OffsetDateTime::now_utc()).await;
            if let Some(state) = record {
                e.record(state).await;
            }
            let records = async || {
                let members = torngat_members::read(&e.store).await.unwrap();
                let of_n1 = members.records().filter(|(_, r)| r.node.as_str() == "n1");
                of_n1.map(|(_, r)| r.kind).collect::<Vec<_>>()
            };
            let before = records().await;
            e.grant(&Scope::Platform, "platform.admin", "olga").await;
            let asked = || ("PATCH", NODE, body.clone());
            let olga = As::operator("olga");
            let (status, said) = e.call_beside(olga, asked(), async {}).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {said}");
            assert!(said.contains("platform.nodes.makeController"), "{said}");
            let saved = "the update of node n1 was saved; its controller membership was not made";
            let committed = body["labels"] != json!({});
            assert_eq!(said.contains(saved), committed, "{what}: {said}");
            assert_eq!(said.contains("saved"), committed, "{what}: {said}");
            assert_eq!(records().await, before, "{what}");
            let node: Value = serde_json::from_slice(&e.value(NODE_KEY).await.unwrap()).unwrap();
            assert_eq!(node["spec"]["roles"], json!(["controller"]), "{what}");
            let kept = node["metadata"].get("labels").cloned();
            assert_eq!(kept.unwrap_or(json!({})), body["labels"], "{what}");
            // Asked with the write: a key taken away once the request was let in makes none.
            let (_, uri, body) = asked();
            let asked: Asked = ("PATCH", uri, body, NODE_KEY);
            let removed = async || e.keys(vec![other()]).await;
            let (status, said) = e.call_then(Roles::default(), asked.clone(), removed).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {said}");
            assert_eq!(records().await, before, "{what}");
            e.keys(vec![ours()]).await;
            // A refusal is from a list kept for a second.
            e.st.admin_keys.forget().await;
            let added = async || e.keys(vec![ours(), other()]).await;
            let (status, said) = e.call_then(Roles::default(), asked, added).await;
            assert_eq!(status, StatusCode::OK, "{what}: {said}");
            assert_eq!(records().await, [MemberKind::Controller], "{what}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// After the commit of a change of labels, the write of a controller's record has a proof of its own:
/// a key taken away between the two, before that is asked or once the operation has begun, makes no
/// controller. The answer is then no `401`, which would say that nothing was saved. After an update
/// that gave the role, which asked the same with its commit, the record follows without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_s_record_follows_only_the_update_that_gave_the_role() {
    let given = json!({"spec": {"roles": ["controller"], "peer_address": ADDRESS}});
    let refused = StatusCode::SERVICE_UNAVAILABLE;
    for (role, body, begun, want) in [
        ("controller", labels(), false, refused),
        ("controller", labels(), true, refused),
        ("standby-controller", given.clone(), false, StatusCode::OK),
        ("standby-controller", given, true, StatusCode::OK),
    ] {
        let what = format!("{role}, the operation begun: {begun}");
        let e = Env::new().await;
        let spec = json!({"roles": [role], "peer_address": ADDRESS});
        e.node(spec, OffsetDateTime::now_utc()).await;
        let id = e.record(MemberState::Ready).await;
        let (written, go) = if begun {
            let record = torngat_members::record_key(id).unwrap();
            e.store.pause_next_get(record)
        } else {
            e.store.pause_after_next_put(at(NODE_KEY))
        };
        let meanwhile = async {
            written.await.unwrap();
            e.keys(vec![admin_key("other", OTHER_KEY)]).await;
            drop(go);
        };
        let answer = e.call_beside(Roles::default(), ("PATCH", NODE, body), meanwhile);
        let (status, said) = answer.await;
        assert_eq!(status, want, "{what}: {said}");
        let members = torngat_members::read(&e.store).await.unwrap();
        let kind = members.records().find(|(i, _)| *i == id).unwrap().1.kind;
        let made = kind == MemberKind::Controller;
        assert_eq!(made, want == StatusCode::OK, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// An update that lost to another, which gave the role `controller` with what this one asked, gave it to
/// nobody: tried again it finds the role there, and who may make a controller is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_lost_to_the_one_that_gave_the_role_is_asked_for_the_controller() {
    for labels in [json!({}), labels()["labels"].clone()] {
        let e = Env::new().await;
        e.node(json!({"roles": []}), OffsetDateTime::now_utc())
            .await;
        e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let body = json!({"labels": labels, "spec": {"peer_address": ADDRESS}});
        let (read, go) = e.store.pause_after_next_get(at(NODE_KEY));
        let meanwhile = async {
            read.await.unwrap();
            let node = e.value(NODE_KEY).await.unwrap();
            let mut node: Value = serde_json::from_slice(&node).unwrap();
            node["spec"]["roles"] = json!(["controller"]);
            node["spec"]["peer_address"] = json!(ADDRESS);
            e.put(NODE_KEY, node).await;
            drop(go);
        };
        let asked = ("PATCH", NODE, body);
        let answer = e.call_beside(As::operator("olga"), asked, meanwhile);
        let (status, said) = answer.await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{labels}: {said}");
        assert!(said.contains("platform.nodes.makeController"), "{said}");
        assert_eq!(said.contains("was saved"), labels != json!({}), "{said}");
        let members = torngat_members::read(&e.store).await.unwrap();
        let made = members.records().any(|(_, r)| r.node.as_str() == "n1");
        assert!(!made, "{labels}");
        let node: Value = serde_json::from_slice(&e.value(NODE_KEY).await.unwrap()).unwrap();
        let kept = node["metadata"].get("labels").cloned();
        assert_eq!(kept.unwrap_or(json!({})), labels);
        e.store.shutdown().await.unwrap();
    }
}

/// What follows a controller's record made by an update that changed nothing ends what that began: with
/// the role and the caller's key both taken away right after, the record is still marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_s_record_made_is_ended_without_the_key() {
    let e = Env::new().await;
    let spec = json!({"roles": ["controller"], "peer_address": ADDRESS});
    e.node(spec, OffsetDateTime::now_utc()).await;
    let id = e.record(MemberState::Ready).await;
    let record = torngat_members::record_key(id).unwrap();
    let (made, go) = e.store.pause_after_next_put(record);
    let meanwhile = async {
        made.await.unwrap();
        e.keys(vec![admin_key("other", OTHER_KEY)]).await;
        let node = e.value(NODE_KEY).await.unwrap();
        let mut node: Value = serde_json::from_slice(&node).unwrap();
        node["spec"]["roles"] = json!([]);
        e.put(NODE_KEY, node).await;
        drop(go);
    };
    let asked = ("PATCH", NODE, json!({"labels": {}}));
    let answer = e.call_beside(Roles::default(), asked, meanwhile);
    let (status, said) = answer.await;
    assert_eq!(status, StatusCode::OK, "{said}");
    let members = torngat_members::read(&e.store).await.unwrap();
    let record = members.records().find(|(i, _)| *i == id).unwrap().1;
    assert_eq!(record.kind, MemberKind::Controller);
    assert_eq!(record.state, MemberState::Removing);
    e.store.shutdown().await.unwrap();
}

/// After an update that was committed, with the proof, the member record follows the roles written: a
/// role of the caller's taken away in between leaves no node without its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_record_follows_an_update_whose_grant_went_after_its_commit() {
    let e = Env::new().await;
    let id = e
        .member(MemberState::Ready, OffsetDateTime::now_utc())
        .await;
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (written, go) = e.store.pause_after_next_put(at(NODE_KEY));
    let meanwhile = async {
        written.await.unwrap();
        e.revoke(&Scope::Platform, &admin).await;
        drop(go);
    };
    let body = json!({"spec": {"roles": [], "peer_address": ADDRESS}});
    let answer = e.call_beside(As::operator("olga"), ("PATCH", NODE, body), meanwhile);
    let (status, said) = answer.await;
    assert_eq!(status, StatusCode::OK, "{said}");
    let members = torngat_members::read(&e.store).await.unwrap();
    let state = members.records().find(|(i, _)| *i == id).unwrap().1.state;
    assert_eq!(state, MemberState::Removing);
    e.store.shutdown().await.unwrap();
}

/// An ask to make a node a controller whose answer is lost is asked again with the proof, as nothing
/// is known to be committed: refused when the key went meanwhile. What the first ask rested on has
/// changed too, so it does not land later either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_ask_is_asked_again_only_while_the_request_may() {
    let mut e = Env::new().await;
    let held = Arc::new(tokio::sync::Semaphore::new(0));
    e.st.seam = (e.st.seam.clone()).with_held_make_controller(held.clone());
    let spec = json!({"roles": ["controller"], "peer_address": ADDRESS});
    e.node(spec, OffsetDateTime::now_utc()).await;
    let id = e.record(MemberState::Ready).await;
    let before = e.members().await;
    let record = torngat_members::record_key(id).unwrap();
    // The second ask's first read: the first is held before it.
    let (asked_again, go) = e.store.pause_next_get(record.clone());
    let meanwhile = async {
        asked_again.await.unwrap();
        e.keys(vec![admin_key("other", OTHER_KEY)]).await;
        drop(go);
    };
    let asked = ("PATCH", NODE, json!({"labels": {}}));
    let answer = e.call_beside(Roles::default(), asked, meanwhile);
    let (status, said) = answer.await;
    // Not `401`: the first ask may have been done.
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{said}");
    assert_eq!(e.members().await, before);
    let (landing, go) = e.store.pause_next_get(record);
    held.add_permits(1);
    landing.await.unwrap();
    drop(go);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(e.members().await, before);
    e.store.shutdown().await.unwrap();
}

/// The three requests that change a member record or end the wait for one, decided before their
/// caller's role or key went: nothing is written. With it still there, another's changed meanwhile,
/// they do it. Forgetting is a key's alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_request_decided_before_its_grant_went_writes_nothing() {
    let olga = || As::operator("olga");
    let ours = admin_key("test", testing::admin_key().1);
    let other = admin_key("other", OTHER_KEY);
    for (what, by_key) in [
        ("renew", false),
        ("renew", true),
        ("force", false),
        ("force", true),
        ("forget", true),
    ] {
        let e = Env::new().await;
        let now = OffsetDateTime::now_utc();
        let state = match what {
            "renew" => MemberState::Ready,
            _ => MemberState::Removed,
        };
        let id = e.member(state, now).await;
        let (uri, body) = match what {
            "renew" => ("/v1/platform/members/n1:renew", json!({})),
            "force" => (FORCE, json!({"role": "standby-controller", "member": id})),
            _ => ("/v1/platform/members/n1:remove", json!({"member": id})),
        };
        let asked: Asked = ("POST", uri, body, NODE_KEY);
        let stored = async || {
            let mut found = Vec::new();
            for key in [
                torngat_members::record_key(id).unwrap(),
                torngat_members::cleared::mark_key(id).unwrap(),
            ] {
                found.push(e.store.get(&key).await.unwrap().map(|v| v.value));
            }
            found
        };
        let before = stored().await;
        let what = format!("{what}, by a key: {by_key}");
        if by_key {
            let write = async |keys: Vec<AdminKey>| {
                testing::write_keys(&e.store, &AdminKeys::new(keys).unwrap()).await;
            };
            let removed = async || write(vec![other.clone()]).await;
            let (status, body) = e.call_then(Roles::default(), asked.clone(), removed).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
            assert_eq!(stored().await, before, "{what}");
            write(vec![ours.clone()]).await;
            // A refusal is from a list kept for a second.
            e.st.admin_keys.forget().await;
            let added = async || write(vec![ours.clone(), other.clone()]).await;
            let (status, body) = e.call_then(Roles::default(), asked, added).await;
            assert_eq!(status, StatusCode::OK, "{what}: {body}");
        } else {
            let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
            let taken = async || e.revoke(&Scope::Platform, &admin).await;
            let (status, body) = e.call_then(olga(), asked.clone(), taken).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert_eq!(stored().await, before, "{what}");
            e.grant(&Scope::Platform, "platform.admin", "olga").await;
            let moved = async || e.moves(&Scope::Platform, Vec::new()).await;
            let (status, body) = e.call_then(olga(), asked, moved).await;
            assert_eq!(status, StatusCode::OK, "{what}: {body}");
        }
        assert_ne!(stored().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// The end of a wait writes twice when it drops the node's report time, and the second write, the
/// mark, rests on the decision as the first does: a role taken away between them leaves the time
/// cleared and no mark. The same request of someone who has the right then ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_taken_away_before_the_mark_leaves_the_wait_open() {
    let e = Env::new().await;
    let far = OffsetDateTime::now_utc() + time::Duration::days(365);
    let id = e.member(MemberState::Removed, far).await;
    let mark = torngat_members::cleared::mark_key(id).unwrap();
    let time = async || {
        let node = e.value(NODE_KEY).await.unwrap();
        let node: Value = serde_json::from_slice(&node).unwrap();
        node["status"].get("membership_time").cloned()
    };
    let role = "standby-controller";
    let body = json!({"role": role, "member": id, "drop_report_time": true});
    let before = time().await;
    assert!(before.is_some());
    // Taken away before the first write: the time stays too.
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let taken = async || e.revoke(&Scope::Platform, &admin).await;
    let asked = ("POST", FORCE, body.clone(), NODE_KEY);
    let (status, said) = e.call_then(As::operator("olga"), asked, taken).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{said}");
    assert_eq!(time().await, before);
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (cleared, go) = e.store.pause_after_next_put(at(NODE_KEY));
    let meanwhile = async {
        cleared.await.unwrap();
        e.revoke(&Scope::Platform, &admin).await;
        drop(go);
    };
    let asked = ("POST", FORCE, body.clone());
    let answer = e.call_beside(As::operator("olga"), asked, meanwhile);
    let (status, said) = answer.await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{said}");
    assert_eq!(time().await, None);
    assert!(e.store.get(&mark).await.unwrap().is_none());
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (status, _, said) = e.call(As::operator("olga"), "POST", FORCE, body).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    let stored = e.store.get(&mark).await.unwrap().unwrap();
    let stored: Value = serde_json::from_slice(&stored.value).unwrap();
    assert_eq!(stored["how"], "forced");
    e.store.shutdown().await.unwrap();
}

/// The end of a node's removal (`Node.Remove`) takes no proof: it follows a commit that did, the node
/// decommissioned, or, where only the identity is left, the delete of the absent record. A role taken
/// away before that commit removes nothing; after it, the removal is ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_removed_only_after_a_proved_commit() {
    for recorded in [true, false] {
        let e = Env::enrolled().await;
        if !recorded {
            e.delete(NODE_KEY).await;
        }
        let left = async || [e.value(NODE_KEY).await, e.value(IDENTITY_KEY).await];
        let before = left().await;
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let taken = async || e.revoke(&Scope::Platform, &admin).await;
        let asked = ("DELETE", NODE, json!({}), NODE_KEY);
        let (status, body) = e.call_then(As::operator("olga"), asked, taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{recorded}: {body}");
        assert_eq!(left().await, before, "{recorded}");
        let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
        let (committed, go) = e.store.pause_after_next_put(at(NODE_KEY));
        let meanwhile = async {
            committed.await.unwrap();
            assert!(e.value(IDENTITY_KEY).await.is_some());
            e.revoke(&Scope::Platform, &admin).await;
            drop(go);
        };
        let asked = ("DELETE", NODE, json!({}));
        let answer = e.call_beside(As::operator("olga"), asked, meanwhile);
        let (status, body) = answer.await;
        assert_eq!(status, StatusCode::OK, "{recorded}: {body}");
        assert_eq!(left().await, [None, None], "{recorded}");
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
    let delete = ("DELETE", TYPE, json!({}));
    let answer = e.call_beside(As::operator("olga"), delete, meanwhile);
    let (status, body) = answer.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(e.value(TYPE_KEY).await, None);
    e.store.shutdown().await.unwrap();
}

/// Another delete takes the mark off a volume type while the one that made it, whose caller has lost
/// the role by then, goes on: a mark is not made again without the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_type_is_not_marked_again_on_an_old_decision() {
    let e = Env::filled().await;
    let before = e.value(TYPE_KEY).await;
    let admin = e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let (marked, go) = e.store.pause_after_next_put(at(TYPE_KEY));
    let meanwhile = async {
        marked.await.unwrap();
        e.revoke(&Scope::Platform, &admin).await;
        e.put_raw(TYPE_KEY, before.clone().unwrap()).await;
        drop(go);
    };
    let delete = ("DELETE", TYPE, json!({}));
    let answer = e.call_beside(As::operator("olga"), delete, meanwhile);
    let (status, body) = answer.await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(e.value(TYPE_KEY).await, before);
    e.store.shutdown().await.unwrap();
}

/// A create sent again that undoes a volume brought back, in a project that was deleted and made
/// again once the undo had read the volume: the answer is the new decision's, and the undo does not
/// look at the volume again. With the volume gone meanwhile too, the answer is that there is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_refused_by_a_new_decision_is_not_tried_again() {
    for (gone, want) in [(false, StatusCode::CONFLICT), (true, StatusCode::NOT_FOUND)] {
        let e = Env::filled().await;
        let id = Uuid::now_v7();
        let uri = format!("/v1/orgs/acme/projects/web/volumes?volume_id=v1&request_id={id}");
        let create = || {
            let body = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
            ("POST", uri.as_str(), body)
        };
        let answer = e.call_beside(Roles::default(), create(), async {});
        let (status, body) = answer.await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // Not the volume that its request recorded, by the time it was created.
        let volume = e.value(VOLUME_KEY).await.unwrap();
        let mut back: Value = serde_json::from_slice(&volume).unwrap();
        back["metadata"]["create_time"] = json!("2026-01-01T00:00:00Z");
        e.put(VOLUME_KEY, back).await;
        let old = uid(&e.store, &web()).await;
        let (found, go) = e.store.pause_after_next_get(at(VOLUME_KEY));
        let mut looked_again = None;
        let meanwhile = async {
            found.await.unwrap();
            // The next is the undo's.
            let (read, undo) = e.store.pause_after_next_get(at(VOLUME_KEY));
            drop(go);
            read.await.unwrap();
            change_state(&e.st, &web(), old, Meanwhile::MadeAgain).await;
            if gone {
                let delete = e.store.delete(at(VOLUME_KEY), Precondition::None);
                delete.await.unwrap();
            }
            // Seen, and not held: another look would fail the test, not stop it.
            looked_again = Some(e.store.pause_after_next_get(at(VOLUME_KEY)).0);
            drop(undo);
        };
        let answer = e.call_beside(Roles::default(), create(), meanwhile);
        let answer = tokio::time::timeout(Duration::from_secs(20), answer).await;
        let (status, body) = answer.unwrap();
        assert_eq!(status, want, "{body}");
        // With the volume gone, the controller program looks for it once, to say so.
        let looked = looked_again.unwrap().try_recv().is_ok();
        assert_eq!(looked, gone, "another look");
        assert_eq!(e.value(VOLUME_KEY).await.is_none(), gone, "not removed");
        e.store.shutdown().await.unwrap();
    }
}

const WEB_STATE: &str = "tenancy/state/orgs/acme/projects/web";

/// The delete of the project `web`, whose uid is `uid`.
fn delete_web(uid: Uuid) -> Asked {
    let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
    ("DELETE", uri.leak(), json!({}), WEB_STATE)
}

/// The delete of a project by an administrator of it whose role goes between the decision and the
/// mark: it marks nothing. Another's role that changes does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_s_delete_decided_before_its_grant_went_is_refused() {
    let e = Env::new().await;
    let asked = delete_web(uid(&e.store, &web()).await);
    let before = e.value(WEB_STATE).await;
    let admin = e.grant(&web(), "admin", "pat").await;
    let taken = async || e.revoke(&web(), &admin).await;
    let (status, body) = e.call_then(e.user("pat"), asked.clone(), taken).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(e.value(WEB_STATE).await, before);
    e.grant(&web(), "admin", "pat").await;
    let other = async || e.moves(&web(), Vec::new()).await;
    let (status, body) = e.call_then(e.user("pat"), asked, other).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(e.value(WEB_STATE).await, None);
    e.store.shutdown().await.unwrap();
}

/// A delete that goes on from the mark of an earlier one, whose caller loses the role once it was
/// let in, does only what that mark had decided: an empty project ends, one with something in it is
/// active again with all it had, and one that was put back since is not marked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_sent_again_does_no_more_than_the_mark_decided() {
    for (filled, put_back, want) in [
        (false, false, StatusCode::OK),
        (true, false, StatusCode::BAD_REQUEST),
        (false, true, StatusCode::FORBIDDEN),
    ] {
        let what = format!("filled: {filled}, put back: {put_back}");
        let e = if filled {
            Env::filled().await
        } else {
            Env::new().await
        };
        let uid = uid(&e.store, &web()).await;
        let (active, held) = (e.value(WEB_STATE).await, e.values().await);
        change_state(&e.st, &web(), uid, Meanwhile::DeleteBegan).await;
        let admin = e.grant(&web(), "admin", "pat").await;
        let taken = async || {
            e.revoke(&web(), &admin).await;
            if put_back {
                change_state(&e.st, &web(), uid, Meanwhile::PutBack).await;
            }
        };
        let (status, body) = e.call_then(e.user("pat"), delete_web(uid), taken).await;
        assert_eq!(status, want, "{what}: {body}");
        let left = if want == StatusCode::OK { None } else { active };
        assert_eq!(e.value(WEB_STATE).await, left, "{what}");
        assert_eq!(e.values().await, held, "{what}");
        e.store.shutdown().await.unwrap();
    }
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

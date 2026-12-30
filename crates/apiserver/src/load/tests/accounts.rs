//! The routes of an organization's service accounts and their keys ([`crate::service_accounts`]).

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use torngat_api::iam::{
    ACCOUNT_KEY_ROLE, AccountOwner, MAX_ACCOUNT_KEYS_PER_ORGANIZATION,
    MAX_ACCOUNTS_PER_ORGANIZATION, MAX_CUSTOM_ROLES_PER_OWNER, MAX_PRINCIPAL_ID_LEN,
    MAX_ROLE_BINDING_RECORD_LEN, MAX_ROLE_RECORD_LEN, RoleName,
};
use torngat_api::identity::{
    MAX_AUDIENCES, MAX_CA_LEN, MAX_PROVIDER_TEXT_LEN, MAX_PROVIDERS_PER_ORGANIZATION,
};
use torngat_api::meta::{MAX_LABEL_KEY_LEN, MAX_LABEL_VALUE_LEN, MAX_LABELS};
use torngat_iam::{
    AccountKey, AccountKeyCount, AccountKeyRecord, AccountRecord, Catalogue, Format,
};
use torngat_pki::admin::AdminFingerprint;

use tokio::sync::oneshot;
use torngat_store::{MAX_SET_BYTES, MAX_SET_KEYS, Operation};

use super::grants::{ACME, WEB, parsed};
use super::suspension::LEVELS;
use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

pub(super) const ALL: &str = "/v1/orgs/acme/serviceAccounts";
const COUNT: &str = "iam/orgs/acme/accountkeycount";

fn fingerprint(n: u8) -> String {
    AdminFingerprint([n; 32]).to_string()
}

/// Waits until the paused read is made. A change refused before it never makes that read: the test
/// fails then, and does not hang.
async fn made(reached: oneshot::Receiver<()>) {
    let waited = tokio::time::timeout(Duration::from_secs(20), reached).await;
    assert!(waited.is_ok(), "no change came to the paused read in 20 s");
    waited.unwrap().unwrap();
}

/// A request for the key `name` with the fingerprint number `n`.
pub(super) fn key(name: &str, n: u8) -> Value {
    json!({"name": name, "fingerprint": fingerprint(n)})
}

/// `uri` with the etag of `account`, as it was answered.
fn with_etag(uri: &str, account: &Value) -> String {
    let etag = account["metadata"]["etag"].as_str().unwrap();
    format!("{uri}?etag={}", etag.replace('"', "%22"))
}

pub(super) fn is_disabled(disabled: bool) -> Value {
    json!({"spec": {"disabled": disabled}})
}

impl Env {
    /// The administrator's request.
    pub(super) async fn by_key(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self.call(Roles::default(), method, uri, body).await;
        (status, parsed(&body))
    }

    /// [`Env::by_key`], done.
    pub(super) async fn done(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.by_key(method, uri, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    }

    /// [`Env::by_key`], refused: the message.
    async fn refused(
        &self,
        (method, uri, body): (&str, &str, Value),
        code: StatusCode,
        status: &str,
    ) -> String {
        let (found, v) = self.by_key(method, uri, body).await;
        let error = &v["error"];
        assert_eq!((found, &error["status"]), (code, &json!(status)), "{v}");
        error["message"].as_str().unwrap().to_owned()
    }

    pub(super) async fn new_account(&self, name: &str) -> Value {
        let uri = format!("{ALL}?service_account_id={name}");
        self.done("POST", &uri, json!({})).await
    }

    pub(super) async fn new_key(&self, account: &str, name: &str, n: u8) -> Value {
        let uri = format!("{ALL}/{account}/keys");
        self.done("POST", &uri, key(name, n)).await
    }

    /// The accounts stored in `acme`, by name.
    async fn accounts(&self) -> BTreeMap<String, AccountRecord> {
        let owner = AccountOwner::Organization {
            org: Name::new("acme").unwrap(),
        };
        let rows = self.under("serviceaccounts").await.into_iter();
        let read = |(name, value): (String, Vec<u8>)| {
            let record = AccountRecord::decode(&owner, &name, &value).unwrap();
            (name, record)
        };
        rows.map(read).collect()
    }

    /// What is stored of `acme` under `family`, by the rest of its key, joined.
    async fn under(&self, family: &str) -> BTreeMap<String, Vec<u8>> {
        let prefix = Prefix::new("iam", ["orgs", "acme", family]).unwrap();
        let rows = self.store.list(&prefix, None, 5000).await.unwrap();
        let rest = |(k, v): (Key, Versioned)| {
            let rest = k.as_str().strip_prefix(prefix.as_str()).unwrap();
            (rest.replace('/', ""), v.value)
        };
        rows.into_iter().map(rest).collect()
    }

    /// The count of the keys in `acme`; `None`: there is none.
    async fn count(&self) -> Option<usize> {
        let found = self.store.get(&at(COUNT)).await.unwrap()?;
        Some(AccountKeyCount::decode(&found.value).unwrap().keys)
    }

    /// That the records of the keys are exactly what their accounts say, and are all counted.
    async fn keys_follow_their_accounts(&self) {
        let mut want = BTreeMap::new();
        for account in self.accounts().await.values() {
            for k in &account.keys {
                let hex = AdminFingerprint::parse(&k.fingerprint).unwrap().hex();
                want.insert(hex, account.key_record(k));
            }
        }
        let stored = self.under("accountkeys").await.into_iter();
        let decode = |(hex, v): (String, Vec<u8>)| (hex, AccountKeyRecord::decode(&v).unwrap());
        let stored: BTreeMap<_, _> = stored.map(decode).collect();
        assert_eq!(self.count().await.unwrap_or_default(), want.len());
        assert_eq!(stored, want);
    }

    async fn moved(&self) -> u64 {
        let state = self.store.get(&state_key(&org()).unwrap()).await;
        state.unwrap().unwrap().revision
    }
}

/// S-R1: of a key the store holds the fingerprint, in the account and in the organization's index,
/// and the answers show it with whose it is. An answer never has the name of the administrator's
/// key that made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_key_is_only_a_fingerprint_at_rest() {
    let e = Env::new().await;
    let made = e.new_account("app").await;
    let meta = &made["metadata"];
    let owner = json!({"kind": "organization", "org": "acme"});
    assert_eq!((&meta["name"], &meta["owner"]), (&json!("app"), &owner));
    assert_eq!(meta["owner_uid"], json!(e.acme));
    assert_eq!(meta["created_by"], "platform");
    assert_eq!(made["spec"], json!({"disabled": false}));
    assert_eq!(made["status"], json!({"keys": []}));
    let added = e.new_key("app", "ci", 1).await;
    assert_eq!(added["fingerprint"], fingerprint(1));
    assert_eq!(added["created_by"], "platform");
    e.new_key("app", "next", 2).await;
    e.keys_follow_their_accounts().await;
    let stored = e.accounts().await;
    assert_eq!(json!(stored["app"].uid), meta["uid"]);
    assert_eq!(stored["app"].created_by, "test");
    assert_eq!(e.count().await, Some(2));
    let half = "01".repeat(16);
    let place = at(&format!("iam/orgs/acme/accountkeys/{half}/{half}"));
    assert!(e.store.get(&place).await.unwrap().is_some());

    let read = e.done("GET", &format!("{ALL}/app"), json!({})).await;
    assert_eq!(read["status"]["keys"][0], added);
    assert_ne!(read["metadata"]["etag"], meta["etag"]);
    e.new_account("web").await;
    let all = e.done("GET", ALL, json!({})).await;
    assert_eq!(all["items"][0], read);
    assert_eq!(all["items"].as_array().unwrap().len(), 2);
    let first = e
        .done("GET", &format!("{ALL}?page_size=1"), json!({}))
        .await;
    assert_eq!(first["next_page_token"], "app");
    let again = ("POST", &*format!("{ALL}?service_account_id=app"), json!({}));
    let said = e
        .refused(again, StatusCode::CONFLICT, "ALREADY_EXISTS")
        .await;
    assert!(said.contains("orgs/acme/serviceAccounts/app"), "{said}");
    e.store.shutdown().await.unwrap();
}

/// S-R1: nothing but a fingerprint is taken for a key, and what was sent instead is not repeated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_takes_no_certificate_or_key_in_a_body() {
    let e = Env::new().await;
    e.new_account("app").await;
    let uri = format!("{ALL}/app/keys");
    for (field, value) in [
        ("certificate", "SENT"),
        ("private_key", "SENT"),
        ("fingerprint", "SENT"),
        ("fingerprint", &fingerprint(1).to_uppercase()),
        ("fingerprint", &AdminFingerprint([1; 32]).hex()),
        ("expire_time", "2020-01-01T00:00:00Z"),
        ("expire_time", "2999-01-01T00:00:00Z"),
        ("name", "No Name"),
    ] {
        let mut body = key("ci", 1);
        body[field] = json!(value);
        let (status, v) = e.by_key("POST", &uri, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field} {value}: {v}");
        assert!(!v.to_string().contains("SENT"), "{field}: {v}");
    }
    let more = json!({"spec": {"disabled": false, "key": "x"}});
    let (status, v) = e.by_key("PATCH", &format!("{ALL}/app"), more).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(e.count().await, None);
    e.store.shutdown().await.unwrap();
}

/// A key whose answer was lost is sent again: `409` that names the entry it is already, and nothing
/// is written. Any other use of the fingerprint or of the name in the organization is refused with
/// no entry named. In another organization the same key is another account's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_create_sent_twice_is_taken_as_done() {
    let e = Env::new().await;
    testing::write_project(&e.store, "other", "web").await;
    for name in ["app", "web"] {
        e.new_account(name).await;
    }
    e.new_key("app", "ci", 1).await;
    let before = e.moved().await;
    let again = |account: &str, name: &str, n: u8| {
        let uri = format!("{ALL}/{account}/keys");
        let body = key(name, n);
        let e = &e;
        async move {
            let (status, v) = e.by_key("POST", &uri, body).await;
            let error = &v["error"];
            assert_eq!(
                (status, &error["status"]),
                (StatusCode::CONFLICT, &json!("ALREADY_EXISTS"))
            );
            error["details"][0].clone()
        }
    };
    let entry = json!({
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "domain": "api.torngat",
        "metadata": {"key": "ci"},
        "reason": "KEY_ALREADY_RECORDED",
    });
    assert_eq!(again("app", "ci", 1).await, entry);
    assert_eq!(again("app", "other", 1).await, entry);
    assert_eq!(again("app", "ci", 2).await, Value::Null);
    assert_eq!(again("web", "ci", 1).await, Value::Null);
    assert_eq!(e.moved().await, before);
    let other = "/v1/orgs/other/serviceAccounts";
    let new = format!("{other}?service_account_id=app");
    e.done("POST", &new, json!({})).await;
    e.done("POST", &format!("{other}/app/keys"), key("ci", 1))
        .await;
    e.keys_follow_their_accounts().await;
    e.store.shutdown().await.unwrap();
}

/// E7.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_key_is_no_account_key() {
    let e = Env::new().await;
    e.new_account("app").await;
    let body = json!({"name": "ci", "fingerprint": testing::admin_key().1.to_string()});
    let ask = ("POST", &*format!("{ALL}/app/keys"), body);
    let said = e
        .refused(ask, StatusCode::BAD_REQUEST, "INVALID_ARGUMENT")
        .await;
    assert_eq!(said, "this key cannot be used");
    assert_eq!(e.count().await, None);
    e.store.shutdown().await.unwrap();
}

/// S-R24: the last of each is taken and one more is not, until one is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limits_of_accounts_and_keys_are_exact() {
    const FULL: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "FAILED_PRECONDITION");
    let e = Env::new().await;
    e.new_account("app").await;
    let record = e.accounts().await.remove("app").unwrap();
    for n in 2..MAX_ACCOUNTS_PER_ORGANIZATION {
        let name = Name::new(format!("a{n}")).unwrap();
        let at = format!("iam/orgs/acme/serviceaccounts/{name}");
        let uid = Uuid::now_v7();
        let one = AccountRecord {
            name,
            uid,
            ..record.clone()
        };
        e.put(&at, json!(one)).await;
    }
    e.new_account("last").await;
    let more = format!("{ALL}?service_account_id=more");
    e.refused(("POST", &more, json!({})), FULL.0, FULL.1).await;
    e.done("DELETE", &format!("{ALL}/a2"), json!({})).await;
    e.done("POST", &more, json!({})).await;

    // A third key of one account.
    e.new_key("app", "one", 1).await;
    e.new_key("app", "two", 2).await;
    let of_app = format!("{ALL}/app/keys");
    let third = ("POST", &*of_app, key("three", 3));
    e.refused(third.clone(), FULL.0, FULL.1).await;
    e.done("DELETE", &format!("{of_app}/one"), json!({})).await;
    e.new_key("app", "three", 3).await;
    e.keys_follow_their_accounts().await;

    let keys = MAX_ACCOUNT_KEYS_PER_ORGANIZATION - 1;
    e.put(COUNT, json!(AccountKeyCount { v: Format, keys }))
        .await;
    e.new_key("last", "one", 4).await;
    let of_last = format!("{ALL}/last/keys");
    e.refused(("POST", &of_last, key("two", 5)), FULL.0, FULL.1)
        .await;
    e.done("DELETE", &format!("{of_app}/two"), json!({})).await;
    e.new_key("last", "two", 5).await;
    assert_eq!(e.count().await, Some(MAX_ACCOUNT_KEYS_PER_ORGANIZATION));
    e.store.shutdown().await.unwrap();
}

/// Disabling an account marks each of its keys, needs no etag, and is not undone by an older copy
/// sent late: enabling it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_an_account_marks_each_of_its_keys() {
    let e = Env::new().await;
    let made = e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    e.new_key("app", "next", 2).await;
    let uri = format!("{ALL}/app");
    let off = e.done("PATCH", &uri, is_disabled(true)).await;
    assert_eq!(off["spec"]["disabled"], true);
    assert!(e.accounts().await["app"].disabled);
    e.keys_follow_their_accounts().await;
    // Again: nothing to write.
    let before = e.moved().await;
    assert_eq!(e.done("PATCH", &uri, is_disabled(true)).await, off);
    assert_eq!(e.moved().await, before);

    let on = is_disabled(false);
    e.refused(
        ("PATCH", &uri, on.clone()),
        StatusCode::BAD_REQUEST,
        "FAILED_PRECONDITION",
    )
    .await;
    let mut late = on.clone();
    late["etag"] = made["metadata"]["etag"].clone();
    e.refused(("PATCH", &uri, late), StatusCode::CONFLICT, "ABORTED")
        .await;
    let mut now = on;
    now["etag"] = off["metadata"]["etag"].clone();
    let on = e.done("PATCH", &uri, now).await;
    assert_eq!(on["spec"]["disabled"], false);
    e.keys_follow_their_accounts().await;
    e.store.shutdown().await.unwrap();
}

/// E8: an account's keys go with it, in the same write; one made again under its name is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_account_leaves_no_key() {
    let e = Env::new().await;
    let first = e.new_account("app").await;
    e.new_account("web").await;
    e.new_key("app", "ci", 1).await;
    e.new_key("app", "next", 2).await;
    e.new_key("web", "ci", 3).await;
    let uri = format!("{ALL}/app");
    let late = with_etag(&uri, &first);
    e.refused(
        ("DELETE", &late, json!({})),
        StatusCode::CONFLICT,
        "ABORTED",
    )
    .await;
    assert_eq!(e.done("DELETE", &uri, json!({})).await, json!({}));
    e.keys_follow_their_accounts().await;
    assert_eq!(e.count().await, Some(1));
    for (method, uri) in [
        ("GET", uri.clone()),
        ("DELETE", uri.clone()),
        ("DELETE", format!("{uri}/keys/ci")),
        ("DELETE", format!("{ALL}/web/keys/next")),
    ] {
        e.refused(
            (method, &uri, json!({})),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
        )
        .await;
    }
    let again = e.new_account("app").await;
    assert_ne!(again["metadata"]["uid"], first["metadata"]["uid"]);
    assert_eq!(again["status"]["keys"], json!([]));
    e.new_key("app", "ci", 1).await;
    e.keys_follow_their_accounts().await;
    e.store.shutdown().await.unwrap();
}

/// E35: two keys added at once are both recorded and counted: the one whose count is out of date is
/// decided again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_key_creates_at_once_both_end_recorded_or_refused() {
    let e = Env::new().await;
    for name in ["app", "web"] {
        e.new_account(name).await;
    }
    // The same fingerprint for both: one of them only.
    for (n, last) in [(2, StatusCode::OK), (1, StatusCode::CONFLICT)] {
        let (reached, go) = e.store.pause_after_next_get(at(COUNT));
        let of_app = format!("{ALL}/app/keys");
        let first = e.by_key("POST", &of_app, key(&format!("k{n}"), n));
        let second = async {
            made(reached).await;
            e.new_key("web", &format!("k{n}"), 1 + 2 * (n - 1)).await;
            drop(go);
        };
        let (first, ()) = tokio::join!(first, second);
        assert_eq!(first.0, last, "{}", first.1);
        e.keys_follow_their_accounts().await;
    }
    e.store.shutdown().await.unwrap();
}

/// A change that was on its way when its account was deleted and made again is not made to the new
/// one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_is_not_made_to_an_account_made_again() {
    let e = Env::new().await;
    e.new_account("app").await;
    let uri = format!("{ALL}/app");
    let account = at("iam/orgs/acme/serviceaccounts/app");
    let (reached, go) = e.store.pause_after_next_get(account);
    let change = ("PATCH", &*uri, is_disabled(true));
    let first = e.refused(change, StatusCode::CONFLICT, "ABORTED");
    let second = async {
        made(reached).await;
        e.done("DELETE", &uri, json!({})).await;
        e.new_account("app").await;
        drop(go);
    };
    tokio::join!(first, second);
    assert!(!e.accounts().await["app"].disabled);
    e.store.shutdown().await.unwrap();
}

/// Every write puts the organization's state key again, so that what was let in before it is
/// decided again; and none is made while the organization is being deleted, or without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_write_of_an_account_moves_the_organization_s_state_key() {
    let e = Env::new().await;
    let account = format!("{ALL}/app");
    let writes = [
        ("POST", format!("{ALL}?service_account_id=app"), json!({})),
        ("POST", format!("{account}/keys"), key("ci", 1)),
        ("PATCH", account.clone(), is_disabled(true)),
        ("DELETE", format!("{account}/keys/ci"), json!({})),
        ("DELETE", account.clone(), json!({})),
    ];
    let mut last = e.moved().await;
    for (method, uri, body) in &writes {
        e.done(method, uri, body.clone()).await;
        let now = e.moved().await;
        assert!(now > last, "{method} {uri}");
        last = now;
    }
    assert_eq!(uid(&e.store, &org()).await, e.acme);
    let gone = (StatusCode::NOT_FOUND, "NOT_FOUND");
    for (change, (code, status)) in [
        (
            Meanwhile::DeleteBegan,
            (StatusCode::BAD_REQUEST, "FAILED_PRECONDITION"),
        ),
        (Meanwhile::Deleted, gone),
    ] {
        change_state(&e.st, &org(), e.acme, change).await;
        for (method, uri, body) in &writes {
            e.refused((method, uri, body.clone()), code, status).await;
        }
    }
    assert!(e.accounts().await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// #556: an account that is disabled already and is disabled again is not written, nor the organization's
/// state key, so under a suspension, which lets it through, nothing is held back by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_disabled_again_leaves_the_state_key() {
    let e = Env::new().await;
    e.done("POST", &format!("{ALL}?service_account_id=app"), json!({}))
        .await;
    e.suspension_to(&org(), "stopped").await;
    let account = format!("{ALL}/app");
    let first = e.done("PATCH", &account, is_disabled(true)).await;
    let last = e.moved().await;
    for _ in 0..3 {
        assert_eq!(e.done("PATCH", &account, is_disabled(true)).await, first);
        assert_eq!(e.moved().await, last);
    }
    e.store.shutdown().await.unwrap();
}

/// An administrator of the organization does all of it, an auditor reads, and nobody else does
/// either, an administrator of one of its projects among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accounts_are_the_organization_s_administrators() {
    let e = Env::new().await;
    for role in ["viewer", "editor", "auditor", "admin"] {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "pat").await;
    let account = format!("{ALL}/app");
    let calls = [
        ("POST", format!("{ALL}?service_account_id=app"), json!({})),
        ("GET", ALL.to_owned(), json!({})),
        ("GET", account.clone(), json!({})),
        ("POST", format!("{account}/keys"), key("ci", 1)),
        ("PATCH", account.clone(), is_disabled(true)),
        ("DELETE", format!("{account}/keys/ci"), json!({})),
        ("DELETE", account.clone(), json!({})),
    ];
    for (method, uri, body) in &calls {
        for id in ["viewer", "editor", "auditor", "pat", "admin"] {
            let may = id == "admin" || (id == "auditor" && *method == "GET");
            let want = if may {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            let (status, _, v) = e.call(e.user(id), method, uri, body.clone()).await;
            assert_eq!(status, want, "{id}: {method} {uri}: {v}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// S-R26, U12 (Q738 a, a stated limit): who has the key role makes and removes a key of any account,
/// one that is `admin` too, and so can act as it. S-R25, S-R28: of the rest of an account they read, and
/// nothing else; they make, change and delete none, and give no role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_role_makes_a_key_for_any_account_of_its_node() {
    let e = Env::new().await;
    e.grant(&org(), ACCOUNT_KEY_ROLE, "kim").await;
    e.new_account("app").await;
    e.done("POST", ACME, acme_s("admin", "app")).await;
    let app = format!("{ALL}/app");
    let ask = async |method: &str, uri: &str, body: Value| {
        let (status, _, v) = e.call(e.user("kim"), method, uri, body).await;
        (status, v)
    };
    let more = format!("{ALL}?service_account_id=more");
    let keys = format!("{app}/keys");
    let one = format!("{keys}/ci");
    for (method, uri, body, may) in [
        ("GET", ALL, json!(null), true),
        ("GET", &app, json!(null), true),
        ("POST", &keys, key("ci", 1), true),
        ("DELETE", &one, json!(null), true),
        ("POST", &more, json!({}), false),
        ("PATCH", &app, is_disabled(true), false),
        ("DELETE", &app, json!(null), false),
        ("GET", ACME, json!(null), false),
        ("POST", ACME, acme_s("viewer", "app"), false),
        ("GET", NETWORKS, json!(null), false),
    ] {
        let (status, v) = ask(method, uri, body).await;
        let want = match may {
            true => StatusCode::OK,
            false => StatusCode::FORBIDDEN,
        };
        assert_eq!(status, want, "{method} {uri}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// S-R25: the key role is given on the organization alone, by who is `admin` there, and to no service
/// account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_role_is_given_to_people_on_the_organization() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.new_account("app").await;
    let to_kim = json!({"kind": "user", "provider": "idp", "id": "kim"});
    let to_kim = json!({"spec": {"role": ACCOUNT_KEY_ROLE, "principal": to_kim}});
    for (uri, give, refused) in [
        (
            ACME,
            acme_s(ACCOUNT_KEY_ROLE, "app"),
            "not to a service account",
        ),
        (WEB, to_kim.clone(), "on an organization"),
        (WEB, acme_s(ACCOUNT_KEY_ROLE, "app"), "on an organization"),
    ] {
        let (status, _, v) = e.call(e.user("ada"), "POST", uri, give).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(v.contains(refused), "{v}");
    }
    let (status, _, v) = e.call(e.user("ada"), "POST", ACME, to_kim).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A count that cannot be read lets no key in, and keeps none from being taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_count_keeps_no_key() {
    const UNREAD: (StatusCode, &str) = (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE");
    let e = Env::new().await;
    e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    let damaged = json!({"v": 2, "keys": 1});
    e.put(COUNT, damaged.clone()).await;
    let keys = format!("{ALL}/app/keys");
    e.refused(("POST", &keys, key("next", 2)), UNREAD.0, UNREAD.1)
        .await;
    e.done("DELETE", &format!("{keys}/ci"), json!({})).await;
    assert!(e.under("accountkeys").await.is_empty());
    let left = e.store.get(&at(COUNT)).await.unwrap().unwrap().value;
    assert_eq!(left, damaged.to_string().into_bytes());
    e.store.shutdown().await.unwrap();
}

/// An account whose record is damaged, or a later version's, is listed and read as one that cannot
/// be read, beside the others, and takes no change but its delete, which takes its keys with it:
/// those that name it in the index, and not a project's account's of its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_that_cannot_be_read_can_be_deleted() {
    const UNREAD: (StatusCode, &str) = (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE");
    let e = Env::new().await;
    for (n, name) in [(1, "app"), (2, "later"), (3, "web")] {
        e.new_account(name).await;
        e.new_key(name, "ci", n).await;
    }
    e.new_key("app", "next", 4).await;
    let index = async |n: u8, change: fn(&mut Value)| {
        let half = AdminFingerprint([n; 32]).hex().split_off(32);
        let key = format!("iam/orgs/acme/accountkeys/{half}/{half}");
        let old = e.store.get(&at(&key)).await.unwrap().unwrap().value;
        let mut record = serde_json::from_slice(&old).unwrap();
        change(&mut record);
        (key, record)
    };
    // A later version of a key's record too, and a key of the account `app` of a project.
    let (later_key, record) = index(2, |r| (r["v"], r["ceiling"]) = (json!(2), json!("x"))).await;
    e.put(&later_key, record).await;
    let (_, of_project) = index(1, |r| {
        r["owner"] = json!({"kind": "project", "project": "web", "project_uid": Uuid::nil()});
    })
    .await;
    let nines = "09".repeat(16);
    let project_key = format!("iam/orgs/acme/accountkeys/{nines}/{nines}");
    e.put(&project_key, of_project).await;
    let record = |name: &str| at(&format!("iam/orgs/acme/serviceaccounts/{name}"));
    let later = e.store.get(&record("later")).await.unwrap().unwrap().value;
    let mut later: Value = serde_json::from_slice(&later).unwrap();
    (later["v"], later["ceiling"]) = (json!(2), json!("x"));
    e.put(record("later").as_str(), later).await;
    e.put_raw(record("app").as_str(), b"{".to_vec()).await;

    let all = e.done("GET", ALL, json!({})).await;
    let web = e.done("GET", &format!("{ALL}/web"), json!({})).await;
    assert_eq!(all["items"][2], web);
    assert_eq!(web["status"]["keys"][0]["name"], "ci");
    for (item, name) in [(0, "app"), (1, "later")] {
        let shown = &all["items"][item];
        let etag = shown["metadata"]["etag"].clone();
        let owner = json!({"kind": "organization", "org": "acme"});
        let want = json!({
            "metadata": {"name": name, "owner": owner, "etag": etag},
            "status": {"keys": [], "unreadable": true},
        });
        assert_eq!(*shown, want);
        let uri = format!("{ALL}/{name}");
        assert_eq!(e.done("GET", &uri, json!({})).await, want);
        for (method, uri, body) in [
            ("PATCH", uri.clone(), is_disabled(true)),
            ("POST", format!("{uri}/keys"), key("new", 5)),
            ("DELETE", format!("{uri}/keys/ci"), json!({})),
        ] {
            e.refused((method, &uri, body), UNREAD.0, UNREAD.1).await;
        }
        let new = format!("{ALL}?service_account_id={name}");
        let new = ("POST", &*new, json!({}));
        e.refused(new, StatusCode::CONFLICT, "ALREADY_EXISTS").await;
        let stale = with_etag(&uri, &web);
        let stale = ("DELETE", &*stale, json!({}));
        e.refused(stale, StatusCode::CONFLICT, "ABORTED").await;
        e.done("DELETE", &with_etag(&uri, shown), json!({})).await;
    }
    assert_eq!(e.count().await, Some(1));
    e.delete(&project_key).await;
    e.keys_follow_their_accounts().await;
    e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    e.keys_follow_their_accounts().await;
    e.store.shutdown().await.unwrap();
}

/// An account can be sent back as it was read, with its keys. What only the platform sets is compared
/// with what it has, and an account has no labels and takes no field that its spec does not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_sent_back_as_read_is_taken_and_no_other() {
    let e = Env::new().await;
    let account = e.new_account("app").await;
    let uri = format!("{ALL}/app");
    // With its key, which is in the status.
    e.new_key("app", "ci", 1).await;
    let mut read = e.done("GET", &uri, json!(null)).await;
    assert_eq!(read["metadata"]["uid"], account["metadata"]["uid"]);
    assert_eq!(e.done("PATCH", &uri, read.clone()).await, read);
    read["spec"]["disabled"] = json!(true);
    let off = e.done("PATCH", &uri, read.clone()).await;
    assert_eq!(off["spec"]["disabled"], true);

    let refused = async |change: Value| {
        e.refused(
            ("PATCH", &uri, change),
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
        )
        .await;
    };
    // It is what the account had, not what it has: the etag in it changed with the account.
    refused(read.clone()).await;
    for (part, field, value) in [
        ("metadata", "uid", json!(uuid::Uuid::nil())),
        ("metadata", "created_by", json!("corp:ann")),
        ("status", "keys", json!([])),
    ] {
        refused(json!({part: {field: value}})).await;
    }
    refused(json!({"labels": {"a": "1"}})).await;
    refused(json!({"spec": {"disabled": null}})).await;
    refused(json!({"spec": {"roles": []}})).await;
    assert_eq!(e.done("GET", &uri, json!(null)).await, off);
    e.store.shutdown().await.unwrap();
}

/// What a change leaves out stays as it is: with the etag and nothing else, none enables an account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_leaves_disabled_out_enables_no_account() {
    let e = Env::new().await;
    e.new_account("app").await;
    let uri = format!("{ALL}/app");
    let off = e.done("PATCH", &uri, is_disabled(true)).await;
    let before = e.moved().await;
    let etag = &off["metadata"]["etag"];
    for body in [json!({"etag": etag, "spec": {}}), json!({"spec": {}})] {
        assert_eq!(e.done("PATCH", &uri, body).await, off);
    }
    assert_eq!(e.moved().await, before);
    assert!(e.accounts().await["app"].disabled);
    e.store.shutdown().await.unwrap();
}

/// Q754: an administrator of a suspended organization, and an administrator's key, take a key from an
/// account at each level, also by a request that was let in before the suspension, and change nothing else
/// of an account but turning it off (the next test): they add no key, make or delete no account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_customer_can_still_remove_an_account_s_key() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    let account = format!("{ALL}/app");
    let keys = format!("{account}/keys");
    for (n, level) in (1_u8..).zip(LEVELS) {
        e.new_account("app").await;
        for (name, n) in [("ci", n), ("old", 10 + n)] {
            e.new_key("app", name, n).await;
        }
        let was_let_in = (
            "DELETE",
            "/v1/orgs/acme/serviceAccounts/app/keys/ci",
            json!({}),
            "iam/orgs/acme/serviceaccounts/app",
        );
        let mut suspension = String::new();
        let suspended = async || suspension = e.suspension_to(&org(), level).await;
        let (status, body) = e.call_then(e.user("ann"), was_let_in, suspended).await;
        assert_eq!(status, StatusCode::OK, "{level}: {body}");
        e.keys_follow_their_accounts().await;

        let before = e.store.export().await.unwrap();
        for (method, uri, body) in [
            ("POST", keys.clone(), key("new", 20 + n)),
            ("PATCH", account.clone(), is_disabled(false)),
            ("DELETE", account.clone(), json!({})),
            ("POST", format!("{ALL}?service_account_id=new"), json!({})),
        ] {
            let by_ann = e.call(e.user("ann"), method, &uri, body.clone()).await;
            let by_key = e.call(Roles::default(), method, &uri, body).await;
            for (status, _, body) in [by_ann, by_key] {
                assert_eq!(status, StatusCode::FORBIDDEN, "{level} {method}: {body}");
                assert!(body.contains("SUSPENDED"), "{level} {method}: {body}");
            }
        }
        assert_eq!(e.store.export().await.unwrap(), before, "{level}");
        e.done("DELETE", &format!("{keys}/old"), json!({})).await;
        assert!(e.accounts().await["app"].keys.is_empty(), "{level}");
        e.resume(&suspension).await;
        e.done("DELETE", &account, json!({})).await;
    }
    e.store.shutdown().await.unwrap();
}

/// The ranges are the same in the account's record and in each of its keys', also of a key made after.
/// A change of them needs the etag, one that takes nothing away too: an older copy, sent late, would
/// undo a newer one. The same again changes nothing, and what a range cannot be is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_addresses_of_an_account_are_those_of_each_of_its_keys() {
    const APP: &str = "/v1/orgs/acme/serviceAccounts/app";
    let from = |ranges: Value| json!({"usable_from": {"addresses": ranges}});
    let (one, two) = (json!(["203.0.113.0/24"]), json!(["2001:db8:12::/48"]));
    let e = Env::new().await;
    let new = format!("{ALL}?service_account_id=app");
    let made = json!({"spec": from(one.clone())});
    let account = e.done("POST", &new, made).await;
    assert_eq!(account["spec"]["usable_from"]["addresses"], one);
    e.new_key("app", "ci", 1).await;
    let stored = async || {
        e.keys_follow_their_accounts().await;
        let keys = e.under("accountkeys").await.into_values();
        let ranges = |v: Vec<u8>| {
            let record: Value = serde_json::from_slice(&v).unwrap();
            record["usable_from"]["addresses"].clone()
        };
        keys.map(ranges).collect::<Vec<_>>()
    };
    assert_eq!(stored().await, std::slice::from_ref(&one));
    e.new_key("app", "next", 2).await;
    assert_eq!(stored().await, [one.clone(), one.clone()]);

    let etag = async || e.done("GET", APP, json!({})).await["metadata"]["etag"].clone();
    let stale = etag().await;
    for spec in [from(two.clone()), json!({"usable_from": null})] {
        let asked = ("PATCH", APP, json!({"spec": spec}));
        let said = e
            .refused(asked, StatusCode::BAD_REQUEST, "FAILED_PRECONDITION")
            .await;
        assert!(said.contains("needs the etag"), "{said}");
    }
    let change = json!({"etag": stale, "spec": from(two.clone())});
    e.done("PATCH", APP, change.clone()).await;
    assert_eq!(stored().await, [two.clone(), two.clone()]);
    e.refused(("PATCH", APP, change), StatusCode::CONFLICT, "ABORTED")
        .await;
    let before = e.store.export().await.unwrap();
    for same in [json!({}), from(two.clone()), json!({"disabled": false})] {
        e.done("PATCH", APP, json!({"spec": same})).await;
    }
    for bad in [
        json!([]),
        json!(["0.0.0.0/0"]),
        json!(["203.0.113.7/24"]),
        json!(vec!["203.0.113.0/24"; 17]),
    ] {
        let change = json!({"etag": etag().await, "spec": from(bad.clone())});
        let made = json!({"spec": from(bad)});
        let more = format!("{ALL}?service_account_id=more");
        for asked in [("PATCH", APP, change), ("POST", &more, made)] {
            e.refused(asked, StatusCode::BAD_REQUEST, "INVALID_ARGUMENT")
                .await;
        }
    }
    assert_eq!(e.store.export().await.unwrap(), before);
    // Turned off without the etag, as ever, and the ranges stay.
    e.done("PATCH", APP, is_disabled(true)).await;
    assert_eq!(stored().await, [two.clone(), two]);
    let all = json!({"etag": etag().await, "spec": {"usable_from": null}});
    e.done("PATCH", APP, all).await;
    assert_eq!(stored().await, [json!(null), json!(null)]);
    e.store.shutdown().await.unwrap();
}

/// Q754: under a suspension an account is turned off, at each level and by whoever may, also by a request
/// let in before the suspension and with the account sent back as it was read. It is not turned on again,
/// also not by a request let in before, and what turns it off and asks for anything else is refused
/// for the suspension, as every other change is. Who may not change an account is told that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_customer_can_still_turn_an_account_off() {
    const APP: &str = "/v1/orgs/acme/serviceAccounts/app";
    const RECORD: &str = "iam/orgs/acme/serviceaccounts/app";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    e.grant(&org(), "editor", "eddy").await;
    e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    let disabled = async || {
        e.keys_follow_their_accounts().await;
        e.accounts().await["app"].disabled
    };
    // The account as it is read, to be sent back with `disabled` so.
    let read_with = async |off: bool| {
        let mut read = e.done("GET", APP, json!(null)).await;
        read["spec"]["disabled"] = json!(off);
        read
    };
    let on = async || {
        let etag = &read_with(false).await["metadata"]["etag"];
        json!({"etag": etag, "spec": {"disabled": false}})
    };
    for level in LEVELS {
        let mut suspension = String::new();
        let suspended = async || suspension = e.suspension_to(&org(), level).await;
        let off = ("PATCH", APP, is_disabled(true), RECORD);
        let (status, body) = e.call_then(e.user("ann"), off, suspended).await;
        assert_eq!(status, StatusCode::OK, "{level}: {body}");
        assert!(disabled().await, "{level}");
        e.resume(&suspension).await;

        let let_in = ("PATCH", APP, on().await, RECORD);
        let suspended = async || suspension = e.suspension_to(&org(), level).await;
        let (status, body) = e.call_then(e.user("ann"), let_in, suspended).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{level}: {body}");
        assert!(body.contains("SUSPENDED"), "{level}: {body}");
        assert!(disabled().await, "{level}");

        let before = e.store.export().await.unwrap();
        for asked in [
            on().await,
            read_with(false).await,
            is_disabled(false),
            json!({}),
            json!({"spec": {}}),
            json!({"spec": {"disabled": null}}),
            json!({"spec": {"disabled": "true"}}),
            json!({"spec": {"disabled": true, "roles": []}}),
            json!({"spec": {"disabled": true, "usable_from": null}}),
            json!({"spec": {"disabled": true, "usable_from": {"addresses": ["192.0.2.0/24"]}}}),
            json!({"spec": {"disabled": true}, "labels": {"a": "1"}}),
            json!({"spec": {"disabled": true}, "labels": null}),
            json!({"spec": {"disabled": true}, "uid": Uuid::nil()}),
            json!({"spec": {"disabled": true}, "name": "other"}),
            json!([]),
        ] {
            let by_ann = e.call(e.user("ann"), "PATCH", APP, asked.clone()).await;
            let by_key = e.call(Roles::default(), "PATCH", APP, asked.clone()).await;
            for (status, _, body) in [by_ann, by_key] {
                assert_eq!(status, StatusCode::FORBIDDEN, "{level} {asked}: {body}");
                assert!(body.contains("SUSPENDED"), "{level} {asked}: {body}");
            }
        }
        let (status, _, body) = e
            .call(e.user("eddy"), "PATCH", APP, is_disabled(true))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{level}: {body}");
        assert!(!body.contains("SUSPENDED"), "{level}: {body}");
        // It is off already: nothing is written.
        for asked in [is_disabled(true), read_with(true).await] {
            let by_ann = e.call(e.user("ann"), "PATCH", APP, asked.clone()).await;
            assert_eq!(by_ann.0, StatusCode::OK, "{level}: {}", by_ann.2);
            e.done("PATCH", APP, asked).await;
        }
        assert_eq!(e.store.export().await.unwrap(), before, "{level}");
        e.resume(&suspension).await;

        // Asked under the suspension, with the etag that it was read with and not with an older one.
        let stale = json!({"etag": on().await["etag"], "spec": {"disabled": true}});
        e.done("PATCH", APP, on().await).await;
        let suspension = e.suspension_to(&org(), level).await;
        let (status, _, body) = e.call(e.user("ann"), "PATCH", APP, stale).await;
        assert_eq!(status, StatusCode::CONFLICT, "{level}: {body}");
        assert!(!disabled().await, "{level}");
        let read = read_with(true).await;
        let (status, _, body) = e.call(e.user("ann"), "PATCH", APP, read).await;
        assert_eq!(status, StatusCode::OK, "{level}: {body}");
        assert!(disabled().await, "{level}");
        e.resume(&suspension).await;
        e.done("PATCH", APP, on().await).await;
    }
    e.store.shutdown().await.unwrap();
}

/// A key added while its account is disabled is disabled too, and one added while its account is
/// deleted is not: each was decided from the account before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_create_in_flight_sees_the_account_disabled_or_deleted() {
    let e = Env::new().await;
    e.new_account("app").await;
    let uri = format!("{ALL}/app");
    for (n, method, body, want) in [
        (1, "PATCH", is_disabled(true), StatusCode::OK),
        (2, "DELETE", json!({}), StatusCode::NOT_FOUND),
    ] {
        let (reached, go) = e.store.pause_after_next_get(at(COUNT));
        let of_app = format!("{uri}/keys");
        let create = e.by_key("POST", &of_app, key(&format!("k{n}"), n));
        let change = async {
            made(reached).await;
            e.done(method, &uri, body).await;
            drop(go);
        };
        let (create, ()) = tokio::join!(create, change);
        assert_eq!(create.0, want, "{}", create.1);
        e.keys_follow_their_accounts().await;
        let index = e.under("accountkeys").await;
        let marked = |v: &Vec<u8>| AccountKeyRecord::decode(v).unwrap().disabled;
        assert_eq!(index.len(), if n == 1 { 1 } else { 0 });
        assert!(index.values().all(marked));
    }
    e.store.shutdown().await.unwrap();
}

/// A key's delete sent with the account's etag, late, takes away no key added since under the same
/// name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_key_delete_removes_no_new_key_of_the_name() {
    let e = Env::new().await;
    e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    let uri = format!("{ALL}/app");
    let seen = e.done("GET", &uri, json!({})).await;
    let delete = with_etag(&format!("{uri}/keys/ci"), &seen);
    e.done("DELETE", &delete, json!({})).await;
    e.new_key("app", "ci", 2).await;
    let late = ("DELETE", &*delete, json!({}));
    e.refused(late, StatusCode::CONFLICT, "ABORTED").await;
    assert_eq!(
        e.accounts().await["app"].keys[0].fingerprint,
        fingerprint(2)
    );
    e.keys_follow_their_accounts().await;
    e.done("DELETE", &format!("{uri}/keys/ci"), json!({})).await;
    assert_eq!(e.count().await, Some(0));
    e.store.shutdown().await.unwrap();
}

/// A request that gives `role` to the account `name` of `owner`.
fn give_to(role: &str, owner: Value, name: &str) -> Value {
    let to = json!({"kind": "service_account", "owner": owner, "account": name});
    json!({"spec": {"role": role, "principal": to}})
}

pub(super) fn acme_s(role: &str, name: &str) -> Value {
    give_to(role, json!({"kind": "organization", "org": "acme"}), name)
}

/// S-R7: a role is given to an account of the organization, on it and on its project, a disabled one
/// too, by who may make role bindings; the server sets the account's uid. The same is given once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_to_an_account_with_its_uid() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&org(), "editor", "eddy").await;
    for (name, off) in [("app", false), ("later", true)] {
        let uri = format!("{ALL}?service_account_id={name}");
        let account = e.done("POST", &uri, is_disabled(off)).await;
        for uri in [ACME, WEB] {
            for role in ["viewer", "admin"] {
                let give = acme_s(role, name);
                let (status, _, v) = e.call(e.user("eddy"), "POST", uri, give.clone()).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
                let (status, _, v) = e.call(e.user("ada"), "POST", uri, give.clone()).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                let made = parsed(&v);
                let to = &made["spec"]["principal"];
                assert_eq!(to["account_uid"], account["metadata"]["uid"], "{made}");
                assert_eq!(made["status"], json!({"applies": true}));
                let id = made["metadata"]["uid"].as_str().unwrap();
                let one = e.done("GET", &format!("{uri}/{id}"), json!({})).await;
                assert_eq!(one, made);
                let again = ("POST", uri, give);
                let said = e
                    .refused(again, StatusCode::CONFLICT, "ALREADY_EXISTS")
                    .await;
                assert!(
                    said.contains(&format!("orgs/acme/serviceAccounts/{name}")),
                    "{said}"
                );
            }
        }
    }
    e.store.shutdown().await.unwrap();
}

/// S-R22: who may make role bindings and holds `viewer` gives an account that, and no role that they
/// do not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_is_given_a_role_by_who_holds_it() {
    let e = Env::new().await;
    e.new_account("app").await;
    let viewer = Catalogue::predefined();
    let viewer = viewer.role(&RoleName::new("viewer").unwrap()).unwrap();
    let mut may: Vec<_> = viewer.permissions.iter().map(|p| p.name()).collect();
    may.push(Permission::IamRoleBindingsCreate.name());
    e.role("giver", 1, &may).await;
    e.give_own(ACME, "giver", "greg").await;
    for (on, uri) in [(org(), ACME), (web(), WEB)] {
        let before = e.ids(&on).await;
        for role in ["editor", "admin", "auditor"] {
            let give = acme_s(role, "app");
            let (status, _, v) = e.call(e.user("greg"), "POST", uri, give).await;
            let v = parsed(&v);
            assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
            // Not for want of the permission to make role bindings.
            let said = v["error"]["message"].as_str().unwrap();
            assert!(
                said.starts_with(&format!("the role {role} is given only by")),
                "{said}"
            );
        }
        assert_eq!(e.ids(&on).await, before);
        let give = acme_s("viewer", "app");
        let (status, _, v) = e.call(e.user("greg"), "POST", uri, give).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// S-R22: no role is given to another organization's account, to the platform's, to one of another
/// project, to one that is not there or whose record cannot be read, nor with a uid that the client
/// says. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_role_is_given_to_an_account_that_is_not_there() {
    let e = Env::new().await;
    let app = e.new_account("app").await;
    e.put("iam/orgs/acme/serviceaccounts/bad", json!({"v": 2}))
        .await;
    let project = |p: &str| json!({"kind": "project", "org": "acme", "project": p});
    let mut with_uid = acme_s("viewer", "app");
    with_uid["spec"]["principal"]["account_uid"] = app["metadata"]["uid"].clone();
    let umbrella = json!({"kind": "organization", "org": "umbrella"});
    for uri in [ACME, WEB] {
        for (give, status, why) in [
            (
                give_to("viewer", umbrella.clone(), "app"),
                "INVALID_ARGUMENT",
                "organization",
            ),
            (
                give_to("viewer", json!({"kind": "platform"}), "app"),
                "INVALID_ARGUMENT",
                "organization",
            ),
            (
                give_to("viewer", project("dev"), "app"),
                "INVALID_ARGUMENT",
                "project",
            ),
            // Its own project's `app` is not the organization's.
            (
                give_to("viewer", project("web"), "app"),
                "INVALID_ARGUMENT",
                "project",
            ),
            (
                acme_s("viewer", "none"),
                "INVALID_ARGUMENT",
                "no service account orgs/acme/serviceAccounts/none",
            ),
            (
                acme_s("viewer", "bad"),
                "FAILED_PRECONDITION",
                "cannot be read",
            ),
            (with_uid.clone(), "INVALID_ARGUMENT", "set by the server"),
        ] {
            let said = e
                .refused(("POST", uri, give), StatusCode::BAD_REQUEST, status)
                .await;
            assert!(said.contains(why), "{uri}: {said}");
        }
    }
    assert!(e.ids(&org()).await.is_empty() && e.ids(&web()).await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// S-R7: an account deleted, or made again under its name, while it is given a role: no role
/// binding ever has the uid of the one that is gone. On a project too, whose state key neither moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_not_given_to_an_account_deleted_meanwhile() {
    let stored = "iam/orgs/acme/serviceaccounts/app";
    for (on, uri) in [(org(), ACME), (web(), WEB)] {
        for again in [true, false] {
            let mut e = Env::new().await;
            e.new_account("app").await;
            let mut other = e.accounts().await.remove("app").unwrap();
            other.uid = Uuid::from_u128(77);
            e.once_read(if again {
                Operation::Put {
                    key: at(stored),
                    value: serde_json::to_vec(&other).unwrap(),
                }
            } else {
                Operation::Delete { key: at(stored) }
            });
            let give = acme_s("viewer", "app");
            if again {
                let made = e.done("POST", uri, give).await;
                assert_eq!(made["spec"]["principal"]["account_uid"], json!(other.uid));
            } else {
                let bad = StatusCode::BAD_REQUEST;
                let said = e
                    .refused(("POST", uri, give), bad, "INVALID_ARGUMENT")
                    .await;
                assert!(said.contains("no service account"), "{said}");
                assert!(e.ids(&on).await.is_empty());
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// S-R7: the role binding of an account that was deleted says so, also once another has its name,
/// which can be given the role. While the account's record cannot be read, neither is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_account_s_role_binding_says_that_it_is_gone() {
    let e = Env::new().await;
    let account = format!("{ALL}/app");
    e.new_account("app").await;
    let made = e.done("POST", WEB, acme_s("viewer", "app")).await;
    let one = format!("{WEB}/{}", made["metadata"]["uid"].as_str().unwrap());
    let status = async || e.done("GET", &one, json!({})).await["status"].clone();
    e.done("PATCH", &account, is_disabled(true)).await;
    assert_eq!(status().await, json!({"applies": true}), "disabled");
    let gone = json!({"applies": false, "reason": "account_gone"});
    e.done("DELETE", &account, json!({})).await;
    assert_eq!(status().await, gone);
    e.new_account("app").await;
    assert_eq!(status().await, gone, "made again");
    let second = e.done("POST", WEB, acme_s("viewer", "app")).await;
    assert_eq!(second["status"], json!({"applies": true}));
    e.put("iam/orgs/acme/serviceaccounts/app", json!({"v": 2}))
        .await;
    assert_eq!(status().await, json!({}), "unreadable");
    e.done("DELETE", &one, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// The policy of a project, its organization's part too, and a list of one role say of an account's
/// role binding what reading that one does: that it applies, and that its account is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_and_a_list_of_a_role_know_the_accounts() {
    let e = Env::new().await;
    e.new_account("app").await;
    let below = e.done("POST", WEB, acme_s("viewer", "app")).await;
    let above = e.done("POST", ACME, acme_s("editor", "app")).await;
    let filtered = async |uri: &str, role: &str| {
        let uri = format!("{uri}?role={role}");
        e.done("GET", &uri, json!({})).await["items"].clone()
    };
    for (deleted, status) in [
        (false, json!({"applies": true})),
        (true, json!({"applies": false, "reason": "account_gone"})),
    ] {
        if deleted {
            e.done("DELETE", &format!("{ALL}/app"), json!({})).await;
        }
        let now = |made: &Value| {
            let mut now = made.clone();
            now["status"] = status.clone();
            now
        };
        let (below, above) = (now(&below), now(&above));
        let policy = e
            .done("GET", "/v1/orgs/acme/projects/web/policy", json!({}))
            .await;
        assert_eq!(policy["bindings"], json!([below, above]));
        let policy = e.done("GET", "/v1/orgs/acme/policy", json!({})).await;
        assert_eq!(policy["bindings"], json!([above]));
        assert_eq!(filtered(WEB, "viewer").await, json!([below]));
        assert_eq!(filtered(WEB, "editor").await, json!([]));
        assert_eq!(filtered(ACME, "editor").await, json!([above]));
    }
    e.store.shutdown().await.unwrap();
}

/// Reads the store as it is, and notes by when each read of accounts alone must be over. With
/// `stalls`, only the first of those is answered.
struct AccountReads {
    store: Store,
    by: Mutex<Vec<Instant>>,
    stalls: AtomicBool,
}

impl ReadIndexed for AccountReads {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked".into()) })
    }

    fn read_set(&self, set: ReadSet, by: Instant) -> Answer<'_, SetRead> {
        let of_an_account = |k: &Key| k.as_str().contains("/serviceaccounts/");
        let mut nth = 0;
        if set.prefixes().is_empty() && set.keys().iter().any(of_an_account) {
            let mut all = self.by.lock().unwrap();
            all.push(by);
            nth = all.len();
        }
        let stalls = nth > 1 && self.stalls.load(Ordering::SeqCst);
        Box::pin(async move {
            if stalls {
                std::future::pending::<()>().await;
            }
            Ok(self.store.read_set(&set).await?)
        })
    }
}

/// However many accounts a list or a policy names, all the reads of them must be over by one time:
/// one that is not answered ends the request, which gives its turn back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_the_accounts_of_an_answer_are_read_by_one_time() {
    let mut e = Env::new().await;
    for n in 0..=MAX_SET_KEYS {
        let name = format!("a{n}");
        e.new_account(&name).await;
        e.done("POST", WEB, acme_s("viewer", &name)).await;
    }
    let reads = Arc::new(AccountReads {
        store: e.store.clone(),
        by: Mutex::default(),
        stalls: AtomicBool::new(false),
    });
    e.st.seam = e.st.seam.clone().with_read_index(reads.clone());
    for uri in [WEB, "/v1/orgs/acme/projects/web/policy"] {
        reads.stalls.store(false, Ordering::SeqCst);
        e.done("GET", uri, json!({})).await;
        let by = std::mem::take(&mut *reads.by.lock().unwrap());
        assert_eq!(by.len(), 2, "{uri}");
        assert_eq!(by[0], by[1], "{uri}");
        reads.stalls.store(true, Ordering::SeqCst);
        let (status, v) = e.by_key("GET", uri, json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {v}");
        assert_eq!(e.st.loads.given.available_permits(), GIVEN, "{uri}");
        reads.by.lock().unwrap().clear();
    }
    e.store.shutdown().await.unwrap();
}

/// Accounts whose records are together too much for one read, which this server never writes, are as
/// ones that cannot be read: the list is answered, without the status of their role bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accounts_too_large_to_read_leave_only_their_status_out() {
    let e = Env::new().await;
    let quarter = MAX_SET_BYTES / 4;
    let names = ["a1", "a2", "a3", "a4"];
    for name in names {
        e.new_account(name).await;
        e.done("POST", WEB, acme_s("viewer", name)).await;
        let key = format!("iam/orgs/acme/serviceaccounts/{name}");
        e.put_raw(&key, vec![b'x'; quarter]).await;
    }
    e.done("POST", WEB, super::grants::give("viewer", "user", "ann"))
        .await;
    let all = e.done("GET", WEB, json!({})).await;
    let status = |b: &Value| b["status"].clone();
    let shown: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(status)
        .collect();
    let mut want = vec![json!({}); names.len()];
    want.push(json!({"applies": true}));
    assert_eq!(shown, want);
    e.store.shutdown().await.unwrap();
}

/// With as many accounts as an organization can have, each as large as one can be, beside as much else
/// as fits, role bindings are still given, listed and read: all of it together is over the bound of
/// one read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_bindings_are_read_beside_the_most_accounts() {
    // With its certificate, each line break of which JSON writes as two, its audiences and its labels.
    const LABELS: usize = MAX_LABELS * (MAX_LABEL_KEY_LEN + 2 * MAX_LABEL_VALUE_LEN);
    const LARGEST: usize = 2 * (MAX_CA_LEN + MAX_AUDIENCES * MAX_PROVIDER_TEXT_LEN) + LABELS;
    // As many as leave a place for each that the test gives.
    const DAMAGED: usize = MAX_ROLE_BINDINGS_PER_NODE - MAX_SET_KEYS - 1;
    let e = Env::new().await;
    e.new_account("app").await;
    let mut account = e.accounts().await.remove("app").unwrap();
    let quoted = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
    let author = testing::person(7, &quoted).author();
    account.created_by.clone_from(&author);
    let key = |n: u8| AccountKey {
        name: Name::new(format!("k{n}{}", "k".repeat(61))).unwrap(),
        fingerprint: fingerprint(n),
        create_time: account.create_time,
        expire_time: account.create_time,
        created_by: author.clone(),
    };
    account.keys = vec![key(1), key(2)];
    let mut size = 0;
    let mut put = async |key: String, value: Vec<u8>| {
        size += key.len() + value.len();
        e.put_raw(&key, value).await;
    };
    for n in 1..MAX_ACCOUNTS_PER_ORGANIZATION {
        account.name = Name::new(format!("a{n:03}{}", "n".repeat(59))).unwrap();
        let key = format!("iam/orgs/acme/serviceaccounts/{}", account.name);
        put(key, serde_json::to_vec(&account).unwrap()).await;
    }
    // Damaged ones count as the others do. The key gives a role all the same.
    for n in 0..MAX_CUSTOM_ROLES_PER_OWNER {
        put(
            format!("iam/orgs/acme/roles/r{n}"),
            vec![b'x'; MAX_ROLE_RECORD_LEN],
        )
        .await;
    }
    // Beside `idp`. The rest of a provider's largest record is not counted.
    for n in 1..MAX_PROVIDERS_PER_ORGANIZATION {
        let key = format!("iam/orgs/acme/providers/p{n}");
        put(key, vec![b'x'; LARGEST]).await;
    }
    // Each longer than this server writes one, as only a record that it did not write is: with those
    // at their bound, all of it is just under what one read takes.
    for n in 0..DAMAGED {
        let key = format!("iam/orgs/acme/projects/web/bindings/0{n}");
        put(key, vec![b'x'; MAX_ROLE_BINDING_RECORD_LEN + 1024]).await;
    }
    assert!(size > MAX_SET_BYTES, "{size}");
    // More accounts on one page than one read has keys.
    let some: Vec<_> = e
        .accounts()
        .await
        .into_keys()
        .take(MAX_SET_KEYS + 1)
        .collect();
    for name in &some {
        let made = e.done("POST", WEB, acme_s("viewer", name)).await;
        assert_eq!(made["status"], json!({"applies": true}));
        let one = format!("{WEB}/{}", made["metadata"]["uid"].as_str().unwrap());
        assert_eq!(e.done("GET", &one, json!({})).await, made);
    }
    let all = e
        .done("GET", &format!("{WEB}?page_size=1000"), json!({}))
        .await;
    let items = all["items"].as_array().unwrap();
    let apply = items.iter().filter(|b| b["status"]["applies"] == true);
    assert_eq!(
        (items.len(), apply.count()),
        (DAMAGED + some.len(), some.len())
    );
    e.store.shutdown().await.unwrap();
}

/// On the router of the listeners that take administrators' keys alone (the operators', and the
/// customers' on loopback), a recorded key is no credential: who presents it is refused as with one that
/// nobody knows. Only the customers' listener on the network takes one
/// (`only_the_api_server_checks_tokens`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_account_key_opens_nothing_on_the_other_listeners() {
    let e = Env::new().await;
    e.new_account("app").await;
    e.new_key("app", "ci", 1).await;
    for uri in [ALL, NETWORKS, PROVIDERS, "/v1/orgs/acme/whoami"] {
        let mut answers = Vec::new();
        for n in [1, 2] {
            let app = crate::router_with(e.st.clone(), Arc::new(Roles::default()));
            let key = testing::proved(Some(AdminFingerprint([n; 32])));
            let r = Request::builder().uri(uri).extension(key);
            let r = r.body(Body::empty()).unwrap();
            let (head, body) = app.oneshot(r).await.unwrap().into_parts();
            assert_eq!(head.status, StatusCode::UNAUTHORIZED, "{uri} {n}");
            answers.push(to_bytes(body, usize::MAX).await.unwrap());
        }
        assert_eq!(answers[0], answers[1], "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// The answer to a key's create has the end that was asked for, and 90 days when none was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_key_s_answer_has_its_end() {
    let time = |v: &Value, field: &str| {
        let at = v[field].as_str().unwrap();
        time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).unwrap()
    };
    let e = Env::new().await;
    e.new_account("app").await;
    let added = e.new_key("app", "ci", 1).await;
    let lasts = time(&added, "expire_time") - time(&added, "create_time");
    assert_eq!(lasts, time::Duration::days(90));
    let end = time::OffsetDateTime::now_utc() + time::Duration::days(10);
    let end = end.to_offset(time::UtcOffset::from_hms(-5, 0, 0).unwrap());
    let mut asked = key("next", 2);
    asked["expire_time"] = json!(
        end.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    );
    let uri = format!("{ALL}/app/keys");
    let added = e.done("POST", &uri, asked).await;
    assert_eq!(time(&added, "expire_time"), end);
    let read = e.done("GET", &format!("{ALL}/app"), json!({})).await;
    assert_eq!(read["status"]["keys"][1], added);
    e.store.shutdown().await.unwrap();
}

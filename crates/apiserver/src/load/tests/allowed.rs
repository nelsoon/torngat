//! The routes of the other organizations that a service account may act in ([`crate::allowed`]).

use std::collections::BTreeSet;

use torngat_api::external::MAX_ACCOUNTS_OUTBOUND;
use torngat_iam::StoredAllowed;
use torngat_store::{MAX_OPERATIONS, Operation};

use super::custom_routes::refused;
use super::suspension::LEVELS;
use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

const APP: &str = "/v1/orgs/acme/serviceAccounts/app";
const ALL: &str = "/v1/orgs/acme/serviceAccounts/app/externalOrganizations";
const ONE: &str = "/v1/orgs/acme/serviceAccounts/app/externalOrganizations/partner";
const ANEW: &str = "/v1/orgs/acme/serviceAccounts/app/externalOrganizations/partner:newExternalId";
const ONE_KEY: &str = "iam/orgs/acme/outsideaccounts/app/partner";
const APP_KEY: &str = "iam/orgs/acme/serviceaccounts/app";
const ACME_STATE: &str = "tenancy/state/organizations/acme";

fn uid_of(account: &Value) -> Uuid {
    account["metadata"]["uid"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn reference(allowed: &Value) -> String {
    let text = allowed["external_id"].as_str().unwrap();
    assert_eq!(text.len(), 32, "{text}");
    text.to_owned()
}

/// `uri` with the etag of `allowed`, as it was answered.
fn with_etag(uri: &str, allowed: &Value) -> String {
    let etag = allowed["etag"].as_str().unwrap();
    format!("{uri}?etag={}", etag.replace('"', "%22"))
}

/// The write of a record of `account`, whose uid is `uid`, and `other`.
fn put(account: &str, uid: Uuid, other: &str) -> Operation {
    let record = json!({
        "v": 1, "account": account, "organization": other, "account_uid": uid,
        "reference": "00".repeat(16), "reference_time": "2026-12-27T10:00:00Z",
        "reference_by": "test",
    });
    Operation::Put {
        key: at(&format!("iam/orgs/acme/outsideaccounts/{account}/{other}")),
        value: record.to_string().into_bytes(),
    }
}

impl Env {
    /// An environment with the service accounts `app` and `web` in `acme`, and the uid of `app`.
    async fn with_accounts() -> (Self, Uuid) {
        let e = Self::new().await;
        let app = e.new_account("app").await;
        e.new_account("web").await;
        (e, uid_of(&app))
    }

    /// How many records `account` has.
    async fn allowed(&self, account: &str) -> usize {
        let all = Prefix::new("iam", ["orgs", "acme", "outsideaccounts", account]).unwrap();
        let (mut there, mut after) = (0, None);
        loop {
            let rows = self.store.list(&all, after.as_ref(), 1000).await.unwrap();
            there += rows.len();
            match rows.last() {
                Some((key, _)) if rows.len() == 1000 => after = Some(key.clone()),
                _ => return there,
            }
        }
    }

    /// Allows `account` into `n` more organizations, by the store.
    async fn allow_many(&self, account: &str, uid: Uuid, n: usize) {
        let puts: Vec<_> = (0..n)
            .map(|i| put(account, uid, &format!("o{i:04}")))
            .collect();
        // Beside the state key's.
        for some in puts.chunks(MAX_OPERATIONS - 1) {
            self.moves(&org(), some.to_vec()).await;
        }
    }
}

/// An administrator allows a service account into another organization and reads the reference again at
/// any time. It is said of that account alone, and said again nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_is_allowed_into_another_organization() {
    let (e, app) = Env::with_accounts().await;
    e.grant(&org(), "admin", "ada").await;
    let ada = async |method: &str, uri: &str, body: Value| {
        let (status, v) = e.says(e.user("ada"), (method, uri, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    };
    let made = ada("PUT", ONE, json!({})).await;
    let fields: Vec<_> = made.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["etag", "external_id", "external_id_time", "name"]);
    assert_eq!(made["name"], "partner");
    let stored = e.raw(ONE_KEY).await;
    let record = StoredAllowed::decode("app", "partner", &stored.value).unwrap();
    assert_eq!(record.account_uid, app);
    assert_eq!(record.reference.as_str(), reference(&made));
    // The name that every caller has here.
    assert_eq!(record.reference_by, "test");
    assert_eq!(ada("GET", ONE, json!({})).await, made);
    assert_eq!(ada("GET", ALL, json!({})).await, json!({"items": [made]}));
    let of_web = "/v1/orgs/acme/serviceAccounts/web/externalOrganizations";
    assert_eq!(ada("GET", of_web, json!({})).await, json!({"items": []}));

    let state = e.raw(ACME_STATE).await;
    for body in [json!({}), made.clone()] {
        assert_eq!(ada("PUT", ONE, body).await, made);
    }
    assert_eq!(
        (e.raw(ONE_KEY).await, e.raw(ACME_STATE).await),
        (stored, state)
    );

    assert_eq!(ada("DELETE", ONE, json!({})).await, json!({}));
    for (method, uri) in [("GET", ONE), ("DELETE", ONE), ("POST", ANEW)] {
        let answer = e.by_key(method, uri, json!({})).await;
        refused(answer, 404, "externalOrganizations/partner not found");
    }
    e.store.shutdown().await.unwrap();
}

/// Every reference is a new one: of each account and organization, made again after a delete, and when a
/// new one is asked for, by which the one before is over. None is what somebody sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reference_is_new_each_time_and_never_one_that_was_sent() {
    let (e, _) = Env::with_accounts().await;
    let sent = "ab".repeat(16);
    let choice = json!({"external_id": sent});
    let before = e.store.export().await.unwrap();
    refused(
        e.by_key("PUT", ONE, choice.clone()).await,
        409,
        "not there now",
    );
    assert_eq!(e.store.export().await.unwrap(), before);

    let mut seen = BTreeSet::new();
    let web = "/v1/orgs/acme/serviceAccounts/web/externalOrganizations/partner";
    let third = "/v1/orgs/acme/serviceAccounts/app/externalOrganizations/third";
    for uri in [ONE, web, third] {
        assert!(seen.insert(reference(&e.done("PUT", uri, json!({})).await)));
    }
    let first = e.done("GET", ONE, json!({})).await;
    refused(
        e.by_key("PUT", ONE, choice.clone()).await,
        400,
        "external_id",
    );
    refused(e.by_key("POST", ANEW, choice).await, 400, "not the JSON");
    assert_eq!(e.done("GET", ONE, json!({})).await, first);

    // With no body, with an empty one, and of what was read.
    let (status, _, _) = e.call(Roles::default(), "POST", ANEW, Value::Null).await;
    assert_eq!(status, 400, "null is no body");
    for body in [json!({}), json!({"etag": null})] {
        let made = e.done("POST", ANEW, body).await;
        assert!(seen.insert(reference(&made)));
        assert_eq!(e.done("GET", ONE, json!({})).await, made);
        let stored = String::from_utf8(e.raw(ONE_KEY).await.value).unwrap();
        assert!(!stored.contains(&reference(&first)), "{stored}");
    }
    e.done("DELETE", ONE, json!({})).await;
    assert!(seen.insert(reference(&e.done("PUT", ONE, json!({})).await)));
    assert!(!seen.contains(&sent));
    e.store.shutdown().await.unwrap();
}

/// A change is of what was read: with another etag it is refused, as is one of what is not there any more.
/// What cannot be read, or is of an account that had the name before, is said to be so, and is replaced with
/// a new reference or deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowed_organization_is_changed_as_it_was_read() {
    let (e, _) = Env::with_accounts().await;
    let first = e.done("PUT", ONE, json!({})).await;
    let etag = |of: &Value| json!({"etag": of["etag"]});
    let second = e.done("POST", ANEW, etag(&first)).await;
    let stored = e.raw(ONE_KEY).await;
    refused(e.by_key("POST", ANEW, etag(&first)).await, 409, "");
    refused(e.by_key("PUT", ONE, etag(&first)).await, 409, "");
    let stale = with_etag(ONE, &first);
    refused(e.by_key("DELETE", &stale, json!({})).await, 409, "");
    assert_eq!(e.raw(ONE_KEY).await, stored);
    e.done("DELETE", &with_etag(ONE, &second), json!({})).await;
    refused(e.by_key("PUT", ONE, second).await, 409, "not there now");

    let of_another = match put("app", Uuid::from_u128(7), "partner") {
        Operation::Put { value, .. } => serde_json::from_slice(&value).unwrap(),
        Operation::Delete { .. } => unreachable!(),
    };
    for damaged in [json!({"v": 9}), of_another] {
        for (method, uri) in [("PUT", ONE), ("POST", ANEW)] {
            e.put(ONE_KEY, damaged.clone()).await;
            let read = e.done("GET", ONE, json!({})).await;
            let want = json!({"name": "partner", "etag": read["etag"], "unreadable": true});
            assert_eq!(read, want);
            assert_eq!(e.done("GET", ALL, json!({})).await["items"], json!([want]));
            let made = e.done(method, uri, etag(&read)).await;
            assert_ne!(reference(&made), "00".repeat(16));
        }
        e.put(ONE_KEY, damaged).await;
        e.done("DELETE", ONE, json!({})).await;
    }
    e.store.shutdown().await.unwrap();
}

/// It is of a service account that is there. For one whose record cannot be read nothing is made, as its
/// uid is not known; what is there is shown, and can be taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_account_that_is_there_is_allowed() {
    let (e, _) = Env::with_accounts().await;
    let none = "/v1/orgs/acme/serviceAccounts/none/externalOrganizations";
    let before = e.store.export().await.unwrap();
    for (method, uri) in [
        ("GET", none.to_owned()),
        ("GET", format!("{none}/partner")),
        ("PUT", format!("{none}/partner")),
        ("POST", format!("{none}/partner:newExternalId")),
        ("DELETE", format!("{none}/partner")),
    ] {
        refused(e.by_key(method, &uri, json!({})).await, 404, "none");
    }
    assert_eq!(e.store.export().await.unwrap(), before);

    let made = e.done("PUT", ONE, json!({})).await;
    e.put(APP_KEY, json!({"v": 9})).await;
    let before = e.store.export().await.unwrap();
    for (method, uri) in [("PUT", ONE), ("POST", ANEW)] {
        let (status, v) = e.by_key(method, uri, json!({})).await;
        assert_eq!(status, 503, "{v}");
    }
    assert_eq!(e.store.export().await.unwrap(), before);
    assert_eq!(e.done("GET", ONE, json!({})).await, made);
    assert_eq!(e.done("GET", ALL, json!({})).await["items"], json!([made]));
    e.done("DELETE", ONE, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// Who may read the organization's service accounts reads them, and only who may say where an account
/// goes changes them: `admin` on the organization, and no one by a role of a project or in another
/// organization. A stranger is told nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_organization_s_administrator_allows_an_account() {
    let (e, _) = Env::with_accounts().await;
    e.done("PUT", ONE, json!({})).await;
    let before = e.raw(ONE_KEY).await;
    for role in ["viewer", "editor", "auditor", "service-account-key-admin"] {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "of-web").await;
    for (who, reads) in [
        ("viewer", 403),
        ("editor", 403),
        ("auditor", 200),
        ("service-account-key-admin", 200),
        ("of-web", 403),
        ("nobody", 403),
    ] {
        for uri in [ALL, ONE] {
            assert_eq!(e.status(e.user(who), "GET", uri).await, reads, "{who}");
        }
        for (method, uri) in [("PUT", ONE), ("POST", ANEW), ("DELETE", ONE)] {
            let answer = e.says(e.user(who), (method, uri, json!({}))).await;
            refused(answer, 403, "iam.serviceAccounts.allowExternal");
        }
    }
    assert_eq!(e.raw(ONE_KEY).await, before);
    let stranger = As::of(Uuid::from_u128(9), "x");
    let mut said = Vec::new();
    for account in ["app", "none"] {
        let uri = format!("/v1/orgs/acme/serviceAccounts/{account}/externalOrganizations/partner");
        let (status, v) = e.says(stranger.clone(), ("GET", &uri, json!({}))).await;
        assert_eq!(status, 403, "{v}");
        said.push(v.to_string().replace(account, ""));
    }
    assert_eq!(said[0], said[1]);
    e.store.shutdown().await.unwrap();
}

/// The other organization is another customer's. Whether there is one of that name is not said: a name that
/// nobody has is answered as one that is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_is_allowed_into_another_organization_alone() {
    let (e, _) = Env::with_accounts().await;
    testing::write_project(&e.store, "partner", "web").await;
    let before = e.store.export().await.unwrap();
    for (other, body, why) in [
        ("acme", json!({}), "not its own"),
        ("system", json!({}), "platform's own organization"),
        ("Partner", json!({}), "other organization"),
        ("partner", json!({"why": "x"}), "not the JSON"),
    ] {
        let uri = format!("{ALL}/{other}");
        refused(e.by_key("PUT", &uri, body).await, 400, why);
    }
    assert_eq!(e.store.export().await.unwrap(), before);
    let mut said = Vec::new();
    for other in ["partner", "nowhere"] {
        let mut made = e.done("PUT", &format!("{ALL}/{other}"), json!({})).await;
        assert_eq!(made["name"], other);
        for own in ["name", "etag", "external_id", "external_id_time"] {
            made[own] = Value::Null;
        }
        said.push(made);
    }
    assert_eq!(said[0], said[1]);
    e.store.shutdown().await.unwrap();
}

/// The accounts of an organization have 1,024 together, one that cannot be read counted: the last is made
/// and one more is not, while what is there is still changed. They are listed in pages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_allowed_organizations_of_an_organization_are_bounded() {
    let (e, app) = Env::with_accounts().await;
    let web = uid_of(
        &e.done("GET", "/v1/orgs/acme/serviceAccounts/web", json!({}))
            .await,
    );
    // More than one read of the list has.
    e.allow_many("app", app, 1000).await;
    e.allow_many("web", web, MAX_ACCOUNTS_OUTBOUND - 1002).await;
    let broken = "iam/orgs/acme/outsideaccounts/web/broken";
    e.put(broken, json!({"v": 9})).await;
    let last = e.done("PUT", ONE, json!({})).await;
    let over = format!("{ALL}/over");
    let full = "allowed into 1024 organizations in all";
    refused(e.by_key("PUT", &over, json!({})).await, 400, full);
    assert_eq!(e.done("PUT", ONE, json!({})).await, last);
    e.done("POST", ANEW, json!({})).await;
    let broken = "/v1/orgs/acme/serviceAccounts/web/externalOrganizations/broken";
    e.done("PUT", broken, json!({})).await;
    refused(e.by_key("PUT", &over, json!({})).await, 400, full);
    e.done("DELETE", broken, json!({})).await;
    e.done("PUT", &over, json!({})).await;

    let (mut names, mut page) = (Vec::new(), format!("{ALL}?page_size=400"));
    loop {
        let read = e.done("GET", &page, json!({})).await;
        let items = read["items"].as_array().unwrap();
        names.extend(items.iter().map(|i| i["name"].as_str().unwrap().to_owned()));
        match read["next_page_token"].as_str() {
            Some(token) => page = format!("{ALL}?page_size=400&page_token={token}"),
            None => break,
        }
    }
    assert_eq!(names.len(), 1002);
    assert!(names.is_sorted());
    e.store.shutdown().await.unwrap();
}

/// A deleted account takes all with it, as many as there can be, and nothing of another account. One made
/// again under its name finds none, and is given another reference.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_account_takes_its_allowed_organizations_with_it() {
    // None, as many as fit beside it, one more, and all that there can be.
    for n in [0, 7, 8, MAX_ACCOUNTS_OUTBOUND - 2] {
        let (e, app) = Env::with_accounts().await;
        let web = uid_of(
            &e.done("GET", "/v1/orgs/acme/serviceAccounts/web", json!({}))
                .await,
        );
        e.moves(&org(), vec![put("web", web, "partner")]).await;
        e.new_key("app", "ci", 1).await;
        e.new_key("app", "next", 2).await;
        e.allow_many("app", app, n).await;
        let first = e.done("PUT", ONE, json!({})).await;
        assert_eq!(e.allowed("app").await, n + 1);
        let state = e.raw(ACME_STATE).await.revision;
        e.done("DELETE", APP, json!({})).await;
        // In the one write of the account when they fit, so that none of it is seen without the rest.
        let writes = e.raw(ACME_STATE).await.revision - state;
        assert_eq!(writes == 1, n < 8, "{n}: {writes}");
        assert_eq!((e.allowed("app").await, e.allowed("web").await), (0, 1));
        e.new_account("app").await;
        assert_eq!(e.done("GET", ALL, json!({})).await, json!({"items": []}));
        let again = e.done("PUT", ONE, json!({})).await;
        assert_ne!(reference(&again), reference(&first));
        e.store.shutdown().await.unwrap();
    }
}

/// So does one whose record cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_account_takes_its_allowed_organizations_with_it() {
    let (e, app) = Env::with_accounts().await;
    e.new_key("app", "ci", 1).await;
    e.allow_many("app", app, 20).await;
    e.put(APP_KEY, json!({"v": 9})).await;
    e.done("DELETE", APP, json!({})).await;
    assert_eq!(e.allowed("app").await, 0);
    e.store.shutdown().await.unwrap();
}

/// A deleted organization leaves nothing of what its accounts were allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_s_allowed_accounts_go_with_it() {
    let e = Env::new().await;
    let new = "/v1/platform/organizations?organization_id=partner";
    e.done("POST", new, json!({"spec": {}})).await;
    let accounts = "/v1/orgs/partner/serviceAccounts";
    let bot = format!("{accounts}?service_account_id=bot");
    e.done("POST", &bot, json!({"spec": {}})).await;
    let allowed = format!("{accounts}/bot/externalOrganizations/acme");
    e.done("PUT", &allowed, json!({})).await;
    let stored = at("iam/orgs/partner/outsideaccounts/bot/acme");
    assert!(e.store.get(&stored).await.unwrap().is_some());
    let delete = "/v1/platform/organizations/partner";
    e.done("DELETE", delete, json!({})).await;
    assert!(e.store.get(&stored).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

/// A delete that is refused takes nothing: with another etag, or while a deny rule names the account.
/// One that finds another account under the name stops there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_delete_leaves_what_an_account_is_allowed() {
    let (e, app) = Env::with_accounts().await;
    e.allow_many("app", app, 20).await;
    let web = "/v1/orgs/acme/serviceAccounts/web";
    let stale = with_etag(APP, &e.done("GET", web, json!({})).await["metadata"]);
    refused(e.by_key("DELETE", &stale, json!({})).await, 409, "");
    let owner = json!({"kind": "organization", "org": "acme"});
    let who = json!({"kind": "service_account", "owner": owner, "account": "app"});
    let rule = json!({"node": owner, "spec": {"principals": [who], "sets": ["changes"]}});
    let rules = "/v1/orgs/acme/denyRules";
    e.done("POST", &format!("{rules}?deny_rule_id=r"), rule.clone())
        .await;
    refused(
        e.by_key("DELETE", APP, json!({})).await,
        400,
        "deny rules name",
    );
    assert_eq!(e.allowed("app").await, 20);
    e.done("DELETE", &format!("{rules}/r"), json!({})).await;

    // The rule is made after it was looked for, before the first are deleted.
    let its = Prefix::new("iam", ["orgs", "acme", "outsideaccounts", "app"]).unwrap();
    let (reached, go) = e.store.pause_after_next_list(its);
    let meanwhile = async {
        reached.await.unwrap();
        e.done("POST", &format!("{rules}?deny_rule_id=r"), rule)
            .await;
        drop(go);
    };
    let deleted = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(Roles::default(), deleted, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("deny rules name"), "{v}");
    assert_eq!(e.allowed("app").await, 20);
    e.done("DELETE", &format!("{rules}/r"), json!({})).await;

    // Another account has the name before the first are deleted.
    let (reached, go) = e.store.pause_after_next_get(at(APP_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        let mut other: Value = serde_json::from_slice(&e.raw(APP_KEY).await.value).unwrap();
        other["uid"] = json!(Uuid::now_v7());
        e.put(APP_KEY, other).await;
        drop(go);
    };
    let deleted = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(Roles::default(), deleted, meanwhile).await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(e.allowed("app").await, 20);
    e.store.shutdown().await.unwrap();
}

/// What happens after the first of an account's are deleted: a key that it gets goes too. A caller who
/// loses the right does not delete the account, which stays with fewer, and who has it finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_s_delete_cut_short_is_finished() {
    let (e, app) = Env::with_accounts().await;
    e.allow_many("app", app, 35).await;
    let (written, go) = e.store.pause_after_next_put(at(ACME_STATE));
    let meanwhile = async {
        written.await.unwrap();
        assert_eq!(e.allowed("app").await, 20);
        e.new_key("app", "ci", 1).await;
        drop(go);
    };
    let deleted = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(Roles::default(), deleted, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.allowed("app").await, 0);
    let keys = Prefix::new("iam", ["orgs", "acme", "accountkeys"]).unwrap();
    assert_eq!(e.store.list(&keys, None, 10).await.unwrap().len(), 0);

    let app = uid_of(&e.new_account("app").await);
    e.allow_many("app", app, 35).await;
    let admin = e.grant(&org(), "admin", "ada").await;
    let (written, go) = e.store.pause_after_next_put(at(ACME_STATE));
    let meanwhile = async {
        written.await.unwrap();
        e.revoke(&org(), &admin).await;
        drop(go);
    };
    let deleted = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(e.user("ada"), deleted, meanwhile).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(uid_of(&e.done("GET", APP, json!({})).await), app);
    assert_eq!(e.allowed("app").await, 5);
    e.done("DELETE", APP, json!({})).await;
    assert_eq!(e.allowed("app").await, 0);
    e.store.shutdown().await.unwrap();
}

/// Other changes in the organization, more of them than a request is decided times, do not end the
/// delete of an account once it began.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_is_deleted_in_a_busy_organization() {
    let (e, app) = Env::with_accounts().await;
    e.allow_many("app", app, 15 * 15).await;
    let (written, mut go) = e.store.pause_after_next_put(at(ACME_STATE));
    let meanwhile = async {
        written.await.unwrap();
        for _ in 0..12 {
            // Between the read of the state key and the write, which is refused; the next is made.
            let (read, then) = e.store.pause_after_next_get(at(ACME_STATE));
            drop(go);
            read.await.unwrap();
            e.moves(&org(), Vec::new()).await;
            let (written, next) = e.store.pause_after_next_put(at(ACME_STATE));
            drop(then);
            written.await.unwrap();
            go = next;
        }
        assert_eq!(e.allowed("app").await, 2 * 15);
        drop(go);
    };
    let deleted = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(Roles::default(), deleted, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.allowed("app").await, 0);
    e.store.shutdown().await.unwrap();
}

/// Every write is on the state key that was read first, and moves it. So nothing is made for an account
/// that is deleted meanwhile, two at once do not pass the bound, and one that comes while the account is
/// being deleted goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowed_organization_is_written_on_what_was_read() {
    let (e, app) = Env::with_accounts().await;
    let state = async || e.raw(ACME_STATE).await.revision;
    let mut last = state().await;
    for (method, uri) in [("PUT", ONE), ("POST", ANEW), ("DELETE", ONE)] {
        e.done(method, uri, json!({})).await;
        let now = state().await;
        assert!(now > last, "{method}");
        last = now;
    }

    e.allow_many("app", app, MAX_ACCOUNTS_OUTBOUND - 1).await;
    let (reached, go) = e.store.pause_after_next_get(at(ONE_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("PUT", &format!("{ALL}/third"), json!({})).await;
        drop(go);
    };
    let asked = ("PUT", ONE, json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("1024 organizations"), "{v}");

    // Of the account that is deleted, one more is made while the others go.
    let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("DELETE", &format!("{ALL}/third"), json!({})).await;
        e.done("PUT", ONE, json!({})).await;
        drop(go);
    };
    let asked = ("DELETE", APP, json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.allowed("app").await, 0);

    // The account goes between the read of it and the write.
    e.new_account("app").await;
    let (reached, go) = e.store.pause_after_next_get(at(ONE_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("DELETE", APP, json!({})).await;
        drop(go);
    };
    let asked = ("PUT", ONE, json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 404, "{v}");
    assert_eq!(e.allowed("app").await, 0);

    e.new_account("app").await;
    let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
    let meanwhile = async {
        reached.await.unwrap();
        change_state(&e.st, &org(), e.acme, Meanwhile::DeleteBegan).await;
        drop(go);
    };
    let asked = ("PUT", ONE, json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert_eq!(e.allowed("app").await, 0);
    e.store.shutdown().await.unwrap();
}

/// Q754: while the organization is suspended no account is allowed anywhere, nor given a new reference, and
/// what was allowed can be taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowed_organization_is_taken_back_past_a_suspension_and_not_made() {
    for level in LEVELS {
        let (e, _) = Env::with_accounts().await;
        e.grant(&org(), "admin", "ada").await;
        e.done("PUT", ONE, json!({})).await;
        let suspension = e.suspension_to(&org(), level).await;
        for (method, uri) in [("PUT", ONE), ("POST", ANEW)] {
            refused(
                e.says(e.user("ada"), (method, uri, json!({}))).await,
                403,
                "is suspended by the platform's operator",
            );
        }
        let (status, v) = e.says(e.user("ada"), ("DELETE", ONE, json!({}))).await;
        assert_eq!(status, 200, "{level}: {v}");
        assert_eq!(e.allowed("app").await, 0);
        e.resume(&suspension).await;
        e.done("PUT", ONE, json!({})).await;
        e.store.shutdown().await.unwrap();
    }
}

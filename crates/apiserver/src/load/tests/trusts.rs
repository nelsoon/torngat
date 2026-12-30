//! The routes of the service accounts of other organizations that one trusts ([`crate::trusts`]).

use torngat_iam::{AccountRecord, StoredTrust};

use super::custom_routes::refused;
use super::suspension::LEVELS;
use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

const APP: &str = "/v1/orgs/acme/serviceAccounts/app";
/// That `app` of `acme` trusts `prog` of `partner`.
const TRUST: &str = "/v1/orgs/acme/serviceAccounts/app/trusts/partner/prog";
const APP_KEY: &str = "iam/orgs/acme/serviceaccounts/app";
/// What each says of the other, for the people of `partner` to come to `acme`.
const LETS_IN: &str = "/v1/orgs/acme/externalOrganizations/partner";
const LETS_OUT: &str = "/v1/orgs/partner/externalOrganizations/acme";
/// The vendor's: its accounts, `prog` among them, and where that one may act.
const THEIRS: &str = "/v1/orgs/partner/serviceAccounts";
const PROG: &str = "/v1/orgs/partner/serviceAccounts/prog";
const PROG_KEY: &str = "iam/orgs/partner/serviceaccounts/prog";
const ALLOWED: &str = "/v1/orgs/partner/serviceAccounts/prog/externalOrganizations/acme";
const ALLOWED_KEY: &str = "iam/orgs/partner/outsideaccounts/prog/acme";

fn partner() -> Scope {
    let org = Name::new("partner").unwrap();
    Scope::Organization { org }
}

fn both(inbound_access: bool, outbound_access: bool) -> Value {
    json!({"inbound_access": inbound_access, "outbound_access": outbound_access})
}

fn with(reference: &Value) -> Value {
    json!({ "external_id": reference })
}

fn trusts(account: &Value) -> Vec<Value> {
    let trusts = account["status"].get("trusts");
    trusts.map_or_else(Vec::new, |t| t.as_array().unwrap().clone())
}

impl Env {
    /// With the service account `app` in `acme`, and `partner`, whose people may come to `acme` and whose
    /// `prog` may act there; and the reference for that.
    async fn with_vendor() -> (Self, Value) {
        let e = Self::new().await;
        e.new_account("app").await;
        testing::write_project(&e.store, "partner", "site").await;
        e.done("PUT", LETS_IN, both(true, false)).await;
        e.done("PUT", LETS_OUT, both(false, true)).await;
        let reference = e.vendor("prog").await;
        (e, reference)
    }

    /// The reference of the account `name` that `partner` makes and allows into `acme`.
    async fn vendor(&self, name: &str) -> Value {
        let new = format!("{THEIRS}?service_account_id={name}");
        self.done("POST", &new, json!({})).await;
        let allow = format!("{THEIRS}/{name}/externalOrganizations/acme");
        self.done("PUT", &allow, json!({})).await["external_id"].clone()
    }

    pub(super) async fn json_at(&self, key: &str) -> Value {
        serde_json::from_slice(&self.value(key).await.unwrap()).unwrap()
    }

    async fn stored_app(&self) -> AccountRecord {
        let owner = AccountOwner::Organization {
            org: Name::new("acme").unwrap(),
        };
        AccountRecord::decode(&owner, "app", &self.value(APP_KEY).await.unwrap()).unwrap()
    }

    /// The one that `app` trusts.
    async fn stored_trust(&self) -> StoredTrust {
        let trusts = self.stored_app().await.trusts;
        assert_eq!(trusts.len(), 1, "{trusts:?}");
        trusts[0].clone()
    }
}

/// An administrator says which account of another organization the own one trusts, with the reference
/// that the other one has for it, and reads it with the account. Said again nothing changes; a new
/// reference there takes the place of the old one here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_trusts_one_of_another_organization() {
    let (e, reference) = Env::with_vendor().await;
    e.grant(&org(), "admin", "ada").await;
    let ada = async |method, uri, body| {
        let (status, v) = e.says(e.user("ada"), (method, uri, body)).await;
        assert_eq!(status, 200, "{method} {uri}: {v}");
        v
    };
    assert!(trusts(&ada("GET", APP, json!({})).await).is_empty());
    let made = ada("PUT", TRUST, with(&reference)).await;
    assert_eq!(made["organization"], "partner");
    assert_eq!(made["account"], "prog");
    assert_eq!(made["external_id"], reference);
    let read = ada("GET", APP, json!({})).await;
    assert_eq!(json!(trusts(&read)), json!([made]));

    // The uids are the server's to find, and are stored.
    let stored = e.stored_trust().await;
    assert_eq!(stored.organization_uid, uid(&e.store, &partner()).await);
    let theirs = e.done("GET", PROG, json!({})).await;
    assert_eq!(
        json!(stored.account_uid),
        theirs["metadata"]["uid"],
        "{theirs}"
    );

    let before = e.store.export().await.unwrap();
    assert_eq!(ada("PUT", TRUST, with(&reference)).await, made);
    assert_eq!(e.store.export().await.unwrap(), before);

    let anew = format!("{ALLOWED}:newExternalId");
    let anew = e.done("POST", &anew, json!({})).await["external_id"].clone();
    let old = e.says(e.user("ada"), ("PUT", TRUST, with(&reference)));
    refused(old.await, 400, "cannot be trusted");
    let changed = ada("PUT", TRUST, with(&anew)).await;
    assert_eq!(changed["external_id"], anew);
    // What else changes in the account leaves it.
    e.new_key("app", "ci", 1).await;
    ada("PATCH", APP, json!({"spec": {"disabled": true}})).await;
    assert_eq!(trusts(&ada("GET", APP, json!({})).await), [changed]);

    ada("DELETE", TRUST, json!({})).await;
    assert!(trusts(&ada("GET", APP, json!({})).await).is_empty());
    let again = e.says(e.user("ada"), ("DELETE", TRUST, json!({})));
    refused(again.await, 404, "orgs/partner/serviceAccounts/prog");
    e.store.shutdown().await.unwrap();
}

/// Whatever is missing on the other side or between the two, the answer is one text, and nothing is
/// stored: it does not tell what the other organization has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_refusal_of_a_trust_has_one_text() {
    let (e, reference) = Env::with_vendor().await;
    let other = e.vendor("other").await;
    let mut said = Vec::new();
    let mut ask = async |why: &str, uri: &str, reference: &Value| {
        let before = e.value(APP_KEY).await;
        let (status, v) = e.by_key("PUT", uri, with(reference)).await;
        assert_eq!(status, 400, "{why}: {v}");
        assert_eq!(e.value(APP_KEY).await, before, "{why}");
        said.push((why.to_owned(), v));
    };
    ask("a reference nobody has", TRUST, &json!("00".repeat(16))).await;
    ask("the one of another account", TRUST, &other).await;

    let entry = e.json_at(ALLOWED_KEY).await;
    let mut of_another = entry.clone();
    of_another["account_uid"] = json!(Uuid::from_u128(7));
    for (why, stored) in [
        ("allowed to an account before it", of_another),
        ("allowed, unreadable", json!({"v": 9})),
    ] {
        e.put(ALLOWED_KEY, stored).await;
        ask(why, TRUST, &reference).await;
    }
    e.delete(ALLOWED_KEY).await;
    ask("not allowed", TRUST, &reference).await;
    e.put(ALLOWED_KEY, entry).await;

    let account = e.json_at(PROG_KEY).await;
    e.put(PROG_KEY, json!({"v": 9})).await;
    ask("an unreadable account", TRUST, &reference).await;
    e.delete(PROG_KEY).await;
    ask("no such account", TRUST, &reference).await;
    e.put(PROG_KEY, account).await;

    for (why, uri, says, agreed) in [
        ("not let in", LETS_IN, both(false, true), both(true, false)),
        (
            "not let out",
            LETS_OUT,
            both(true, false),
            both(false, true),
        ),
    ] {
        e.done("PUT", uri, says).await;
        ask(why, TRUST, &reference).await;
        e.done("DELETE", uri, json!({})).await;
        ask(why, TRUST, &reference).await;
        e.done("PUT", uri, agreed).await;
    }
    // All of it is there again.
    e.done("PUT", TRUST, with(&reference)).await;
    e.done("DELETE", TRUST, json!({})).await;

    let was = uid(&e.store, &partner()).await;
    change_state(&e.st, &partner(), was, Meanwhile::DeleteBegan).await;
    ask("an organization that is ending", TRUST, &reference).await;
    let nowhere = TRUST.replace("partner", "nowhere");
    ask("no such organization", &nowhere, &reference).await;

    let (_, last) = said.last_mut().unwrap();
    *last = serde_json::from_str(&last.to_string().replace("nowhere", "partner")).unwrap();
    for (why, v) in &said {
        assert_eq!(*v, said[0].1, "{why}");
    }
    assert_eq!(said.len(), 13);
    e.store.shutdown().await.unwrap();
}

/// An account made again under the name at the other organization is another one: the trust stays with the
/// uid of the first until it is made anew, also when the reference is the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_is_of_one_account_and_not_of_its_name() {
    let (e, reference) = Env::with_vendor().await;
    e.done("PUT", TRUST, with(&reference)).await;
    let first = e.stored_app().await.trusts;
    let entry = e.json_at(ALLOWED_KEY).await;
    e.done("DELETE", PROG, json!({})).await;
    e.vendor("prog").await;
    refused(
        e.by_key("PUT", TRUST, with(&reference)).await,
        400,
        "cannot be trusted",
    );
    assert_eq!(e.stored_app().await.trusts, first);

    let now = e.done("GET", PROG, json!({})).await["metadata"]["uid"].clone();
    let mut same = entry;
    same["account_uid"] = now.clone();
    e.put(ALLOWED_KEY, same).await;
    e.done("PUT", TRUST, with(&reference)).await;
    let second = e.stored_trust().await;
    assert_eq!(json!(second.account_uid), now);
    assert_ne!(second.account_uid, first[0].account_uid);
    e.store.shutdown().await.unwrap();
}

/// `admin` on the organization alone, and no role of a project or at the other organization. Who may read
/// the account reads what it trusts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_organization_s_administrator_trusts_an_account() {
    let (e, reference) = Env::with_vendor().await;
    let made = e.done("PUT", TRUST, with(&reference)).await;
    let before = e.value(APP_KEY).await;
    for role in ["viewer", "editor", "auditor", "service-account-key-admin"] {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "of-web").await;
    e.grant(&partner(), "admin", "of-partner").await;
    for who in [
        "viewer",
        "editor",
        "auditor",
        "service-account-key-admin",
        "of-web",
        "of-partner",
        "nobody",
    ] {
        for (method, lacks) in [
            ("PUT", "iam.serviceAccounts.trust"),
            ("DELETE", "iam.serviceAccounts.deleteTrust"),
        ] {
            let answer = e.says(e.user(who), (method, TRUST, with(&reference))).await;
            refused(answer, 403, lacks);
        }
    }
    let (_, read) = e.says(e.user("auditor"), ("GET", APP, json!({}))).await;
    assert_eq!(trusts(&read), [made]);
    assert_eq!(e.value(APP_KEY).await, before);
    e.store.shutdown().await.unwrap();
}

/// An account trusts four, and no fifth: one of them is still changed, and one taken back makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_trusts_four_at_most() {
    let (e, reference) = Env::with_vendor().await;
    e.done("PUT", TRUST, with(&reference)).await;
    let of = |name: &str| TRUST.replace("prog", name);
    for name in ["p2", "p3", "p4"] {
        let reference = e.vendor(name).await;
        e.done("PUT", &of(name), with(&reference)).await;
    }
    let fifth = e.vendor("p5").await;
    refused(
        e.by_key("PUT", &of("p5"), with(&fifth)).await,
        400,
        "the most it can",
    );
    let anew = format!("{ALLOWED}:newExternalId");
    let anew = e.done("POST", &anew, json!({})).await["external_id"].clone();
    e.done("PUT", TRUST, with(&anew)).await;
    e.done("DELETE", &of("p2"), json!({})).await;
    e.done("PUT", &of("p5"), with(&fifth)).await;
    let read = trusts(&e.done("GET", APP, json!({})).await);
    let names: Vec<_> = read
        .iter()
        .map(|t| t["account"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["prog", "p3", "p4", "p5"]);
    e.store.shutdown().await.unwrap();
}

/// What is asked wrongly is refused before anything is read of the other organization, and with the
/// account's etag only the account that was seen is changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_is_asked_whole_and_of_the_account_as_read() {
    let (e, reference) = Env::with_vendor().await;
    let of = |org: &str, account: &str| format!("{APP}/trusts/{org}/{account}");
    let good = with(&reference);
    let mut more = good.clone();
    more["account_uid"] = json!(Uuid::from_u128(1));
    for (uri, body, why) in [
        (of("acme", "web"), &good, "not its own"),
        (of("system", "web"), &good, "platform's own organization"),
        (of("Partner", "prog"), &good, "other organization"),
        (of("partner", "Prog"), &good, "trusted service account"),
        (of("partner", "prog"), &json!({}), "not the JSON"),
        (of("partner", "prog"), &with(&json!("x")), "not the JSON"),
        (of("partner", "prog"), &more, "not the JSON"),
    ] {
        refused(e.by_key("PUT", &uri, body.clone()).await, 400, why);
    }
    let none = TRUST.replace("/app/", "/none/");
    for method in ["PUT", "DELETE"] {
        refused(e.by_key(method, &none, good.clone()).await, 404, "none");
    }

    let seen = e.done("GET", APP, json!({})).await["metadata"]["etag"].clone();
    e.new_key("app", "ci", 1).await;
    let mut old = good.clone();
    old["etag"] = seen.clone();
    let (status, v) = e.by_key("PUT", TRUST, old.clone()).await;
    assert_eq!(status, 409, "{v}");
    old["etag"] = e.done("GET", APP, json!({})).await["metadata"]["etag"].clone();
    e.done("PUT", TRUST, old).await;
    let stale = seen.as_str().unwrap().replace('"', "%22");
    let stale = format!("{TRUST}?etag={stale}");
    let (status, v) = e.by_key("DELETE", &stale, json!({})).await;
    assert_eq!(status, 409, "{v}");

    // Nothing is made of an account that cannot be read.
    e.put(APP_KEY, json!({"v": 9})).await;
    for method in ["PUT", "DELETE"] {
        let (status, v) = e.by_key(method, TRUST, good.clone()).await;
        assert_eq!(status, 503, "{v}");
    }
    assert_eq!(e.json_at(APP_KEY).await, json!({"v": 9}));
    e.store.shutdown().await.unwrap();
}

/// A trust is stored only on what it was checked against: what the other organization, or this one, takes
/// back after the check and before the write is not trusted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_is_written_on_what_was_checked() {
    let (e, reference) = Env::with_vendor().await;
    let asked = ("PUT", TRUST, with(&reference));
    for (uri, body) in [
        (ALLOWED, json!({})),
        (LETS_OUT, both(false, true)),
        (LETS_IN, both(true, false)),
    ] {
        let (reached, go) = e.store.pause_after_next_get(at(ALLOWED_KEY));
        let meanwhile = async {
            reached.await.unwrap();
            e.done("DELETE", uri, json!({})).await;
            drop(go);
        };
        let (status, v) = e
            .call_beside(Roles::default(), asked.clone(), meanwhile)
            .await;
        assert_eq!(status, 400, "{uri}: {v}");
        assert!(e.stored_app().await.trusts.is_empty(), "{uri}");
        e.done("PUT", uri, body).await;
        if uri == ALLOWED {
            // It has another reference now.
            let entry = e.json_at(ALLOWED_KEY).await;
            let mut same = entry;
            same["reference"] = reference.clone();
            e.put(ALLOWED_KEY, same).await;
        }
    }

    // One of the same name is another account than the one that was asked for.
    let (reached, go) = e.store.pause_after_next_get(at(ALLOWED_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("DELETE", APP, json!({})).await;
        e.new_account("app").await;
        drop(go);
    };
    let (status, v) = e
        .call_beside(Roles::default(), asked.clone(), meanwhile)
        .await;
    assert_eq!(status, 409, "{v}");
    assert!(e.stored_app().await.trusts.is_empty());

    // The caller's role is gone.
    let admin = e.grant(&org(), "admin", "ada").await;
    let (reached, go) = e.store.pause_after_next_get(at(ALLOWED_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        e.revoke(&org(), &admin).await;
        drop(go);
    };
    let (status, v) = e.call_beside(e.user("ada"), asked, meanwhile).await;
    assert_eq!(status, 403, "{v}");
    assert!(e.stored_app().await.trusts.is_empty());
    e.store.shutdown().await.unwrap();

    // The other organization makes a new reference, deletes its account, or is being deleted itself.
    for change in ["a new reference", "no account", "no organization"] {
        let (e, reference) = Env::with_vendor().await;
        let (reached, go) = e.store.pause_after_next_get(at(ALLOWED_KEY));
        let meanwhile = async {
            reached.await.unwrap();
            match change {
                "a new reference" => {
                    let anew = format!("{ALLOWED}:newExternalId");
                    e.done("POST", &anew, json!({})).await;
                }
                "no account" => {
                    e.done("DELETE", PROG, json!({})).await;
                }
                _ => {
                    let was = uid(&e.store, &partner()).await;
                    change_state(&e.st, &partner(), was, Meanwhile::DeleteBegan).await;
                }
            }
            drop(go);
        };
        let asked = ("PUT", TRUST, with(&reference));
        let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
        assert_eq!(status, 400, "{change}: {v}");
        assert!(e.stored_app().await.trusts.is_empty(), "{change}");
        e.store.shutdown().await.unwrap();
    }
}

/// Q754: while the organization is suspended an account comes to trust nobody, and what it trusts can be
/// taken back. The other organization's suspension is not looked at: nobody comes by this alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_is_taken_back_past_a_suspension_and_not_made() {
    for level in LEVELS {
        let (e, reference) = Env::with_vendor().await;
        e.grant(&org(), "admin", "ada").await;
        e.done("PUT", TRUST, with(&reference)).await;
        let suspension = e.suspension_to(&org(), level).await;
        let put = e.says(e.user("ada"), ("PUT", TRUST, with(&reference)));
        refused(put.await, 403, "is suspended by the platform's operator");
        let (status, v) = e.says(e.user("ada"), ("DELETE", TRUST, json!({}))).await;
        assert_eq!(status, 200, "{level}: {v}");
        assert!(e.stored_app().await.trusts.is_empty());
        e.resume(&suspension).await;
        e.done("PUT", TRUST, with(&reference)).await;
        e.store.shutdown().await.unwrap();
    }
}

/// The delete of an account ends what it trusts, and one made again under the name trusts nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_account_trusts_nobody() {
    let (e, reference) = Env::with_vendor().await;
    e.done("PUT", TRUST, with(&reference)).await;
    e.done("DELETE", APP, json!({})).await;
    assert_eq!(e.value(APP_KEY).await, None);
    let made = e.new_account("app").await;
    assert!(trusts(&made).is_empty());
    assert!(e.stored_app().await.trusts.is_empty());
    e.store.shutdown().await.unwrap();
}

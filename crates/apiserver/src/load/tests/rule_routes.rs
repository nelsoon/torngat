//! The routes of an organization's deny rules ([`crate::deny_rules`]), called as the users whom they
//! are for.

use std::collections::BTreeSet;

use torngat_api::deny::{
    MAX_DENY_EXCEPTIONS, MAX_DENY_PRINCIPALS, MAX_DENY_RULES_PER_ORGANIZATION,
};
use torngat_api::identity::MAX_PROVIDERS_PER_ORGANIZATION;

use super::custom_routes::sources;
use super::grants::{conditions, parsed};
use super::rules::{denied_by, rule_key};
use super::*;

const RULES: &str = "/v1/orgs/acme/denyRules";
const NETWORK_NEW: &str = "network.networks.create";

fn of(rule: &str) -> String {
    format!("{RULES}/{rule}")
}

fn new(rule: &str) -> String {
    format!("{RULES}?deny_rule_id={rule}")
}

/// A rule on `on` about `principals`, on what changes something.
fn body(on: &Scope, principals: Value) -> Value {
    json!({"node": node(on), "spec": {"principals": principals, "sets": ["changes"]}})
}

fn everyone(on: &Scope) -> Value {
    body(on, json!([{"kind": "all"}]))
}

fn group(provider: &str) -> Value {
    json!({"kind": "group", "provider": provider, "id": "ops"})
}

impl Env {
    /// The answer to `who`, which is to be `status`.
    pub(super) async fn gets(
        &self,
        who: As,
        (method, uri, body): (&str, &str, Value),
        status: u16,
    ) -> Value {
        let (got, v) = self.asked(who, method, uri, body).await;
        assert_eq!(got, status, "{method} {uri}: {v}");
        v
    }

    /// The same of the administrator's key.
    pub(super) async fn key_gets(
        &self,
        (method, uri, body): (&str, &str, Value),
        status: u16,
    ) -> Value {
        let (got, _, said) = self.call(Roles::default(), method, uri, body).await;
        assert_eq!(got, status, "{method} {uri}: {said}");
        parsed(&said)
    }

    async fn stored_rules(&self) -> usize {
        let prefix = given_on(&org(), "denyrules").unwrap();
        self.store.list(&prefix, None, 1000).await.unwrap().len()
    }
}

pub(super) fn get(uri: &str) -> (&str, &str, Value) {
    ("GET", uri, json!({}))
}

pub(super) fn why(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

/// An administrator of the organization makes a rule, on it or on a project of it, and it holds from
/// then on, until it is deleted. The server says whom it names, what it is on, and who made it. An
/// auditor reads the rules; nobody else does, nor makes or deletes one, and a project's
/// administrator neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_made_read_and_deleted() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&org(), "auditor", "ann").await;
    e.grant(&org(), "editor", "eddy").await;
    e.grant(&web(), "admin", "pat").await;
    let mut asked = body(&web(), json!([{"kind": "users"}, group("idp")]));
    asked["spec"]["except"] = json!([{"kind": "user", "provider": "idp", "id": "eddy"}]);
    let made = ("POST", &new("suspension")[..], asked);
    let made = e.gets(e.user("ada"), made, 200).await;
    let (meta, spec) = (&made["metadata"], &made["spec"]);
    assert_eq!(meta["name"], "suspension");
    assert_eq!(meta["node"], json!(node(&web())));
    assert_eq!(meta["node_uid"], json!(uid(&e.store, &web()).await));
    // The test signs every change with an administrator's key, which is not named.
    assert_eq!(meta["created_by"], "platform");
    assert_eq!(spec["principals"][1]["provider_uid"], json!(IDP));
    assert_eq!(spec["except"][0]["provider_uid"], json!(IDP));
    assert_eq!(made["status"], json!({"state": "active"}));

    let post = ("POST", NEW_NETWORK, network());
    let v = e.gets(e.user("pat"), post.clone(), 403).await;
    let details = denied_by(NETWORK_NEW, "orgs/acme/projects/web", &["suspension"]);
    assert_eq!(v["error"]["details"], details);
    e.gets(e.user("eddy"), post.clone(), 200).await;

    let one = of("suspension");
    for who in ["ada", "ann"] {
        assert_eq!(e.gets(e.user(who), get(&one), 200).await, made);
        let all = e.gets(e.user(who), get(RULES), 200).await;
        assert_eq!(all, json!({"items": [made]}));
    }
    for who in ["eddy", "pat", "nobody"] {
        for uri in [&one[..], RULES] {
            e.gets(e.user(who), get(uri), 403).await;
        }
    }
    for who in ["ann", "eddy", "pat", "nobody"] {
        let asked = ("POST", &new("x")[..], everyone(&web()));
        e.gets(e.user(who), asked, 403).await;
        e.gets(e.user(who), ("DELETE", &one, json!({})), 403).await;
    }
    let stale = crate::revision::etag(testing::cluster(), 1).0;
    let stale = format!("{one}?etag={}", stale.replace('"', "%22"));
    e.gets(e.user("ada"), ("DELETE", &stale, json!({})), 409)
        .await;
    e.gets(e.user("ada"), ("DELETE", &one, json!({})), 200)
        .await;
    for asked in [("DELETE", &one[..], json!({})), get(&one)] {
        e.gets(e.user("ada"), asked, 404).await;
    }
    let v = e.gets(e.user("pat"), post, 409).await;
    assert!(why(&v).contains("n1"), "there already: {v}");
    e.store.shutdown().await.unwrap();
}

/// Every answer that has a deny rule has its condition, also when its title was left blank as one that
/// no request could have. One without is as it was, and one that is damaged is not shown as a rule
/// without a condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_is_in_every_answer_about_its_deny_rule() {
    let e = Env::new().await;
    let (titled, whole) = conditions("In production");
    let mut bad_title = titled.clone();
    bad_title["title"] = json!("a\u{202E}b");
    let mut damaged = titled.clone();
    damaged["formula"]["env"] = json!("condition/2");
    let plain = json!({
        "principals": [{"kind": "users"}], "except": [], "permissions": [], "sets": ["changes"],
    });
    let with = |condition: Value| {
        let mut spec = plain.clone();
        spec["condition"] = condition;
        spec
    };
    let mut all = Vec::new();
    for (name, on, stored, spec) in [
        ("a", org(), Some(titled.clone()), with(whole.clone())),
        ("b", web(), Some(titled), with(whole)),
        ("c", org(), Some(bad_title), with(conditions("").1)),
        ("d", org(), None, plain.clone()),
        ("e", org(), Some(damaged), Value::Null),
    ] {
        let mut rule = e.rule_on(&on, name).await;
        if let Some(condition) = stored {
            rule["condition"] = condition;
        }
        e.put_rule(name, rule.to_string().into_bytes()).await;
        let one = e.key_gets(get(&of(name)), 200).await;
        assert_eq!(one["spec"], spec, "{name}");
        let state = if spec.is_null() {
            "unreadable"
        } else {
            "active"
        };
        assert_eq!(one["status"], json!({"state": state}), "{name}");
        all.push(one);
    }
    assert_eq!(e.key_gets(get(RULES), 200).await, json!({"items": all}));
    e.store.shutdown().await.unwrap();
}

/// On a side without the formula program, as the operators' is (owner's decision Q808 a), a request with
/// a condition, of any form and `null` too, is refused, and no rule is made without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_not_made_with_a_condition() {
    let e = Env::new().await;
    let (stored, shown) = conditions("");
    let new_one = json!({"title": "", "formula": "true"});
    for condition in [new_one, stored, shown, Value::Null] {
        for at in ["", "/spec"] {
            let mut asked = everyone(&org());
            asked.pointer_mut(at).unwrap()["condition"] = condition.clone();
            e.key_gets(("POST", &new("x"), asked), 400).await;
        }
    }
    assert_eq!(e.stored_rules().await, 0);
    // It is the field alone that is refused.
    e.key_gets(("POST", &new("x"), everyone(&org())), 200).await;
    e.store.shutdown().await.unwrap();
}

/// What a rule cannot say, or who is not there to be named, is refused, whoever asks, and nothing is
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_made_only_of_what_there_is() {
    let e = Env::new().await;
    e.disabled_provider().await;
    let with = |at: &str, to: Value| {
        let mut v = body(&org(), json!([group("idp")]));
        v.pointer_mut(at).unwrap().clone_from(&to);
        v
    };
    let named = |names: Value| {
        let mut v = everyone(&org());
        v["spec"]["permissions"] = names;
        v
    };
    let mut given_uid = group("idp");
    given_uid["provider_uid"] = json!(IDP);
    let project =
        |org: &str, project: &str| json!({"kind": "project", "org": org, "project": project});
    for (asked, status, says) in [
        (
            named(json!([NETWORK_NEW, "a.b.c"])),
            400,
            "permissions[1]: there is no such",
        ),
        (
            named(json!(["iam.denyRules.delete"])),
            400,
            "permissions[0]: no deny rule can",
        ),
        (
            named(json!(["platform.nodes.get"])),
            400,
            "permissions[0]: no deny rule can",
        ),
        (
            with("/spec/principals/0", group("none")),
            400,
            "no identity provider none",
        ),
        (
            with("/spec/principals/0", group("off")),
            400,
            "provider off is disabled",
        ),
        (
            with("/spec/principals/0", given_uid),
            400,
            "set by the server",
        ),
        (
            with("/spec/principals/0", account("bot")),
            400,
            "no service account orgs/acme/",
        ),
        (with("/spec/principals", json!([])), 400, "principals"),
        (
            with("/node", project("umbrella", "web")),
            400,
            "not in this organization",
        ),
        (
            with("/node", project("acme", "none")),
            404,
            "orgs/acme/projects/none",
        ),
        (
            with("/node", json!({"kind": "platform"})),
            400,
            "organization or a project",
        ),
    ] {
        let v = e.key_gets(("POST", &new("x"), asked), status).await;
        assert!(why(&v).contains(says), "{says}: {v}");
    }
    e.key_gets(("POST", &new("No"), everyone(&org())), 400)
        .await;
    assert_eq!(e.stored_rules().await, 0);
    e.key_gets(("POST", &new("x"), everyone(&org())), 200).await;
    let v = e.key_gets(("POST", &new("x"), everyone(&web())), 409).await;
    assert_eq!(v["error"]["status"], "ALREADY_EXISTS");
    e.store.shutdown().await.unwrap();
}

/// I12: whatever is stored of its rules, their number too, the organization's administrator lists
/// them, reads them and deletes them by name, with every other request refused; and so does the
/// administrator's key. Then all goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_repairs_the_rules_whatever_is_stored() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let mut other_uid = e.rule_on(&org(), "bad").await;
    other_uid["node_uid"] = json!(Uuid::now_v7());
    let mut denies_repair = e.rule_on(&org(), "bad").await;
    denies_repair["spec"]["permissions"] = json!(["iam.denyRules.delete"]);
    for name in ["bad", "not_a_name"] {
        for value in [json!("x"), other_uid.clone(), denies_repair.clone()] {
            for by_key in [false, true] {
                e.put_rule(name, value.to_string().into_bytes()).await;
                e.gets(e.user("ada"), get(NETWORKS), 503).await;
                let says = async |asked, status| {
                    if by_key {
                        e.key_gets(asked, status).await
                    } else {
                        e.gets(e.user("ada"), asked, status).await
                    }
                };
                let uri = of(name);
                let one = says(get(&uri), 200).await;
                assert_eq!(one["metadata"]["name"], name);
                assert_eq!(one["status"], json!({"state": "unreadable"}), "{value}");
                assert!(one.get("spec").is_none() && one["metadata"].get("node").is_none());
                assert_eq!(says(get(RULES), 200).await, json!({"items": [one]}));
                says(("DELETE", &uri, json!({})), 200).await;
                e.gets(e.user("ada"), get(NETWORKS), 200).await;
            }
        }
    }
    // More than one read of the gate takes: page by page.
    for i in 0..=MAX_SET_ROWS {
        e.put(&rule_key(&format!("r{i:03}")), json!({})).await;
    }
    e.gets(e.user("ada"), get(NETWORKS), 503).await;
    while e.stored_rules().await > 0 {
        let page = e.gets(e.user("ada"), get(RULES), 200).await;
        let first = page["items"].as_array().unwrap().iter().take(20);
        let gone = first.map(|rule| {
            let one = of(rule["metadata"]["name"].as_str().unwrap());
            let e = &e;
            async move {
                e.gets(e.user("ada"), ("DELETE", &one, json!({})), 200)
                    .await
            }
        });
        for gone in gone {
            gone.await;
        }
    }
    e.gets(e.user("ada"), get(NETWORKS), 200).await;
    e.store.shutdown().await.unwrap();
}

/// I13: a rule that takes every change from everyone takes the making of rules too, and not its own
/// delete: whoever made it takes it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_suspension_is_removable_by_its_author() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let make = |name: &str| {
        let uri = new(name);
        let e = &e;
        async move {
            let asked = e.asked(e.user("ada"), "POST", &uri, everyone(&org()));
            asked.await
        }
    };
    assert_eq!(make("suspension").await.0, StatusCode::OK);
    let (status, v) = make("second").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let details = denied_by("iam.denyRules.create", "orgs/acme", &["suspension"]);
    assert_eq!(v["error"]["details"], details);
    e.gets(e.user("ada"), ("DELETE", &of("suspension"), json!({})), 200)
        .await;
    assert_eq!(make("second").await.0, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// An organization's rules neither stop the operator's suspension and resume, by the administrator's key or
/// by a person with a role on the platform, nor hide a suspension from who may read it, also when they
/// cannot be read. Of the organization itself they refuse what they did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_neither_stops_nor_hides_a_suspension() {
    const ALL: &str = "/v1/platform/suspensions";
    const THEIRS: &str = "/v1/orgs/acme/suspensions";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let mut hides = everyone(&org());
    hides["spec"]["permissions"] = json!(["tenancy.suspensions.list"]);
    let refused = e
        .gets(e.user("ada"), ("POST", &new("hides"), hides), 400)
        .await;
    assert!(why(&refused).contains("no deny rule can take"), "{refused}");
    let mut all = everyone(&org());
    all["spec"]["permissions"] = json!(["network.networks.list"]);
    e.gets(e.user("ada"), ("POST", &new("all"), all), 200).await;
    for (unreadable, status) in [(false, 403), (true, 503)] {
        if unreadable {
            e.put_rule("bad", b"x".to_vec()).await;
        }
        e.gets(e.user("ada"), get(NETWORKS), status).await;
        for by_key in [false, true] {
            let operator = async |asked| {
                if by_key {
                    e.key_gets(asked, 200).await
                } else {
                    e.gets(As::operator("olga"), asked, 200).await
                }
            };
            let suspension = json!({
                "organization": "acme", "project": "web", "level": "stopped", "reason": "unpaid",
            });
            let made = operator(("POST", ALL, suspension)).await;
            let read = e.gets(e.user("ada"), get(THEIRS), 200).await;
            assert_eq!(read["items"][0]["reason"], "unpaid", "{read}");
            let resume = format!("{ALL}/{}:resume", made["uid"].as_str().unwrap());
            operator(("POST", &resume, json!({"reason": "paid"}))).await;
            let read = e.gets(e.user("ada"), get(THEIRS), 200).await;
            assert_eq!(read["items"], json!([]));
        }
    }
    e.store.shutdown().await.unwrap();
}

/// There are never more rules than an organization can have, one that cannot be read counted: of two
/// that would be the last, made at once, one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deny_rule_count_is_exact() {
    let e = Env::new().await;
    e.put_rule("damaged", b"x".to_vec()).await;
    for i in 2..MAX_DENY_RULES_PER_ORGANIZATION {
        e.rule(&web(), &format!("r{i}")).await;
    }
    let make = |name: &str| {
        let uri = new(name);
        let e = &e;
        async move {
            let made = e.call(Roles::default(), "POST", &uri, everyone(&org()));
            made.await.0
        }
    };
    let (a, b) = tokio::join!(make("a"), make("b"));
    let mut both = [a, b];
    both.sort();
    assert_eq!(both, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    assert_eq!(e.stored_rules().await, MAX_DENY_RULES_PER_ORGANIZATION);
    let v = e.key_gets(("POST", &new("c"), everyone(&org())), 400).await;
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    e.key_gets(("DELETE", &of("damaged"), json!({})), 200).await;
    assert_eq!(make("c").await, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// The write of a rule that names as many providers as one can, on a project, has no more conditions
/// than the store takes, for a user, whose request has the most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_deny_rule_is_made() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let mut names = vec!["idp".to_owned()];
    for i in 1..MAX_PROVIDERS_PER_ORGANIZATION.min(8) {
        let name = format!("p{i}");
        let mut p = provider(&org(), Uuid::from_u128(100 + i as u128));
        p["metadata"]["name"] = json!(name);
        e.put(&format!("iam/orgs/acme/providers/{name}"), p).await;
        names.push(name);
    }
    let all: Vec<_> = names.iter().map(|n| group(n)).collect();
    let (about, except) = all.split_at(all.len().min(4));
    let mut asked = body(&web(), json!(about));
    asked["spec"]["except"] = json!(except);
    e.gets(e.user("ada"), ("POST", &new("wide"), asked), 200)
        .await;
    // Of eight accounts: each is a condition, and none is the provider that ada signed in with.
    let mut accounts = Vec::new();
    for i in 0..MAX_DENY_PRINCIPALS + MAX_DENY_EXCEPTIONS {
        let name = format!("a{i}");
        let make = format!("/v1/orgs/acme/serviceAccounts?service_account_id={name}");
        e.key_gets(("POST", &make, json!({})), 200).await;
        accounts.push(account(&name));
    }
    let (about, except) = accounts.split_at(MAX_DENY_PRINCIPALS);
    let mut asked = body(&web(), json!(about));
    asked["spec"]["except"] = json!(except);
    e.gets(e.user("ada"), ("POST", &new("accounts"), asked), 200)
        .await;
    e.store.shutdown().await.unwrap();
}

/// A provider of which a rule names a user or a group is not deleted: they would come back through
/// another one as somebody else. One that only an exception names is, and the exception then lets
/// nobody through. A rule that cannot be read could name it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_that_a_deny_rule_names_is_not_deleted() {
    let e = Env::new().await;
    let mut asked = everyone(&org());
    asked["spec"]["except"] = json!([group("idp")]);
    e.key_gets(("POST", &new("lets-through"), asked), 200).await;
    let asked = body(&web(), json!([group("idp")]));
    e.key_gets(("POST", &new("about"), asked.clone()), 200)
        .await;
    let mut off = provider(&org(), IDP);
    off["spec"]["disabled"] = json!(true);
    e.put(IDP_KEY, off).await;
    let delete = ("DELETE", "/v1/orgs/acme/identityProviders/idp", json!({}));
    let v = e.key_gets(delete.clone(), 400).await;
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert!(why(&v).ends_with(": orgs/acme/denyRules/about"), "{v}");
    // No other rule comes to name it: a delete that has searched is not overtaken.
    e.key_gets(("POST", &new("late"), asked), 400).await;
    e.key_gets(("DELETE", &of("about"), json!({})), 200).await;
    e.put_rule("damaged", b"x".to_vec()).await;
    let v = e.key_gets(delete.clone(), 400).await;
    assert!(why(&v).contains("denyRules/damaged cannot be read"), "{v}");
    e.key_gets(("DELETE", &of("damaged"), json!({})), 200).await;
    e.key_gets(delete, 200).await;
    assert_eq!(e.stored_rules().await, 1);
    e.store.shutdown().await.unwrap();
}

/// A rule about a user or a group of another organization's provider is not about the organization's own
/// of that name. It is stored here as a request for one stores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_about_another_organization_s_provider_does_not_keep_one_of_that_name() {
    let e = Env::new().await;
    let mut rule = e.rule_on(&org(), "guests").await;
    let of_theirs = |kind| {
        json!({
            "kind": kind, "provider": "idp", "provider_uid": Uuid::from_u128(9), "id": "ops",
            "organization": "partner", "organization_uid": Uuid::from_u128(8),
        })
    };
    rule["spec"]["principals"] = json!([of_theirs("user"), of_theirs("group")]);
    e.put_rule("guests", rule.to_string().into_bytes()).await;
    let shown = e.key_gets(get(&of("guests")), 200).await;
    assert_eq!(shown["status"]["state"], "active", "{shown}");
    let mut off = provider(&org(), IDP);
    off["spec"]["disabled"] = json!(true);
    e.put(IDP_KEY, off).await;
    let delete = "/v1/orgs/acme/identityProviders/idp";
    // The same rule about the organization's own holds it back.
    let mut own = rule.clone();
    own["name"] = json!("own");
    for who in own["spec"]["principals"].as_array_mut().unwrap() {
        let who = who.as_object_mut().unwrap();
        who.remove("organization");
        who.remove("organization_uid");
    }
    e.put_rule("own", own.to_string().into_bytes()).await;
    let v = e.key_gets(("DELETE", delete, json!({})), 400).await;
    assert!(why(&v).ends_with("first: orgs/acme/denyRules/own"), "{v}");
    e.no_rule("own").await;
    e.key_gets(("DELETE", delete, json!({})), 200).await;
    e.store.shutdown().await.unwrap();
}

/// A provider whose record is damaged keeps every user of the organization out. The administrator's
/// key deletes it, but the rule about its people first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_provider_that_a_deny_rule_names_is_deleted_after_the_rule() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let asked = body(&org(), json!([group("idp")]));
    e.key_gets(("POST", &new("about"), asked), 200).await;
    e.put(IDP_KEY, json!({})).await;
    let by_ada = e.asked(e.user("ada"), "GET", RULES, json!({})).await;
    assert_ne!(by_ada.0, StatusCode::OK, "{}", by_ada.1);

    let record = "/v1/orgs/acme/identityProviders/idp";
    let v = e.key_gets(("DELETE", record, json!({})), 400).await;
    let etag = why(&v).rsplit(' ').next().unwrap().replace('"', "%22");
    let delete = format!("{record}?etag={etag}");
    let v = e.key_gets(("DELETE", &delete, json!({})), 400).await;
    assert!(why(&v).ends_with(": orgs/acme/denyRules/about"), "{v}");
    e.key_gets(("DELETE", &of("about"), json!({})), 200).await;
    e.key_gets(("DELETE", &delete, json!({})), 200).await;
    e.store.shutdown().await.unwrap();
}

/// A stated limit: the emergency stop of a provider is a change of it, so a rule that denies those
/// holds back an administrator of the organization, and so does a damaged rule. They delete the rule
/// first; the administrator's key needs not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_holds_back_the_stop_of_a_provider() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let stop = "/v1/orgs/acme/identityProviders/idp:disable";
    let stop = ("POST", stop, json!({}));

    e.key_gets(("POST", &new("suspension"), everyone(&org())), 200)
        .await;
    let v = e.gets(e.user("ada"), stop.clone(), 403).await;
    let denied = denied_by("iam.identityProviders.update", "orgs/acme", &["suspension"]);
    assert_eq!(v["error"]["details"], denied);
    e.put_rule("suspension", b"x".to_vec()).await;
    e.gets(e.user("ada"), stop.clone(), 503).await;
    e.key_gets(stop.clone(), 200).await;

    // Enabled again; without the rule the organization's own administrator stops it.
    e.put(IDP_KEY, provider(&org(), IDP)).await;
    e.gets(e.user("ada"), ("DELETE", &of("suspension"), json!({})), 200)
        .await;
    e.gets(e.user("ada"), stop, 200).await;
    e.store.shutdown().await.unwrap();
}

/// What a rule was given the uid of can go before the rule is written: another project then has the
/// name, and the rule is on that one; or the provider is disabled, to be deleted, and no rule is
/// made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_made_on_what_is_there_when_it_is_written() {
    let e = Env::new().await;
    let new = new("suspension");
    let was = uid(&e.store, &web()).await;
    let state = state_key(&web()).unwrap();
    let (reached, go) = e.store.pause_after_next_get(state);
    let replaced = async {
        reached.await.unwrap();
        let gone = format!("/v1/orgs/acme/projects/web?uid={was}");
        e.key_gets(("DELETE", &gone, json!({})), 200).await;
        let again = "/v1/orgs/acme/projects?project_id=web";
        e.key_gets(("POST", again, json!({"spec": {}})), 200).await;
        drop(go);
    };
    let asked = ("POST", &new[..], everyone(&web()));
    let (status, said) = e.call_beside(Roles::default(), asked, replaced).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    let is = uid(&e.store, &web()).await;
    assert_ne!(is, was);
    assert_eq!(parsed(&said)["metadata"]["node_uid"], json!(is));
    e.key_gets(("DELETE", &of("suspension"), json!({})), 200)
        .await;

    let (reached, go) = e.store.pause_after_next_get(at(IDP_KEY));
    let disabled = async {
        reached.await.unwrap();
        let mut off = provider(&org(), IDP);
        off["spec"]["disabled"] = json!(true);
        e.put(IDP_KEY, off).await;
        drop(go);
    };
    let asked = ("POST", &new[..], body(&org(), json!([group("idp")])));
    let (status, said) = e.call_beside(Roles::default(), asked, disabled).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    assert!(said.contains("idp is disabled"), "{said}");
    assert_eq!(e.stored_rules().await, 0);
    e.store.shutdown().await.unwrap();
}

/// The organization's account `name`, as a rule names it.
fn account(name: &str) -> Value {
    let owner = json!({"kind": "organization", "org": "acme"});
    json!({"kind": "service_account", "owner": owner, "account": name})
}

const BOT: &str = "/v1/orgs/acme/serviceAccounts/bot";
const BOT_KEY: &str = "iam/orgs/acme/serviceaccounts/bot";

impl Env {
    /// Makes the account `bot`: its uid.
    async fn bot(&self) -> Value {
        let make = "/v1/orgs/acme/serviceAccounts?service_account_id=bot";
        let made = self.key_gets(("POST", make, json!({})), 200).await;
        made["metadata"]["uid"].clone()
    }
}

/// #558: a rule names an account of the organization, as whom it is about and as whom it lets through,
/// on the organization and on a project of it. The server sets its uid. One that is disabled can be
/// named; one that is not there, of a project or whose record cannot be read cannot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_names_an_account_with_its_uid() {
    let e = Env::new().await;
    let bot = e.bot().await;
    let off = json!({"spec": {"disabled": true}});
    e.key_gets(("PATCH", BOT, off), 200).await;
    let mut named = account("bot");
    named["account_uid"] = bot;
    for (rule, on) in [("above", org()), ("below", web())] {
        let mut asked = body(&on, json!([account("bot")]));
        asked["spec"]["except"] = json!([account("bot")]);
        let made = e.key_gets(("POST", &new(rule), asked), 200).await;
        assert_eq!(made["spec"]["principals"], json!([named]));
        assert_eq!(made["spec"]["except"], json!([named]));
        assert_eq!(e.key_gets(get(&of(rule)), 200).await, made);
    }
    let mut of_web = account("bot");
    of_web["owner"] = json!({"kind": "project", "org": "acme", "project": "web"});
    e.put("iam/orgs/acme/serviceaccounts/damaged", json!({"v": 2}))
        .await;
    for (who, says) in [
        (
            account("none"),
            "there is no service account orgs/acme/serviceAccounts/none",
        ),
        (
            of_web,
            "there is no service account orgs/acme/projects/web/",
        ),
        (
            account("damaged"),
            "/damaged has a record that cannot be read",
        ),
        (named, "set by the server"),
    ] {
        for list in ["principals", "except"] {
            let mut asked = everyone(&org());
            asked["spec"][list] = json!([who]);
            let v = e.key_gets(("POST", &new("x"), asked), 400).await;
            assert!(why(&v).contains(says), "{list}: {v}");
        }
    }
    assert_eq!(e.stored_rules().await, 2);
    e.store.shutdown().await.unwrap();
}

/// An account that a rule is about is not deleted, a damaged one neither: made again under its name, it
/// would be another, which the rule does not hold. One that only an exception names is, and the
/// exception then lets nobody through. A rule that cannot be read could name it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_that_a_deny_rule_names_is_not_deleted() {
    let e = Env::new().await;
    for damaged in [false, true] {
        e.bot().await;
        let about = body(&web(), json!([account("bot")]));
        e.key_gets(("POST", &new("about"), about), 200).await;
        let mut lets = everyone(&org());
        lets["spec"]["except"] = json!([account("bot")]);
        let lets_through = format!("lets-through-{damaged}");
        e.key_gets(("POST", &new(&lets_through), lets), 200).await;
        if damaged {
            e.put(BOT_KEY, json!({"v": 2})).await;
        }
        let delete = ("DELETE", BOT, json!({}));
        let v = e.key_gets(delete.clone(), 400).await;
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        assert!(why(&v).ends_with(": orgs/acme/denyRules/about"), "{v}");
        e.key_gets(("DELETE", &of("about"), json!({})), 200).await;
        e.put_rule("damaged", b"x".to_vec()).await;
        let v = e.key_gets(delete.clone(), 400).await;
        assert!(why(&v).contains("denyRules/damaged cannot be read"), "{v}");
        e.key_gets(("DELETE", &of("damaged"), json!({})), 200).await;
        e.key_gets(delete, 200).await;
    }
    assert_eq!(e.stored_rules().await, 2);
    e.store.shutdown().await.unwrap();
}

/// A rule made while the account's delete is under way, after it looked at the rules: the delete is
/// decided again, and refused by a rule that is about the account, not by one that lets it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_made_during_the_delete_of_its_account_holds_it_back() {
    for (list, status) in [
        ("principals", StatusCode::BAD_REQUEST),
        ("except", StatusCode::OK),
    ] {
        let e = Env::new().await;
        e.bot().await;
        // Read after the rules.
        let count = at("iam/orgs/acme/accountkeycount");
        let (reached, go) = e.store.pause_after_next_get(count);
        let make = async {
            reached.await.unwrap();
            let mut asked = everyone(&org());
            asked["spec"][list] = json!([account("bot")]);
            e.key_gets(("POST", &new("late"), asked), 200).await;
            drop(go);
        };
        let delete = ("DELETE", BOT, json!({}));
        let (found, said) = e.call_beside(Roles::default(), delete, make).await;
        assert_eq!(found, status, "{list}: {said}");
        let there = e.store.get(&at(BOT_KEY)).await.unwrap().is_some();
        assert_eq!(there, list == "principals");
        assert_eq!(e.stored_rules().await, 1);
        e.store.shutdown().await.unwrap();
    }
}

/// The account deleted while a rule that names it is made, after its record was read: no rule is made
/// of its uid. Made again meanwhile, the rule is about the one there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_names_no_account_deleted_meanwhile() {
    for list in ["principals", "except"] {
        for again in [false, true] {
            let what = format!("{list}, made again: {again}");
            let e = Env::new().await;
            let was = e.bot().await;
            let (reached, go) = e.store.pause_after_next_get(at(BOT_KEY));
            let mut is = Value::Null;
            let replaced = async {
                reached.await.unwrap();
                e.key_gets(("DELETE", BOT, json!({})), 200).await;
                if again {
                    is = e.bot().await;
                }
                drop(go);
            };
            let mut asked = everyone(&org());
            asked["spec"][list] = json!([account("bot")]);
            let new = new("late");
            let asked = ("POST", &new[..], asked);
            let (status, said) = e.call_beside(Roles::default(), asked, replaced).await;
            if again {
                assert_eq!(status, StatusCode::OK, "{what}: {said}");
                assert_ne!(is, was);
                assert_eq!(parsed(&said)["spec"][list][0]["account_uid"], is, "{what}");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {said}");
                assert!(said.contains("there is no service account"), "{said}");
                assert_eq!(e.stored_rules().await, 0, "{what}");
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// A rule on a project stays when the project goes, says so, and holds nothing in another one of the
/// name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_does_not_pass_to_the_next_project_of_the_name() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.key_gets(("POST", &new("suspension"), everyone(&web())), 200)
        .await;
    let web_uid = uid(&e.store, &web()).await;
    let gone = format!("/v1/orgs/acme/projects/web?uid={web_uid}");
    e.key_gets(("DELETE", &gone, json!({})), 200).await;
    let state = async || {
        let asked = ("GET", &of("suspension")[..], json!({}));
        e.key_gets(asked, 200).await["status"]["state"].clone()
    };
    assert_eq!(state().await, "node_gone");
    let again = "/v1/orgs/acme/projects?project_id=web";
    e.key_gets(("POST", again, json!({"spec": {}})), 200).await;
    assert_eq!(state().await, "node_gone");
    e.gets(e.user("ada"), ("POST", NEW_NETWORK, network()), 200)
        .await;
    e.store.shutdown().await.unwrap();
}

/// E1: every write of a rule puts the organization's state key again, as it is, which is how a write
/// that was decided before it is decided again: seen in the store, by such a write, and in the
/// source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_rule_write_rewrites_the_state_key() {
    let e = Env::new().await;
    e.grant(&web(), "editor", "eddy").await;
    let mut before = e.state(&org()).await;
    for asked in [
        ("POST", &new("suspension")[..], everyone(&org())),
        ("DELETE", &of("suspension"), json!({})),
    ] {
        e.key_gets(asked, 200).await;
        let now = e.state(&org()).await;
        assert_eq!(now.value, before.value);
        assert!(now.revision > before.revision);
        before = now;
    }
    e.key_gets(("POST", NEW_NETWORK, network()), 200).await;
    let one = "network/orgs/acme/projects/web/networks/n1";
    let uri = "/v1/orgs/acme/projects/web/networks/n1";
    let asked = ("PATCH", uri, json!({"labels": {"env": "dev"}}), one);
    let made = async || {
        let asked = ("POST", &new("suspension")[..], everyone(&org()));
        e.key_gets(asked, 200).await;
    };
    let (status, said) = e.call_then(e.user("eddy"), asked, made).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{said}");
    assert!(said.contains("orgs/acme/denyRules/suspension"), "{said}");
    e.store.shutdown().await.unwrap();

    let source = include_str!("../../deny_rules.rs");
    let count = |what: &str| source.matches(what).count();
    let changes = count("Operation::Put {") + count("Operation::Delete {");
    assert_eq!((changes, count(" write_on(authorized, ")), (2, 2));
    assert_eq!(count("write_at("), 0);
    // Of the store itself, it asks only for reads.
    let plain: String = source.split_whitespace().collect();
    let calls = plain.split(".seam").skip(1);
    let calls: BTreeSet<_> = calls.map(|c| c.split('(').next().unwrap()).collect();
    assert_eq!(calls, BTreeSet::from([".get", ".list"]));
    // The other file that names them reads them only.
    let named = sources().into_iter().flat_map(|(file, code)| {
        let lines = code.lines().filter(|l| l.contains("\"denyrules\""));
        let lines = lines.map(|l| format!("{file}: {}", l.trim()));
        lines.collect::<Vec<_>>()
    });
    assert_eq!(
        named.collect::<Vec<_>>(),
        [
            r#"deny_rules.rs: Key::new("iam", ["orgs", org.as_str(), "denyrules", rule])"#,
            r#"deny_rules.rs: Prefix::new("iam", ["orgs", org.as_str(), "denyrules"])"#,
            r#"load.rs: plan.prefixes.push(given_on(root, "denyrules")?);"#,
        ]
    );
}

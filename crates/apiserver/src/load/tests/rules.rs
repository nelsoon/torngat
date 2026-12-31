//! The deny rules of an organization, as the gate reads them for a decision and tells of them. They
//! are written into the store by hand, with the organization's state key; the routes are in
//! `rule_routes`.

use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_store::{Operation, Prefix};

use super::grants::{ACME, WEB, WEB_STATE, give, parsed};
use super::*;

const ORG: &str = "/v1/orgs/acme";
const NETWORK: &str = "/v1/orgs/acme/projects/web/networks/n1";
const NETWORK_KEY: &str = "network/orgs/acme/projects/web/networks/n1";

pub(super) fn rule_key(name: &str) -> String {
    format!("iam/orgs/acme/denyrules/{name}")
}

impl Env {
    /// The rule `name` on `on`, about every user, on what changes something.
    pub(super) async fn rule_on(&self, on: &Scope, name: &str) -> Value {
        json!({
            "v": 1, "uid": Uuid::now_v7(), "name": name, "node": node(on),
            "node_uid": uid(&self.store, on).await,
            "spec": {
                "principals": [{"kind": "users"}], "except": [], "permissions": [],
                "sets": ["changes"],
            },
            "create_time": "2026-12-23T10:00:00Z", "created_by": "test",
        })
    }

    /// Writes `value` as the rule `name`, as every writer of one is to.
    pub(super) async fn put_rule(&self, name: &str, value: Vec<u8>) {
        let key = at(&rule_key(name));
        self.moves(&org(), vec![Operation::Put { key, value }])
            .await;
    }

    pub(super) async fn rule(&self, on: &Scope, name: &str) {
        let rule = self.rule_on(on, name).await.to_string();
        self.put_rule(name, rule.into_bytes()).await;
    }

    pub(super) async fn no_rule(&self, name: &str) {
        let key = at(&rule_key(name));
        self.moves(&org(), vec![Operation::Delete { key }]).await;
    }

    pub(super) async fn asked(
        &self,
        who: As,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, _, body) = self.call(who, method, uri, body).await;
        (status, parsed(&body))
    }
}

/// What a refusal by these rules has for details.
pub(super) fn denied_by(permission: &str, on: &str, rules: &[&str]) -> Value {
    let rules = rules.iter().map(|r| format!("orgs/acme/denyRules/{r}"));
    json!([{
        "@type": "api.torngat/PermissionDenied",
        "permission": permission,
        "resource": on,
        "roles": [],
        "reason": "DENIED_BY_RULE",
        "decided_by": rules.collect::<Vec<_>>(),
    }])
}

/// I15: the rules in the store decide, from their commit on: one on the project there, one on the
/// organization in all of it. Who would have been allowed is told which, and no role, as none would
/// do, a custom one neither. The administrator's key is not asked, and a rule that is gone refuses
/// nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stored_deny_rules_decide() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    // One that holds the permission, which a refusal for want of it would name.
    e.role("networkers", 1, &["network.networks.create"]).await;
    let post = async |body| e.asked(e.user("ada"), "POST", NEW_NETWORK, body).await;
    let on = "orgs/acme/projects/web";
    e.rule(&web(), "web-suspension").await;
    let (status, v) = post(network()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let details = denied_by("network.networks.create", on, &["web-suspension"]);
    assert_eq!(v["error"]["details"], details);
    assert_eq!(
        v["error"]["message"],
        "network.networks.create is denied on orgs/acme/projects/web by orgs/acme/denyRules/web-suspension"
    );
    let get = async |uri| e.status(e.user("ada"), "GET", uri).await;
    assert_eq!(get(NETWORKS).await, StatusCode::OK);
    let labels = || json!({"labels": {"env": "dev"}});
    let (status, v) = e.asked(e.user("ada"), "PATCH", ORG, labels()).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    e.rule(&org(), "all-suspension").await;
    let (status, v) = e.asked(e.user("ada"), "PATCH", ORG, labels()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let details = denied_by(
        "tenancy.organizations.update",
        "orgs/acme",
        &["all-suspension"],
    );
    assert_eq!(v["error"]["details"], details);
    // At most four are named, in their order.
    for name in ["d", "c", "e", "b"] {
        e.rule(&web(), name).await;
    }
    let (_, v) = post(network()).await;
    let first = ["all-suspension", "b", "c", "d"];
    let details = denied_by("network.networks.create", on, &first);
    assert_eq!(v["error"]["details"], details);

    let made = e.status(Roles::default(), "POST", NEW_NETWORK).await;
    assert_eq!(made, StatusCode::OK);
    for name in ["all-suspension", "web-suspension", "b", "c", "d", "e"] {
        e.no_rule(name).await;
    }
    let (status, v) = post(network()).await;
    assert_eq!(status, StatusCode::CONFLICT, "there already: {v}");
    e.store.shutdown().await.unwrap();
}

/// I6: who is refused without the rules gets the same answer with them, byte for byte: they do not
/// learn that there is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_not_told_to_who_it_changes_nothing_for() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    let strangers = [
        e.user("vera"),
        e.user("nobody"),
        As::of(Uuid::from_u128(99), "ada"),
        As::operator("olga"),
    ];
    let ask = async || {
        let mut told = Vec::new();
        for who in strangers.clone() {
            let (status, _, body) = e.call(who, "POST", NEW_NETWORK, network()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            told.push(body);
        }
        told
    };
    let without = ask().await;
    e.rule(&org(), "suspension").await;
    assert_eq!(ask().await, without);
    e.store.shutdown().await.unwrap();
}

/// I10: what a rule refuses someone, they do not give, neither in a role binding nor in a role that
/// they make, and they are told the rule. The rule is of the one permission: giving roles is not
/// refused itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_stored_rule_refuses_is_not_given() {
    const LACKS: &str = "network.networks.create";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let mut rule = e.rule_on(&org(), "no-networks").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!([LACKS]);
    e.put_rule("no-networks", rule.to_string().into_bytes())
        .await;
    for (uri, on) in [(ACME, "orgs/acme"), (WEB, "orgs/acme/projects/web")] {
        let ask = |role| e.asked(e.user("ada"), "POST", uri, give(role, "user", "x"));
        let (status, v) = ask("editor").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
        let details = denied_by(LACKS, on, &["no-networks"]);
        assert_eq!(v["error"]["details"], details);
        let (status, v) = ask("viewer").await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let make = async |id: &str, permission: &str| {
        let uri = format!("{ORG}/roles?role_id={id}");
        let body = json!({"permissions": [permission]});
        e.asked(e.user("ada"), "POST", &uri, body).await
    };
    let (status, v) = make("networkers", LACKS).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let details = denied_by(LACKS, "orgs/acme", &["no-networks"]);
    assert_eq!(v["error"]["details"], details);
    let (status, v) = make("readers", "network.networks.get").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // Nor is it added to a role that is there.
    let of = format!("{ORG}/roles/readers");
    let change = |body| e.asked(e.user("ada"), "PATCH", &of, body);
    let wider = json!({"permissions": ["network.networks.get", LACKS]});
    let (status, v) = change(wider).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["details"], details);
    let (status, v) = change(json!({"title": "Readers"})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["permissions"], json!(["network.networks.get"]));
    e.store.shutdown().await.unwrap();
}

/// What a handler asks beside the gate minds the rules too: who may not list the role bindings of the
/// organization by one, reads a project's policy without them, and is not told the id of one that is
/// there already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_rule_hides_what_it_refuses_to_list() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let own = e.given(&web(), "viewer", "vera").await;
    let policy = async || {
        let uri = format!("{ORG}/projects/web/policy");
        let (status, v) = e.asked(e.user("ada"), "GET", &uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let of = |b: &Value| b["metadata"]["uid"].clone();
        let ids: Vec<_> = v["bindings"].as_array().unwrap().iter().map(of).collect();
        (ids, v["inherited_hidden"].clone())
    };
    let give = async || {
        let asked = give("viewer", "user", "vic");
        let (status, v) = e.asked(e.user("ada"), "POST", ACME, asked).await;
        (status, v["error"]["details"][0]["metadata"].clone())
    };
    assert_eq!(give().await.0, StatusCode::OK);
    let (status, told) = give().await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(told["role_binding"].is_string(), "{told}");
    let (ids, hidden) = policy().await;
    assert_eq!((ids.len(), hidden), (3, json!(false)));

    let mut rule = e.rule_on(&org(), "no-lists").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["iam.roleBindings.list"]);
    e.put_rule("no-lists", rule.to_string().into_bytes()).await;
    assert_eq!(policy().await, (vec![json!(own)], json!(true)));
    let (status, told) = give().await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(told.get("role_binding").is_none(), "{told}");
    e.store.shutdown().await.unwrap();
}

/// The same for what decides others' requests: a role given, one made or changed, a tag key made or
/// deleted, a tag attached, and the change and the stop of an identity provider. A rule made between
/// the decision and the commit refuses each, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_who_may_what_is_refused_by_a_rule_made_meanwhile() {
    const ORG_STATE: &str = "tenancy/state/organizations/acme";
    const HELD: &str = "/v1/orgs/acme/roles/held";
    let labels = json!({"labels": {"env": "dev"}});
    let role = json!({"permissions": ["network.networks.get"]});
    let stop = "/v1/orgs/acme/identityProviders/idp:disable";
    let new_role = "/v1/orgs/acme/roles?role_id=ops";
    let keys = "/v1/orgs/acme/tagKeys";
    let env = json!({"name": "env", "values": [{"name": "prod"}]});
    let (of_acme, of_web) = (
        "/v1/orgs/acme/tagBindings",
        "/v1/orgs/acme/projects/web/tagBindings",
    );
    let prod = json!({"key": "env", "value": "prod"});
    for asked in [
        ("POST", ACME, give("viewer", "user", "vic"), ORG_STATE),
        ("POST", WEB, give("viewer", "user", "vic"), WEB_STATE),
        ("POST", new_role, role.clone(), ORG_STATE),
        ("PATCH", HELD, json!({"title": "Held"}), ORG_STATE),
        ("PATCH", PROVIDER, labels, IDP_KEY),
        ("POST", stop, json!({}), IDP_KEY),
        ("POST", keys, json!({"name": "tier"}), ORG_STATE),
        ("DELETE", "/v1/orgs/acme/tagKeys/env", json!({}), ORG_STATE),
        ("POST", of_acme, prod.clone(), ORG_STATE),
        ("POST", of_web, prod, ORG_STATE),
    ] {
        let what = format!("{} {}", asked.0, asked.1);
        let e = Env::new().await;
        e.grant(&org(), "admin", "ada").await;
        let held = "/v1/orgs/acme/roles?role_id=held";
        let made = e.call(Roles::default(), "POST", held, role.clone()).await;
        assert_eq!(made.0, StatusCode::OK, "{}", made.2);
        let made = e.call(Roles::default(), "POST", keys, env.clone()).await;
        assert_eq!(made.0, StatusCode::OK, "{}", made.2);
        let stored = async || {
            let all = Prefix::new("iam", ["orgs", "acme"]).unwrap();
            let rows = e.st.seam.list(&all, None, 100).await.unwrap();
            let rows = rows.into_iter().map(|(k, v)| (k.to_string(), v.value));
            let but_rules = rows.filter(|(k, _)| !k.contains("/denyrules/"));
            but_rules.collect::<Vec<_>>()
        };
        let before = stored().await;
        let suspended = async || e.rule(&org(), "suspension").await;
        let (status, body) = e.call_then(e.user("ada"), asked.clone(), suspended).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(
            body.contains("orgs/acme/denyRules/suspension"),
            "{what}: {body}"
        );
        assert_eq!(stored().await, before, "{what}");
        e.no_rule("suspension").await;
        let (status, _, body) = e.call(e.user("ada"), asked.0, asked.1, asked.2).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_ne!(stored().await, before, "{what}");
        e.store.shutdown().await.unwrap();
    }
}

/// I12: a rule that cannot be read, that names a permission of a later release or another object, or
/// one too many, stops every caller of the organization, also one who has nothing there, and tells
/// them why, but not which: that is in the log. Not the administrator's key, nor who does not belong
/// there, nor what asks no permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_deny_rule_that_cannot_be_read_stops_the_organization() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let sound = e.rule_on(&org(), "x").await;
    let with = |at: &str, to: Value| {
        let mut rule = sound.clone();
        *rule.pointer_mut(at).unwrap() = to;
        rule.to_string().into_bytes()
    };
    let mut long = sound.to_string().into_bytes();
    long.resize(MAX_DENY_RULE_RECORD_LEN + 1, b' ');
    for (what, value) in [
        ("no JSON", b"x".to_vec()),
        ("a later version", with("/v", json!(2))),
        (
            "a later permission",
            with("/spec/permissions", json!(["a.b.c"])),
        ),
        ("another name", with("/name", json!("y"))),
        ("another object", with("/node_uid", json!(Uuid::now_v7()))),
        ("too long", long),
    ] {
        e.put_rule("x", value).await;
        for who in ["ada", "nobody"] {
            for (method, uri) in [("GET", NETWORKS), ("POST", NEW_NETWORK), ("GET", ORG)] {
                let (status, headers, body) = e.call(e.user(who), method, uri, network()).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}: {body}");
                assert!(headers.contains_key(header::RETRY_AFTER));
                let reason = &parsed(&body)["error"]["details"][0]["reason"];
                assert_eq!(reason, "DENY_RULES_UNREADABLE", "{what}: {body}");
                assert!(!body.contains("denyRules"), "{body}");
            }
        }
        for who in [As::of(Uuid::from_u128(99), "ada"), As::operator("olga")] {
            let got = e.status(who, "GET", NETWORKS).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "{what}");
        }
        let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
        assert_eq!(by_key, StatusCode::OK, "{what}");
        let roles = e.status(e.user("ada"), "GET", "/v1/orgs/acme/roles").await;
        assert_eq!(roles, StatusCode::OK, "{what}");
        assert!(
            !e.st.loads.first_seen("rules orgs/acme".into()),
            "not logged"
        );
    }
    // As many as there can be hold nobody up, one more does.
    e.no_rule("x").await;
    for i in 0..MAX_DENY_RULES_PER_ORGANIZATION {
        e.rule(&web(), &format!("r{i}")).await;
    }
    let get = async || e.status(e.user("ada"), "GET", NETWORKS).await;
    assert_eq!(get().await, StatusCode::OK);
    e.rule(&web(), "one-more").await;
    assert_eq!(get().await, StatusCode::SERVICE_UNAVAILABLE);
    e.no_rule("one-more").await;
    assert_eq!(get().await, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// The limit of the one above: with more rows than one read gives, the read itself is refused, so
/// everybody is, who does not belong there too, and nobody is told why. The administrator's key,
/// which reads none, still decides; and so does a decision that leaves them out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_rules_past_the_bound_of_a_read_stop_everybody_but_the_key() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    for i in 0..=MAX_SET_ROWS {
        e.put(&rule_key(&format!("r{i}")), json!({})).await;
    }
    for who in [e.user("ada"), As::of(Uuid::from_u128(99), "ada")] {
        let (status, _, body) = e.call(who, "GET", NETWORKS, json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body.contains("DENY_RULES"), "{body}");
    }
    let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
    assert_eq!(by_key, StatusCode::OK);
    let ada = Who::User(e.user("ada").0);
    let read = async |asked| {
        let on = org();
        let read =
            e.st.loads
                .read(&e.st.seam, &ada, &on, None, false, asked)
                .await;
        read.map(|read| read.facts.rules)
    };
    // None can be denied on the platform; nor can those that repair the rules, or list the suspensions.
    let left_out = read(Some(Permission::PlatformNodesGet)).await.unwrap();
    assert_eq!(left_out, None);
    for never in [
        Permission::IamDenyRulesList,
        Permission::IamDenyRulesGet,
        Permission::IamDenyRulesDelete,
        Permission::TenancySuspensionsList,
    ] {
        assert_eq!(read(Some(never)).await.unwrap(), None, "{never}");
    }
    assert_eq!(read(None).await.unwrap(), None);
    assert!(
        read(Some(Permission::IamIdentityProvidersGet))
            .await
            .is_err()
    );
    e.store.shutdown().await.unwrap();
}

/// E1: a write that was decided before a rule was made is decided again, and refused by it. One made
/// meanwhile about somebody else does not hold it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_decided_before_a_rule_was_made_is_refused() {
    let e = Env::new().await;
    let made = e.status(Roles::default(), "POST", NEW_NETWORK).await;
    assert_eq!(made, StatusCode::OK);
    e.grant(&web(), "editor", "eddy").await;
    let asked = || {
        let labels = json!({"labels": {"env": "dev"}});
        ("PATCH", NETWORK, labels, NETWORK_KEY)
    };
    let before = e.store.get(&at(NETWORK_KEY)).await.unwrap();
    let suspended = async || e.rule(&org(), "suspension").await;
    let (status, body) = e.call_then(e.user("eddy"), asked(), suspended).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("orgs/acme/denyRules/suspension"), "{body}");
    assert_eq!(e.store.get(&at(NETWORK_KEY)).await.unwrap(), before);
    e.no_rule("suspension").await;
    let mut other = e.rule_on(&org(), "other").await;
    other["spec"]["principals"] = json!([{"kind": "service_accounts"}]);
    let other = other.to_string().into_bytes();
    let made = async || e.put_rule("other", other.clone()).await;
    let (status, body) = e.call_then(e.user("eddy"), asked(), made).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// The rules of an organization go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_leaves_no_deny_rule() {
    let e = Env::new().await;
    e.rule(&org(), "suspension").await;
    let web = uid(&e.store, &web()).await;
    let project = format!("/v1/orgs/acme/projects/web?uid={web}");
    for uri in [&project[..], "/v1/platform/organizations/acme"] {
        let gone = e.status(Roles::default(), "DELETE", uri).await;
        assert_eq!(gone, StatusCode::OK, "{uri}");
    }
    let left = e.store.get(&at(&rule_key("suspension"))).await.unwrap();
    assert!(left.is_none());
    e.store.shutdown().await.unwrap();
}

/// A rule whose condition has no answer: what it denies is refused with `503`, to the administrator too,
/// and what it does not deny goes on. It can still be read and deleted, which gives all of it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_whose_condition_has_no_answer_can_be_deleted() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let mut rule = e.rule_on(&org(), "prod").await;
    rule["condition"] = json!({
        "title": "", "formula": {"env": "condition/1", "text": "true", "tags": []},
    });
    e.put_rule("prod", rule.to_string().into_bytes()).await;
    let ask = async |who, method, uri| e.status(e.user(who), method, uri).await;
    const RULE: &str = "/v1/orgs/acme/denyRules/prod";
    for (who, method, uri, want) in [
        ("ada", "POST", NEW_NETWORK, 503),
        ("nobody", "POST", NEW_NETWORK, 403),
        ("ada", "GET", NETWORKS, 200),
        ("ada", "GET", RULE, 200),
        ("ada", "DELETE", RULE, 200),
        ("ada", "POST", NEW_NETWORK, 200),
    ] {
        assert_eq!(ask(who, method, uri).await, want, "{who} {method} {uri}");
    }
    e.store.shutdown().await.unwrap();
}

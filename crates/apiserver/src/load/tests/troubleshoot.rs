//! Why somebody has a permission in a place, or does not ([`crate::troubleshoot`],
//! `POST .../policy:troubleshoot`): what is told is what their own request gets.

use torngat_api::troubleshoot::TroubleshootPolicyResult;

use super::conditions::{Says, cond};
use super::custom::give_own;
use super::grants::{ACME, parsed};
use super::*;
use torngat_api::identity::Groups;

pub(super) const WHY: &str = "/v1/orgs/acme/policy:troubleshoot";
const TROUBLESHOOTER: &str = "iam.policyTroubleshooter.get";
pub(super) const LIST: &str = "network.networks.list";
pub(super) const CREATE: &str = "network.networks.create";

fn person(id: &str) -> Value {
    json!({"kind": "user", "provider": "idp", "id": id})
}

fn app() -> Value {
    let acme = json!({"kind": "organization", "org": "acme"});
    json!({"kind": "service_account", "owner": acme, "account": "app"})
}

pub(super) fn question(principal: Value, permission: &str, on: &Scope) -> Value {
    json!({"principal": principal, "permission": permission, "node": node(on)})
}

/// The effect of each role binding that is told, by its role.
pub(super) fn effects(told: &Value) -> Vec<(&str, &str)> {
    let told = told["role_bindings"].as_array().unwrap().iter();
    told.map(|b| {
        let role = b["role_binding"]["spec"]["role"].as_str();
        (role.unwrap_or("-"), b["effect"].as_str().unwrap())
    })
    .collect()
}

impl Env {
    /// The administrator's key asks why.
    pub(super) async fn why(&self, body: Value) -> Value {
        let told = self.done("POST", WHY, body).await;
        // As a client reads it, nothing in it is unknown to this version.
        let read: TroubleshootPolicyResult = serde_json::from_value(told.clone()).unwrap();
        assert_eq!(json!(read), told);
        assert!(!told.to_string().contains(r#""other""#), "{told}");
        assert_eq!(told["not_checked"].as_array().unwrap().len(), 5);
        told
    }

    /// The same of `id`, in `groups`, on what `method` needs on the networks of `web`. It must say what
    /// their own request gets.
    async fn why_as_own(&self, id: &str, groups: Option<&[&str]>, method: &str) -> Value {
        let mut who = self.user(id);
        if let Some(groups) = groups {
            who.0.groups = Groups::Stated(groups.iter().map(|g| (*g).to_owned()).collect());
        }
        let mut body = question(person(id), "", &web());
        if let Some(groups) = groups {
            body["groups"] = json!(groups);
        }
        let told = self.why_as(who, body, method, groups.is_some()).await;
        assert_eq!(told["principal"]["groups_stated"], groups.is_some());
        told
    }

    /// The same of `body`, which is about `who`. `is_sure`: their groups are known.
    async fn why_as(
        &self,
        who: impl Evaluator + 'static,
        mut body: Value,
        method: &str,
        is_sure: bool,
    ) -> Value {
        let (permission, uri) = match method {
            "GET" => (LIST, NETWORKS),
            _ => (CREATE, NEW_NETWORK),
        };
        body["permission"] = json!(permission);
        let (status, _, v) = self.call(who, method, uri, network()).await;
        let reason = &parsed(&v)["error"]["details"][0]["reason"];
        let want: &[&str] = match status.as_u16() {
            // There since the first time.
            200 | 409 => &["allowed"],
            503 => &["undecided"],
            403 if reason == "SUSPENDED" => &["suspended"],
            403 if is_sure => &["denied"],
            403 => &["denied", "depends_on_groups"],
            other => unreachable!("{other}: {v}"),
        };
        let told = self.why(body).await;
        let access = told["access"].as_str().unwrap();
        assert!(want.contains(&access), "{method}: {status} {v}, {told}");
        told
    }
}

/// What is told of somebody is what their own request gets, in each way that it can go: a role on the
/// project or above it, one of the organization's own, a group, a condition, a deny rule and a suspension.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_is_what_their_own_request_gets() {
    let mut e = Env::new().await;
    let says = Says::new();
    let of = says.clone();
    let _program = e.judged_by(move |request| of.of(request));
    e.grant(&web(), "viewer", "vera").await;
    e.grant(&org(), "editor", "eddy").await;
    e.role("networkers", 1, &[LIST, CREATE]).await;
    e.give_own(ACME, "networkers", "ned").await;
    e.grant_under(&web(), "editor", "cleo", cond("x")).await;
    let ops = json!({"kind": "group", "provider": "idp", "id": "ops"});
    let to_ops = json!({"spec": {"role": "editor", "principal": ops}});
    e.done("POST", ACME, to_ops).await;
    let people = ["vera", "eddy", "ned", "cleo", "nobody"];
    let all_as_own = async || {
        let mut said = Vec::new();
        for id in people {
            for method in ["GET", "POST"] {
                for groups in [None, Some(&[][..]), Some(&["ops"][..])] {
                    let told = e.why_as_own(id, groups, method).await;
                    said.push(told["access"].as_str().unwrap().to_owned());
                }
            }
        }
        said.sort();
        said.dedup();
        said
    };
    assert_eq!(
        all_as_own().await,
        ["allowed", "denied", "depends_on_groups"]
    );
    let told = e.why_as_own("nobody", Some(&["ops"]), "POST").await;
    assert_eq!(effects(&told), [("editor", "gives")]);
    let told = e.why_as_own("nobody", None, "POST").await;
    assert_eq!(effects(&told), [("editor", "group_not_stated")]);
    let told = e.why_as_own("vera", Some(&[]), "POST").await;
    assert_eq!(effects(&told), [("viewer", "role_lacks_permission")]);
    assert_eq!(told["roles"], json!(["editor", "admin"]));
    assert_eq!(told["custom_roles"], json!(["networkers"]));

    // The condition, false and then without an answer.
    says.now(Some(false));
    let told = e.why_as_own("cleo", Some(&[]), "POST").await;
    assert_eq!(effects(&told), [("editor", "condition_false")]);
    says.now(None);
    let told = e.why_as_own("cleo", Some(&[]), "POST").await;
    assert_eq!(told["undecided"], "condition_unanswered");
    assert_eq!(effects(&told), [("editor", "condition_unanswered")]);
    says.now(Some(true));

    e.rule(&web(), "no-changes").await;
    assert_eq!(
        all_as_own().await,
        ["allowed", "denied", "depends_on_groups"]
    );
    let told = e.why_as_own("eddy", None, "POST").await;
    let rule = json!([{"name": "no-changes", "effect": "denies"}]);
    assert_eq!(
        (&told["access"], &told["deny_rules"]),
        (&json!("denied"), &rule)
    );
    for roles in ["roles", "custom_roles"] {
        assert_eq!(told[roles], json!([]), "no role would help");
    }
    e.no_rule("no-changes").await;

    let suspension = e.suspension_to(&web(), "changes").await;
    let all = ["allowed", "denied", "depends_on_groups", "suspended"];
    assert_eq!(all_as_own().await, all);
    let told = e.why_as_own("eddy", None, "POST").await;
    let held = json!({
        "node": node(&web()), "uid": suspension, "level": "changes", "reason": "unpaid",
    });
    assert_eq!(told["suspension"], held);
    // It is told beside another reason, and not where it refuses nothing.
    assert_eq!(e.why_as_own("vera", None, "POST").await["suspension"], held);
    assert_eq!(
        e.why_as_own("vera", None, "GET").await.get("suspension"),
        None
    );
    e.store.shutdown().await.unwrap();
}

/// The same of a service account: a role that it has or not, and a deny rule about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_of_an_account_is_what_its_own_request_gets() {
    let e = Env::new().await;
    let made = e.new_account("app").await;
    let uid: Uuid = serde_json::from_value(made["metadata"]["uid"].clone()).unwrap();
    let as_own = async |method: &str| {
        let owner = AccountOwner::Organization {
            org: Name::new("acme").unwrap(),
        };
        let who = AsAccount::of(owner, e.acme, uid);
        let told = e.why_as(who, question(app(), "", &web()), method, true);
        told.await["access"].clone()
    };
    let both = async || [as_own("GET").await, as_own("POST").await];
    assert_eq!(both().await, ["denied", "denied"]);
    let give = |role: &str| json!({"spec": {"role": role, "principal": app()}});
    e.done("POST", ACME, give("viewer")).await;
    assert_eq!(both().await, ["allowed", "denied"]);
    e.done("POST", ACME, give("editor")).await;
    assert_eq!(both().await, ["allowed", "allowed"]);
    let mut rule = e.rule_on(&web(), "r").await;
    rule["spec"]["principals"] = json!([{"kind": "service_accounts"}]);
    e.put_rule("r", rule.to_string().into_bytes()).await;
    assert_eq!(both().await, ["allowed", "denied"]);
    e.store.shutdown().await.unwrap();
}

/// Where the provider's record names no claim for groups, no sign-in there says any: what is told is that,
/// whatever was asked, and it is no guess. A deny rule about a group holds for these people.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_that_says_no_groups_is_told_as_its_people_are_decided() {
    let e = Env::new().await;
    e.grant(&org(), "editor", "eddy").await;
    let ops = json!({"kind": "group", "provider": "idp", "id": "ops"});
    let to_ops = json!({"spec": {"role": "editor", "principal": ops}});
    e.done("POST", ACME, to_ops).await;
    let mut idp = provider(&org(), IDP);
    idp["spec"]["groups_claim"] = json!("");
    e.put(IDP_KEY, idp).await;
    let as_own = async |id: &str, groups: Option<Value>| {
        let mut body = question(person(id), "", &web());
        if let Some(groups) = groups {
            body["groups"] = groups;
        }
        let told = e.why_as(e.user(id), body, "POST", true).await;
        assert_eq!(told["principal"]["groups_stated"], false);
        told["access"].clone()
    };
    for groups in [None, Some(json!([]))] {
        assert_eq!(as_own("eddy", groups.clone()).await, "allowed");
        assert_eq!(as_own("nobody", groups).await, "denied");
    }
    let mut rule = e.rule_on(&web(), "r").await;
    rule["spec"]["principals"] = json!([
        {"kind": "group", "provider": "idp", "provider_uid": IDP, "id": "interns"},
    ]);
    e.put_rule("r", rule.to_string().into_bytes()).await;
    for groups in [None, Some(json!([]))] {
        assert_eq!(as_own("eddy", groups).await, "denied");
    }
    let mut body = question(person("eddy"), LIST, &web());
    body["groups"] = json!(["ops"]);
    let (status, v) = e.by_key("POST", WHY, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let why = v["error"]["message"].as_str().unwrap();
    assert!(why.contains("says no groups"), "{why}");
    e.store.shutdown().await.unwrap();
}

/// A permission is explained where a request asks it, and nowhere else: a role on a project gives there
/// what is only asked on the organization, and the request is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_is_explained_where_it_is_asked() {
    let e = Env::new().await;
    e.grant(&web(), "admin", "pat").await;
    let tag = json!({"name": "env", "values": [{"name": "prod"}]});
    let (status, v) = e.asked(e.user("pat"), "POST", super::tags::KEYS, tag).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    for (permission, on, place) in [
        ("iam.tagKeys.create", web(), "the organization"),
        (TROUBLESHOOTER, web(), "the organization"),
        (CREATE, org(), "a project"),
        (
            "tenancy.projects.create",
            web(),
            "the organization or a folder",
        ),
    ] {
        let body = question(person("pat"), permission, &on);
        let (status, v) = e.by_key("POST", WHY, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{permission}: {v}");
        let why = v["error"]["message"].as_str().unwrap();
        assert!(why.contains(&format!("is asked on {place},")), "{why}");
    }
    // Not "never on a project": a refusal there names the project.
    for (permission, place) in [
        ("tenancy.projectQuotas.update", "the project"),
        ("iam.eligibilities.create", "the folder or the project"),
    ] {
        let body = question(person("pat"), permission, &web());
        let (status, v) = e.by_key("POST", WHY, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{permission}: {v}");
        let why = v["error"]["message"].as_str().unwrap();
        let want = format!(
            "and then on {place} too: ask on the organization. A deny rule on the project can"
        );
        assert!(why.contains(&want) && !why.contains("never"), "{why}");
        let there = question(person("pat"), permission, &org());
        assert_eq!(e.why(there).await["access"], "denied");
    }
    let there = question(person("pat"), "iam.tagKeys.create", &org());
    assert_eq!(e.why(there).await["access"], "denied");
    e.store.shutdown().await.unwrap();
}

/// A role on a folder counts in the projects in it, and is told with the folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_on_a_folder_is_told_in_its_projects() {
    let e = Env::new().await;
    let eng = "/v1/orgs/acme/folders?folder_id=eng";
    e.done("POST", eng, json!({"spec": {}})).await;
    e.done(
        "POST",
        "/v1/orgs/acme/projects/web:move",
        json!({"parent": "eng"}),
    )
    .await;
    let to_ann = json!({"spec": {"role": "viewer", "principal": person("ann")}});
    e.done("POST", "/v1/orgs/acme/folders/eng/roleBindings", to_ann)
        .await;
    let told = e.why_as_own("ann", Some(&[]), "GET").await;
    assert_eq!(told["access"], "allowed");
    assert_eq!(effects(&told), [("viewer", "gives")]);
    let eng = json!({"kind": "folder", "org": "acme", "folder": "eng"});
    let on = &told["role_bindings"][0]["role_binding"]["metadata"]["node"];
    assert_eq!(*on, eng, "{told}");
    e.store.shutdown().await.unwrap();
}

/// What a decision needs and cannot read is told as such, and is no error of the question: a deny rule,
/// which stops everyone's question but the super admin's, and another record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_cannot_be_read_is_told_as_undecided() {
    let e = Env::new().await;
    let (_, account) = e.super_admin().await;
    e.grant(&org(), "admin", "ada").await;
    let asks = async |who| {
        let body = question(person("ada"), LIST, &web());
        e.asked(who, "POST", WHY, body).await
    };
    let emergency = || As::super_admin(e.acme, account.uid());
    e.put_rule("broken", b"x".to_vec()).await;
    let (status, v) = asks(e.user("ada")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (status, told) = asks(emergency()).await;
    assert_eq!(status, StatusCode::OK, "{told}");
    assert_eq!(told["access"], "undecided");
    assert_eq!(told["undecided"], "deny_rules_unreadable");
    e.why_as_own("ada", None, "GET").await;
    e.no_rule("broken").await;
    assert_eq!(e.why_as_own("ada", None, "GET").await["access"], "allowed");

    e.put_raw("iam/orgs/acme/tags", b"x".to_vec()).await;
    let told = e.why_as_own("ada", None, "GET").await;
    assert_eq!(told["undecided"], "record_unreadable");
    assert_eq!(told["principal"].get("belongs"), None, "{told}");
    e.store.shutdown().await.unwrap();
}

/// Who may ask: who holds the permission on the organization, under a suspension too, unless a deny rule keeps
/// it from them. One on a project may not, nor who has no role; and a rule on the reads of role bindings
/// does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_may_ask_why() {
    let e = Env::new().await;
    for (on, role) in [(org(), "admin"), (org(), "auditor"), (org(), "editor")] {
        e.grant(&on, role, role).await;
    }
    e.grant(&web(), "admin", "pat").await;
    let asks = async |id: &str| {
        let body = question(person("pat"), LIST, &web());
        let (status, _) = e.asked(e.user(id), "POST", WHY, body).await;
        status.as_u16()
    };
    let all = async || {
        let mut got = Vec::new();
        for id in ["admin", "auditor", "editor", "pat", "nobody"] {
            got.push(asks(id).await);
        }
        got
    };
    assert_eq!(all().await, [200, 200, 403, 403, 403]);
    let suspension = e.suspension_to(&org(), "stopped").await;
    assert_eq!(all().await, [200, 200, 403, 403, 403]);
    e.resume(&suspension).await;
    for (names, want) in [
        (
            [
                "iam.roleBindings.list",
                "iam.roleBindings.get",
                "iam.policy.get",
            ]
            .as_slice(),
            200,
        ),
        (&[TROUBLESHOOTER], 403),
    ] {
        let mut rule = e.rule_on(&org(), "r").await;
        rule["spec"]["sets"] = json!([]);
        rule["spec"]["permissions"] = json!(names);
        e.put_rule("r", rule.to_string().into_bytes()).await;
        assert_eq!(asks("auditor").await, want, "{names:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// Whom, what and where can be asked about: nobody of another organization, whether it is there or not,
/// and only who is there. The words are those of a role binding for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_that_has_no_answer_is_refused() {
    let e = Env::new().await;
    testing::write_project(&e.store, "partner", "web").await;
    let refused = async |body: Value| {
        let (status, v) = e.by_key("POST", WHY, body).await;
        let why = v["error"]["message"].as_str().unwrap_or_default();
        (status.as_u16(), why.to_owned())
    };
    let of = |principal: Value| question(principal, LIST, &web());
    let with = |mut v: Value, at: &str, to: &str| {
        *v.pointer_mut(at).unwrap() = json!(to);
        v
    };
    let mut answers = Vec::new();
    for home in ["partner", "nowhere"] {
        let mut guest = person("ann");
        guest["organization"] = json!(home);
        for theirs in [guest, with(app(), "/owner/org", home)] {
            let (status, why) = refused(of(theirs)).await;
            assert!(why.contains("administrator of that organization"), "{why}");
            answers.push((status, why));
        }
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0].0, 400);

    let same_words = async |principal: Value| {
        let give = json!({"spec": {"role": "viewer", "principal": principal}});
        let (_, v) = e.by_key("POST", ACME, give).await;
        let (status, why) = refused(of(principal)).await;
        assert_eq!(v["error"]["message"], why);
        status
    };
    assert_eq!(
        same_words(with(person("ann"), "/provider", "none")).await,
        400
    );
    assert_eq!(same_words(app()).await, 400);

    let on_acme = |permission: &str| question(person("ann"), permission, &org());
    for bad in ["no.such.thing", "platform.nodes.list"] {
        assert_eq!(refused(on_acme(bad)).await.0, 400, "{bad}");
    }
    let nowhere = with(of(person("ann")), "/node/project", "none");
    let (status, why) = refused(nowhere).await;
    assert_eq!(
        (status, why.as_str()),
        (404, "orgs/acme/projects/none not found")
    );
    // As many groups as a sign-in takes from a token.
    assert_eq!(
        torngat_api::troubleshoot::MAX_ASKED_GROUPS,
        torngat_oidc::MAX_GROUPS
    );
    e.store.shutdown().await.unwrap();
}

/// Who is disabled, or another one by now, is told beside what the role bindings say. A service account
/// is the one of the organization that is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_they_are_now_is_told_beside_their_roles() {
    let e = Env::new().await;
    e.new_account("app").await;
    e.role("listers", 1, &[LIST]).await;
    let give = |role: &str, to: Value| json!({"spec": {"role": role, "principal": to}});
    e.done("POST", ACME, give("viewer", app())).await;
    e.done("POST", ACME, give("viewer", person("ann"))).await;
    let app_lists = || question(app(), LIST, &web());
    let ann_lists = || question(person("ann"), LIST, &web());
    let told = e.why(app_lists()).await;
    assert_eq!(told["access"], "allowed");
    let as_they_are = |disabled: bool, belongs: bool, withheld: bool| {
        json!({
            "belongs": belongs, "disabled": disabled, "withheld": withheld, "groups_stated": false,
        })
    };
    assert_eq!(told["principal"], as_they_are(false, true, false));
    // No role gives it to an account.
    let told = e
        .why(question(app(), "iam.serviceAccountKeys.create", &org()))
        .await;
    assert_eq!(told["principal"], as_they_are(false, true, true), "{told}");
    assert_eq!(
        (&told["access"], &told["roles"]),
        (&json!("denied"), &json!([]))
    );

    // An account is not looked at for its roles: without this one the answer would mislead.
    let account = "/v1/orgs/acme/serviceAccounts/app";
    e.done("PATCH", account, json!({"spec": {"disabled": true}}))
        .await;
    let told = e.why(app_lists()).await;
    assert_eq!(told["access"], "allowed");
    assert_eq!(told["principal"], as_they_are(true, true, false));
    e.done("DELETE", account, json!({})).await;
    e.new_account("app").await;
    let told = e.why(app_lists()).await;
    assert_eq!(told["access"], "denied");
    assert_eq!(effects(&told), [("viewer", "earlier_principal")]);
    let status = &told["role_bindings"][0]["role_binding"]["status"];
    assert_eq!(*status, json!({"applies": false, "reason": "account_gone"}));

    assert_eq!(e.why(ann_lists()).await["access"], "allowed");
    let mut idp = provider(&org(), IDP);
    idp["spec"]["disabled"] = json!(true);
    e.put(IDP_KEY, idp).await;
    let told = e.why(ann_lists()).await;
    assert_eq!(told["access"], "denied");
    assert_eq!(told["principal"], as_they_are(true, false, false));
    // None would help while they do not belong there.
    assert_eq!(
        (&told["roles"], &told["custom_roles"]),
        (&json!([]), &json!([]))
    );
    assert_eq!(effects(&told), [("viewer", "not_applied")]);
    e.put(IDP_KEY, provider(&org(), Uuid::from_u128(77))).await;
    let told = e.why(ann_lists()).await;
    assert_eq!(told["access"], "denied");
    assert_eq!(told["principal"], as_they_are(false, true, false));
    assert_eq!(effects(&told), [("viewer", "earlier_principal")]);
    e.store.shutdown().await.unwrap();
}

/// A question is no request of whom it is about: no refusal is counted for them. The log says who asked,
/// about whom and what, and what was told.
#[tokio::test]
async fn a_question_is_logged_and_no_refusal_is_counted() {
    let e = Env::new().await;
    let (_set, lines) = crate::places::tests::logged("access was asked about");
    let told = e.why(question(person("ann"), LIST, &web())).await;
    assert_eq!(told["access"], "denied");
    assert_eq!(e.st.places.denied_so_far(), 0);
    let lines = lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    for says in [
        "caller=test",
        "ann",
        LIST,
        "orgs/acme/projects/web",
        "Denied",
    ] {
        assert!(lines[0].contains(says), "{says}: {lines:?}");
    }
    // Its own refusal is one.
    let body = question(person("ann"), LIST, &web());
    assert_eq!(e.asked(e.user("ann"), "POST", WHY, body).await.0, 403);
    assert_eq!(e.st.places.denied_so_far(), 1);
    e.store.shutdown().await.unwrap();
}

/// A tag that a condition needs and the node does not have is named, on a role binding and on a rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_tag_is_told() {
    let mut e = Env::new().await;
    let _program = e.judged_by(|request| {
        let texts = super::conditions::texts(request).into_iter();
        Some(texts.map(|_| json!({"failed": "missing_key"})).collect())
    });
    let env = super::tags::env_key();
    let env = e.does("POST", super::tags::KEYS, env).await;
    let needs_env = || super::tags::named::naming(&env, Some("prod"));
    e.grant_under(&web(), "viewer", "bob", needs_env()).await;
    e.grant(&org(), "editor", "eddy").await;
    e.rule_naming(&web(), "r", needs_env()).await;
    let told = e.why_as_own("bob", Some(&[]), "GET").await;
    assert_eq!(effects(&told), [("viewer", "condition_needs_tag")]);
    assert_eq!(told["role_bindings"][0]["missing_tags"], json!(["env"]));
    let told = e.why_as_own("eddy", Some(&[]), "POST").await;
    let rule = json!([{"name": "r", "effect": "condition_needs_tag", "missing_tags": ["env"]}]);
    assert_eq!(told["deny_rules"], rule);
    e.store.shutdown().await.unwrap();
}

/// An organization's own role that nobody has is named among those that would do, and a role binding of it
/// that was given before it was made again gives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_made_again_is_told_as_another() {
    let e = Env::new().await;
    e.role("networkers", 1, &[LIST]).await;
    e.done("POST", ACME, give_own("networkers", "ned")).await;
    assert_eq!(e.why_as_own("ned", None, "GET").await["access"], "allowed");
    e.role("networkers", 2, &[LIST]).await;
    let told = e.why_as_own("ned", Some(&[]), "GET").await;
    assert_eq!(effects(&told), [("networkers", "not_applied")]);
    let status = &told["role_bindings"][0]["role_binding"]["status"];
    assert_eq!(status["reason"], "role_replaced");
    assert_eq!(told["custom_roles"], json!(["networkers"]));
    e.store.shutdown().await.unwrap();
}

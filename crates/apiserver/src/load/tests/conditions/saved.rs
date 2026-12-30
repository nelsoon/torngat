//! A condition that a request asks for ([`crate::conditions::save`]), of a role binding and of a deny
//! rule: what is stored of it, what is refused, and that it then counts.

use torngat_api::condition::ConditionError;
use torngat_iam::MAX_CONDITION_BYTES_PER_NODE;

use super::super::custom_routes::refused;
use super::super::grants::{WEB, WEB_STATE};
use super::*;
use crate::tenancy::path;

const RULES: &str = "/v1/orgs/acme/denyRules";
const NEW_RULE: &str = "/v1/orgs/acme/denyRules?deny_rule_id=r";
const WEB_TAGS: &str = "/v1/orgs/acme/projects/web/tagBindings";
const ENV: &str = "/v1/orgs/acme/tagKeys/env";
const ENV_KEY: &str = "iam/orgs/acme/tag-keys/env";
const IS_PROD: &str = "resource.tags.env == 'prod'";

/// The key and the value of a formula `resource.tags.KEY == 'VALUE'`.
fn compared(text: &str) -> Option<(&str, &str)> {
    let (key, value) = text.strip_prefix("resource.tags.")?.split_once(" == '")?;
    Some((key, value.strip_suffix('\'')?))
}

/// Judges the formulas [`compared`] reads, by the tags that are sent, and takes them to be saved; any
/// other is judged by [`said`]. `fails WHY` cannot be saved, for that reason and at its third character.
pub(in crate::load::tests) fn knows_tags(request: &Value) -> Option<Value> {
    let check = |text: &str| {
        if let Some(why) = text.strip_prefix("fails ") {
            return Some(json!({"failed": why, "at": 2}));
        }
        let tags = compared(text).map(|(key, value)| json!({"key": key, "values": [value]}));
        let nodes = if text == "true || deep" { 257 } else { 3 };
        let tags: Vec<_> = tags.into_iter().collect();
        let names: Vec<_> = tags.iter().map(|_| "resource.tags").collect();
        Some(json!({"names": names, "tags": tags, "depth": 2, "nodes": nodes}))
    };
    let run = |text: &str| {
        let Some((key, value)) = compared(text) else {
            return said(text);
        };
        Some(match &request["input"]["resource"]["tags"][key] {
            Value::Null => json!({"failed": "missing_key"}),
            has => json!({"value": has == value}),
        })
    };
    let is_check = request["op"] == "check";
    let all = texts(request).into_iter();
    let all = all.map(|text| if is_check { check(text) } else { run(text) });
    all.collect::<Option<Vec<_>>>().map(Value::from)
}

/// Where a condition can be: `true` for a deny rule, else a role binding.
const PLACES: [(fn() -> Scope, bool); 4] = [(org, false), (web, false), (org, true), (web, true)];

/// The request for a role binding of `who`, or for a rule about everyone, on `on`.
fn new(on: &Scope, is_rule: bool, who: &str) -> (&'static str, Value) {
    match (is_rule, *on == web()) {
        (true, _) => {
            let spec = json!({"principals": [{"kind": "all"}], "sets": ["changes"]});
            (NEW_RULE, json!({"node": node(on), "spec": spec}))
        }
        (false, true) => (WEB, give("viewer", "user", who)),
        (false, false) => (ACME, give("viewer", "user", who)),
    }
}

/// [`new`] with `condition`.
fn new_under(on: &Scope, is_rule: bool, condition: Value) -> (&'static str, Value) {
    let (uri, mut body) = new(on, is_rule, "eve");
    body["spec"]["condition"] = condition;
    (uri, body)
}

fn formula(text: &str) -> Value {
    json!({ "formula": text })
}

impl Env {
    /// The administrator's key asks for it.
    async fn by_admin(&self, (uri, body): (&str, Value)) -> (StatusCode, Value) {
        self.says(Roles::default(), ("POST", uri, body)).await
    }

    async fn saves(&self, asked: (&str, Value)) -> Value {
        let (status, v) = self.by_admin(asked).await;
        assert_eq!(status, 200, "{v}");
        v
    }

    /// How many role bindings and rules there are.
    async fn stored(&self) -> usize {
        let rules = given_on(&org(), "denyrules").unwrap();
        let rules = self.store.list(&rules, None, 100).await.unwrap().len();
        self.ids(&org()).await.len() + self.ids(&web()).await.len() + rules
    }
}

/// [`Env`] whose conditions are judged by [`knows_tags`], with the tag key `env`.
async fn env() -> (Env, FormulaProgram, Value) {
    let mut e = Env::new().await;
    let program = e.judged_by(knows_tags);
    let env = e.does("POST", KEYS, env_key()).await;
    (e, program, env)
}

/// A condition is checked once and stored with the uids that the tags it names have, on a role binding
/// and on a rule, on the organization and on a project; every answer has it as it was asked, a title
/// that was left out as an empty one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_is_saved_with_the_uids_of_its_tags() {
    for (on, is_rule) in PLACES {
        let (e, program, env) = env().await;
        let title = "In production";
        let asked = new_under(&on(), is_rule, json!({"title": title, "formula": IS_PROD}));
        let made = e.saves(asked).await;
        let prod = json!({"name": "prod", "uid": env["values"][0]["uid"]});
        let tags = json!([{"key": "env", "key_uid": env["uid"], "values": [prod]}]);
        let shown = json!({"title": title, "formula": IS_PROD, "tags": tags});
        assert_eq!(made["spec"]["condition"], shown);
        let requests = program.asked();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(
            (&requests[0]["op"], &requests[0]["env"]),
            (&json!("check"), &json!("condition/1"))
        );
        let one = if is_rule {
            format!("{RULES}/r")
        } else {
            let id = made["metadata"]["uid"].as_str().unwrap();
            format!("{}/{id}", new(&on(), false, "").0)
        };
        assert_eq!(e.does("GET", &one, json!({})).await, made);

        e.does("DELETE", &one, json!({})).await;
        let made = e.saves(new_under(&on(), is_rule, formula("yes"))).await;
        let shown = json!({"title": "", "formula": "yes", "tags": []});
        assert_eq!(made["spec"]["condition"], shown);
        e.store.shutdown().await.unwrap();
    }
}

/// What cannot be a condition is refused, and nothing is made without it: before the program is asked,
/// what a request alone shows; then what the program says, in this API's words, and a tag that the
/// organization does not have, by its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_that_cannot_be_kept_is_refused() {
    let (e, program, _) = env().await;
    let tags = json!([{"key": "env", "key_uid": Uuid::from_u128(1), "values": []}]);
    let title = |title: &str| json!({"title": title, "formula": "true"});
    let line = ConditionError::Line.to_string();
    let other = "it is not the JSON this request takes";
    for (condition, why) in [
        (json!(null), other),
        (json!({}), other),
        (json!({"title": "x"}), other),
        (json!({"formula": "true", "tags": tags}), other),
        (json!({"formula": "true", "expires": 1}), other),
        (title(&"t".repeat(65)), "condition.title must have"),
        (title("a\u{202E}b"), "condition.title must have"),
        (formula("true\n"), &line),
        (formula("true\t|| false"), &line),
        (formula(""), "between 1 and 1024 bytes"),
        (formula(&"a".repeat(1025)), "between 1 and 1024 bytes"),
        (formula(&"(".repeat(25)), "nested more than 24 deep"),
        (formula("0x1f == 1"), "a number that a letter touches"),
    ] {
        for (on, is_rule) in PLACES {
            let got = e
                .by_admin(new_under(&on(), is_rule, condition.clone()))
                .await;
            refused(got, 400, why);
            // Beside the spec it is no field at all.
            let (uri, mut body) = new(&on(), is_rule, "eve");
            body["condition"] = condition.clone();
            refused(e.by_admin((uri, body)).await, 400, other);
        }
    }
    assert_eq!(program.asked(), Vec::<Value>::new());

    for (text, why) in [
        ("fails syntax", "is not a formula in CEL, at character 3"),
        ("fails unknown_name", "reads resource.tags and request.time"),
        ("fails type", "is not true or false"),
        ("fails not_allowed", "timestamp('2027-01-31T00:00:00Z')"),
        ("fails too_complex", "is too long or too deep"),
        ("fails other", "cannot be used"),
        ("true || deep", "is too long or too deep"),
        (
            "resource.tags.tier == 'gold'",
            "names the tag key \"tier\", which orgs/acme does not have",
        ),
        (
            "resource.tags.No_Name == 'gold'",
            "names the tag key \"No_Name\", which orgs/acme does not have",
        ),
        (
            "resource.tags.env == 'Prod'",
            "names the value \"Prod\", which orgs/acme/tagKeys/env does not have",
        ),
    ] {
        for (on, is_rule) in PLACES {
            let got = e.by_admin(new_under(&on(), is_rule, formula(text))).await;
            refused(got, 400, why);
        }
    }
    e.put(ENV_KEY, json!({"v": 9})).await;
    for (on, is_rule) in PLACES {
        let got = e
            .by_admin(new_under(&on(), is_rule, formula(IS_PROD)))
            .await;
        refused(
            got,
            400,
            "orgs/acme/tagKeys/env has a record that cannot be read",
        );
    }
    assert_eq!(e.stored().await, 0);
    e.store.shutdown().await.unwrap();
}

/// Without the program, or when it had no time, a condition is not saved: `503`, to come again. What
/// has one can be listed and taken away all the same. A side that has no program refuses it for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_is_saved_only_when_the_program_answers() {
    let (mut e, program, _) = env().await;
    for (on, is_rule) in PLACES {
        let asked = new_under(&on(), is_rule, formula("fails too_slow"));
        refused(e.by_admin(asked).await, 503, "nothing was made");
    }
    let mut made = Vec::new();
    for (on, is_rule) in [(org(), false), (web(), false), (web(), true)] {
        let v = e.saves(new_under(&on, is_rule, formula(IS_PROD))).await;
        let id = v["metadata"]["uid"].as_str().unwrap();
        made.push(match is_rule {
            true => format!("{RULES}/r"),
            false => format!("{}/{id}", new(&on, false, "").0),
        });
    }
    drop(program);
    for (formulas, status, why) in [
        (
            crate::Formulas::at("none".into(), e._dir.path().join("none")),
            503,
            "nothing was made",
        ),
        (crate::Formulas::default(), 400, "have no conditions"),
    ] {
        e.st.formulas = formulas;
        for (on, is_rule) in PLACES {
            let mut asked = new_under(&on(), is_rule, formula(IS_PROD));
            if is_rule {
                asked.0 = "/v1/orgs/acme/denyRules?deny_rule_id=other";
            }
            refused(e.by_admin(asked).await, status, why);
        }
    }
    assert_eq!(e.stored().await, 3);
    for uri in made {
        e.does("GET", &uri, json!({})).await;
        e.does("DELETE", &uri, json!({})).await;
    }
    assert_eq!(e.stored().await, 0);
    e.store.shutdown().await.unwrap();
}

/// A tag that is deleted, by its value or with its key, once the save has read it is not named by what
/// is saved, and one made again under its name meanwhile is named as the new one. The other order: a
/// condition saved once the delete has looked for one keeps its tag.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_and_a_condition_that_names_it_do_not_miss_each_other() {
    let value = format!("{ENV}/values/prod");
    for (on, is_rule) in PLACES {
        for uri in [&value[..], ENV] {
            let (e, _program, _) = env().await;
            let (uri_of, body) = new_under(&on(), is_rule, formula(IS_PROD));
            let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
            let deleted = async {
                reached.await.unwrap();
                e.does("DELETE", uri, json!({})).await;
                drop(go);
            };
            let asked = ("POST", uri_of, body.clone());
            let (status, v) = e.call_beside(Roles::default(), asked, deleted).await;
            assert_eq!(status, 400, "{uri_of}, {uri}: {v}");
            assert!(v.contains("does not have"), "{v}");
            assert_eq!(e.stored().await, 0);
            e.store.shutdown().await.unwrap();

            // Read by the search after the rules and the organization's role bindings.
            let (e, _program, env) = self::env().await;
            testing::write_project(&e.store, "acme", "old").await;
            let old = Scope::Project {
                org: Name::new("acme").unwrap(),
                project: Name::new("old").unwrap(),
            };
            e.tagged(&old, &env, "prod", Some(Uuid::from_u128(80)))
                .await;
            let (reached, go) = e.store.pause_after_next_get(state_key(&old).unwrap());
            let saved = async {
                reached.await.unwrap();
                e.saves((uri_of, body)).await;
                drop(go);
            };
            let asked = ("DELETE", uri, json!({}));
            let (status, v) = e.call_beside(Roles::default(), asked, saved).await;
            assert_eq!(status, 400, "{uri_of}, {uri}: {v}");
            assert!(v.contains("is named in the conditions of"), "{v}");
            assert_eq!(e.does("GET", ENV, json!({})).await, env);
            e.store.shutdown().await.unwrap();
        }

        let (e, _program, was) = env().await;
        let (uri, body) = new_under(&on(), is_rule, formula(IS_PROD));
        let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
        let made_again = async {
            reached.await.unwrap();
            e.does("DELETE", ENV, json!({})).await;
            e.does("POST", KEYS, env_key()).await;
            drop(go);
        };
        let asked = ("POST", uri, body);
        let (status, v) = e.call_beside(Roles::default(), asked, made_again).await;
        assert_eq!(status, 200, "{v}");
        let named = &parsed(&v)["spec"]["condition"]["tags"][0]["key_uid"];
        assert_ne!(*named, was["uid"]);
        assert_eq!(*named, e.does("GET", ENV, json!({})).await["uid"]);
        e.store.shutdown().await.unwrap();
    }
}

/// A rule that reads a project's own tag, saved between the look of the project's delete and its mark,
/// keeps the project; once the delete has marked it, or its organization, nothing is saved on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_saved_while_its_project_is_deleted_keeps_it_or_is_refused() {
    let (e, _program, _) = env().await;
    let tag = json!({"key": "env", "value": "prod"});
    e.does("POST", WEB_TAGS, tag).await;
    let uid = uid(&e.store, &web()).await;
    let delete = format!("/v1/orgs/acme/projects/web?uid={uid}");
    // Read after the tags and the rules.
    let suspension = crate::tenancy::delete::suspension_key(&web()).unwrap();
    let (reached, go) = e.store.pause_after_next_get(suspension);
    let saved = async {
        reached.await.unwrap();
        e.saves(new_under(&org(), true, formula(IS_PROD))).await;
        drop(go);
    };
    let asked = ("DELETE", &delete[..], json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, saved).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("take them off first: env"), "{v}");
    e.does("DELETE", &format!("{RULES}/r"), json!({})).await;

    let (reached, go) = e.store.pause_after_next_put(at(WEB_STATE));
    let refused_now = async {
        reached.await.unwrap();
        for is_rule in [true, false] {
            let got = e
                .by_admin(new_under(&web(), is_rule, formula(IS_PROD)))
                .await;
            refused(got, 400, "is being deleted");
        }
        drop(go);
    };
    let asked = ("DELETE", &delete[..], json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, refused_now).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.stored().await, 0);
    e.store.shutdown().await.unwrap();
}

/// A role binding with a condition on a project puts the organization's state key again, by which a
/// delete of its tag finds it; one without does not, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conditional_role_binding_on_a_project_moves_the_organization_s_state_key() {
    let (e, _program, _) = env().await;
    let (org_before, web_before) = (e.state(&org()).await, e.state(&web()).await);
    e.saves(new(&web(), false, "vic")).await;
    let web_then = e.state(&web()).await;
    assert_eq!(e.state(&org()).await, org_before);
    assert!(web_then.revision > web_before.revision);
    e.saves(new_under(&web(), false, formula(IS_PROD))).await;
    let (org_now, web_now) = (e.state(&org()).await, e.state(&web()).await);
    assert_eq!(org_now.value, org_before.value);
    assert_eq!(web_now.value, web_before.value);
    assert!(org_now.revision > org_before.revision && web_now.revision > web_then.revision);
    e.store.shutdown().await.unwrap();
}

/// A role is given once more under another formula, or without one; under the same formula it is there
/// already, whatever its title, and the answer names it to who sent the request again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_once_under_each_formula() {
    let (e, _program, _) = env().await;
    for on in [org(), web()] {
        let first = e.saves(new_under(&on, false, formula(IS_PROD))).await;
        for other in ["resource.tags.env == 'dev'", "yes"] {
            e.saves(new_under(&on, false, formula(other))).await;
        }
        e.saves(new(&on, false, "eve")).await;
        let titled = json!({"title": "Again", "formula": IS_PROD});
        let (status, v) = e.by_admin(new_under(&on, false, titled)).await;
        assert_eq!(status, 409, "{v}");
        let detail = &v["error"]["details"][0];
        assert_eq!(detail["reason"], "ROLE_ALREADY_GIVEN");
        assert_eq!(detail["metadata"]["role_binding"], first["metadata"]["uid"]);
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains(", with a condition already exists"), "{said}");
        assert_eq!(e.ids(&on).await.len(), 4);
    }
    e.store.shutdown().await.unwrap();
}

/// A node has 32 role bindings with a condition at most, and 16 KiB of conditions: one more is refused,
/// and one without a condition is made. When one of them goes, another has its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_has_so_many_conditions() {
    let (e, _program, _) = env().await;
    for on in [org(), web()] {
        let of = |i: usize| new_under(&on, false, formula(&format!("yes {i}")));
        for i in 0..MAX_CONDITIONS_PER_NODE {
            e.saves(of(i)).await;
        }
        let why = format!(
            "there are 32 role bindings with a condition on {}",
            path(&on)
        );
        refused(e.by_admin(of(32)).await, 400, &why);
        e.saves(new(&on, false, "vic")).await;
        let first = e.ids(&on).await.remove(0);
        let uri = format!("{}/{first}", new(&on, false, "").0);
        e.does("DELETE", &uri, json!({})).await;
        e.saves(of(32)).await;
    }
    e.store.shutdown().await.unwrap();

    let (e, _program, _) = env().await;
    let long = |i: usize| format!("yes {i:0>1000}");
    let mut stored = 0;
    let got = loop {
        let got = e
            .by_admin(new_under(&web(), false, formula(&long(stored))))
            .await;
        if got.0 != 200 {
            break got;
        }
        stored += 1;
    };
    refused(
        got,
        400,
        "would take more than 16384 bytes on orgs/acme/projects/web",
    );
    assert!(
        (10..MAX_CONDITION_BYTES_PER_NODE / 1000).contains(&stored),
        "{stored}"
    );
    e.saves(new_under(&web(), false, formula("yes"))).await;
    e.store.shutdown().await.unwrap();
}

/// From the save to the refusal: what is saved counts from the next request on. A role for one value
/// gives nothing on a project without the tag, and a rule for one value refuses there; so it is on a
/// project that is made again and has none of the first one's tags.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_condition_counts_and_a_project_without_the_tag_is_kept_safe() {
    let (e, _program, _) = env().await;
    e.grant(&org(), "editor", "ada").await;
    let tag = |value: &str| json!({"key": "env", "value": value});
    let creates = async |n: &str| {
        let uri = format!("{NETWORKS}?network_id={n}");
        e.sends_as("ada", "POST", &uri, network()).await.0
    };
    e.does("POST", WEB_TAGS, tag("dev")).await;
    assert_eq!(e.reads("eve").await.0, 403);
    let is_dev = formula("resource.tags.env == 'dev'");
    e.saves(new_under(&org(), false, is_dev)).await;
    e.saves(new_under(&org(), true, formula(IS_PROD))).await;
    assert_eq!((e.reads("eve").await.0, creates("n1").await), (200, 200));
    e.does("POST", WEB_TAGS, tag("prod")).await;
    assert_eq!((e.reads("eve").await.0, creates("n2").await), (403, 403));

    e.does("DELETE", &format!("{WEB_TAGS}/env"), json!({}))
        .await;
    assert_eq!((e.reads("eve").await.0, creates("n3").await), (403, 403));
    e.does("DELETE", &format!("{NETWORKS}/n1"), json!({})).await;
    let uid = uid(&e.store, &web()).await;
    let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
    e.does("DELETE", &uri, json!({})).await;
    testing::write_project(&e.store, "acme", "web").await;
    assert_eq!((e.reads("eve").await.0, creates("n4").await), (403, 403));
    // The organization's own tag is every project's that has none of the key.
    e.does("POST", "/v1/orgs/acme/tagBindings", tag("dev"))
        .await;
    assert_eq!((e.reads("eve").await.0, creates("n5").await), (200, 200));
    e.store.shutdown().await.unwrap();
}

/// Who may not make role bindings or rules, and who may make role bindings but does not hold what the
/// role gives, is refused before the program is asked anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_may_not_save_is_refused_before_any_check() {
    let (e, program, _) = env().await;
    e.grant(&org(), "viewer", "vic").await;
    e.grant(&org(), "granter", "greg").await;
    for (on, is_rule) in PLACES {
        for who in ["vic", "greg"] {
            let (uri, body) = new_under(&on(), is_rule, formula("fails syntax"));
            let who = As(e.user(who).0, with_granter());
            let (status, v) = e.says(who, ("POST", uri, body)).await;
            assert_eq!(status, 403, "{uri}: {v}");
        }
    }
    assert_eq!(program.asked(), Vec::<Value>::new());
    // It is asked for who may.
    for (on, is_rule) in PLACES {
        let asked = new_under(&on(), is_rule, formula("fails syntax"));
        refused(e.by_admin(asked).await, 400, "is not a formula in CEL");
    }
    assert_eq!(program.asked().len(), PLACES.len());
    assert_eq!(e.stored().await, 2);
    e.store.shutdown().await.unwrap();
}

/// Of two saves that both found the last place of a node free, one has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_saves_do_not_both_get_the_last_place() {
    for on in [org(), web()] {
        let (e, _program, _) = env().await;
        for i in 1..MAX_CONDITIONS_PER_NODE {
            let condition = formula(&format!("yes {i}"));
            e.saves(new_under(&on, false, condition)).await;
        }
        let (uri, body) = new_under(&on, false, formula(IS_PROD));
        // Read after the node's role bindings.
        let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
        let other = async {
            reached.await.unwrap();
            e.saves(new_under(&on, false, formula("yes 0"))).await;
            drop(go);
        };
        let asked = ("POST", uri, body);
        let (status, v) = e.call_beside(Roles::default(), asked, other).await;
        assert_eq!(status, 400, "{v}");
        let why = "there are 32 role bindings with a condition";
        assert!(v.contains(why), "{v}");
        assert_eq!(e.ids(&on).await.len(), MAX_CONDITIONS_PER_NODE);
        e.store.shutdown().await.unwrap();
    }
}

/// However many conditions an organization saves at once, it goes on having its own judged: their
/// checks have one turn between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn saves_leave_a_turn_for_the_decisions_of_their_organization() {
    let mut e = Env::new().await;
    let held = Arc::new(Held::default());
    let (gate, opens) = (held.clone(), Opens(held.clone()));
    let program = e.judged_by(move |r| {
        if r["op"] == "check" {
            gate.wait();
        }
        knows_tags(r)
    });
    e.grant_under(&org(), "viewer", "vic", cond("yes")).await;
    let e = &e;
    let saves = (0..4).map(|i| {
        let asked = new_under(&org(), false, formula(&format!("yes {i}")));
        async move { e.saves(asked).await }
    });
    let saves = futures_util::future::join_all(saves);
    let judged = async {
        while program.asked().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for _ in 0..3 {
            assert_eq!(e.reads("vic").await.0, 200);
        }
        let checks = program.asked().into_iter().filter(|r| r["op"] == "check");
        assert_eq!(checks.count(), 1);
        drop(opens);
    };
    tokio::join!(saves, judged);
    e.store.shutdown().await.unwrap();
}

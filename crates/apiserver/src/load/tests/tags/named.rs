//! What the condition of a deny rule or of a role binding names is not deleted under it (#559). These
//! write the records themselves; the same with a request that saves one is in `conditions/saved.rs`.

use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_api::tenancy::State as Life;

use super::*;
use crate::load::tests::grants::WEB_STATE;
use crate::load::tests::rules::rule_key;

const BINDING: &str = "018f0000-0000-7000-8000-00000000000a";

/// A condition that names the tag key `key` and its value `value`, or no value.
pub(in crate::load::tests) fn naming(key: &Value, value: Option<&str>) -> Value {
    let values = key["values"].as_array().into_iter().flatten();
    let values = values.filter(|v| Some(v["name"].as_str().unwrap()) == value);
    let values = values.map(|v| json!({"name": v["name"], "uid": v["uid"]}));
    json!({"title": "", "formula": {
        "env": "condition/1", "text": "true",
        "tags": [{
            "key": key["name"], "key_uid": key["uid"], "values": values.collect::<Vec<_>>(),
        }],
    }})
}

fn in_acme(project: &str) -> Scope {
    Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new(project).unwrap(),
    }
}

impl Env {
    pub(in crate::load::tests) async fn rule_naming(
        &self,
        on: &Scope,
        name: &str,
        condition: Value,
    ) {
        let mut rule = self.rule_on(on, name).await;
        rule["condition"] = condition;
        self.put_rule(name, rule.to_string().into_bytes()).await;
    }

    /// The role binding [`BINDING`] on `on`, for the object that is there or an `earlier` one.
    async fn binding_naming(&self, on: &Scope, condition: Value, earlier: Option<Uuid>) {
        let node = match earlier {
            Some(uid) => uid,
            None => uid(&self.store, on).await,
        };
        let id = BINDING.parse().unwrap();
        let mut binding = grant(id, on, Some(node), "viewer", "vic");
        binding["condition"] = condition;
        let (key, value) = (binding_at(on), binding.to_string().into_bytes());
        self.moves(&org(), vec![Operation::Put { key, value }])
            .await;
    }

    /// The administrator's key deletes the project `web`.
    async fn deletes_web(&self) -> (StatusCode, Value) {
        let uid = uid(&self.store, &web()).await;
        let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
        self.key("DELETE", &uri, json!({})).await
    }

    async fn web_is_active(&self) -> bool {
        let state = self.store.get(&state_key(&web()).unwrap()).await.unwrap();
        state.is_some_and(|v| read_state(&web(), &v).unwrap().state == Life::Active)
    }
}

fn binding_at(on: &Scope) -> Key {
    at(&format!(
        "iam/{}/bindings/{BINDING}",
        on.segments().join("/")
    ))
}

/// A key and a value that a condition names stay, attached or not, until the rule or the role binding
/// is gone; a value that it does not name goes. The refusal says which it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_that_a_condition_names_is_not_deleted() {
    for on in [org(), web()] {
        for is_rule in [true, false] {
            let e = Env::new().await;
            let env = e.does("POST", KEYS, env_key()).await;
            let condition = naming(&env, Some("prod"));
            let (stored, says) = if is_rule {
                e.rule_naming(&on, "keep", condition).await;
                let says = "of deny rules, delete those first: orgs/acme/denyRules/keep";
                (at(&rule_key("keep")), says.to_owned())
            } else {
                e.binding_naming(&on, condition, None).await;
                let on_it = on.segments().join("/");
                let says = "of role bindings, delete those first";
                (
                    binding_at(&on),
                    format!("{says}: {on_it}/roleBindings/{BINDING}"),
                )
            };
            for uri in [PROD, ENV] {
                refused(e.key("DELETE", uri, json!({})).await, 400, &says);
            }
            e.does("DELETE", &format!("{VALUES}/dev"), json!({})).await;
            e.moves(&org(), vec![Operation::Delete { key: stored }])
                .await;
            for uri in [PROD, ENV] {
                e.does("DELETE", uri, json!({})).await;
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// Who may delete the tag and not list what names it is refused and not told what does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_names_a_tag_is_said_to_who_may_list_it() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.grant(&org(), "admin", "ada").await;
    e.binding_naming(&web(), naming(&env, None), None).await;
    let mut rule = e.rule_on(&org(), "hide").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["iam.roleBindings.list"]);
    e.put_rule("hide", rule.to_string().into_bytes()).await;
    let (status, v) = e.says(e.user("ada"), ("DELETE", ENV, json!({}))).await;
    assert!(!v.to_string().contains(BINDING), "{v}");
    refused((status, v), 400, "of role bindings, delete those first");
    e.no_rule("hide").await;
    let told = e.says(e.user("ada"), ("DELETE", ENV, json!({}))).await;
    refused(told, 400, BINDING);
    e.store.shutdown().await.unwrap();
}

/// A deny rule that cannot be read may name the tag, and holds it back, as do more rules than there
/// can be. A role binding that cannot be read, or of an earlier object of the name, gives nothing, and
/// does not. Nor does a formula that names an earlier key of the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_is_held_back_by_what_may_count_alone() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.put(&rule_key("damaged"), json!({"v": 9, "text": "secret-text"}))
        .await;
    for uri in [PROD, ENV] {
        let (status, v) = e.key("DELETE", uri, json!({})).await;
        assert!(!v.to_string().contains("secret-text"), "{v}");
        let says = "orgs/acme/denyRules/damaged cannot be read: delete it first";
        refused((status, v), 400, says);
    }
    e.no_rule("damaged").await;
    let name = |i| format!("r{i}");
    for i in 0..=MAX_DENY_RULES_PER_ORGANIZATION {
        e.rule(&org(), &name(i)).await;
    }
    let got = e.key("DELETE", PROD, json!({})).await;
    refused(got, 400, "has more than 32 deny rules");
    for i in 0..=MAX_DENY_RULES_PER_ORGANIZATION {
        e.no_rule(&name(i)).await;
    }

    e.binding_naming(
        &web(),
        naming(&env, Some("prod")),
        Some(Uuid::from_u128(80)),
    )
    .await;
    e.put(binding_at(&org()).as_str(), json!({"v": 9})).await;
    let mut earlier = env.clone();
    earlier["uid"] = json!(Uuid::from_u128(81));
    e.rule_naming(&org(), "earlier", naming(&earlier, Some("prod")))
        .await;
    for uri in [PROD, ENV] {
        e.does("DELETE", uri, json!({})).await;
    }
    e.store.shutdown().await.unwrap();
}

/// Of a key that cannot be read the name alone is known: it stays while a condition names a key so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_key_that_cannot_be_read_is_looked_for_by_its_name() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    let mut tier = named("tier");
    tier["values"] = json!([named("gold")]);
    let tier = e.does("POST", KEYS, tier).await;
    e.put(ENV_KEY, json!({"v": 9})).await;
    e.rule_naming(&org(), "other", naming(&tier, None)).await;
    e.rule_naming(&org(), "keep", naming(&env, None)).await;
    let got = e.key("DELETE", ENV, json!({})).await;
    refused(got, 400, "delete those first: orgs/acme/denyRules/keep");
    e.no_rule("keep").await;
    e.does("DELETE", ENV, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// A condition stored once the delete of a tag that it names has looked for one: the delete looks
/// again, by the organization's state key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_stored_while_its_tag_is_deleted_keeps_it() {
    for uri in [PROD, ENV] {
        for is_rule in [true, false] {
            let e = Env::new().await;
            let env = e.does("POST", KEYS, env_key()).await;
            let condition = naming(&env, Some("prod"));
            // Its project is read once the rules were, and with it all the role bindings.
            testing::write_project(&e.store, "acme", "old").await;
            let old = in_acme("old");
            let earlier = Some(Uuid::from_u128(80));
            e.binding_naming(&old, condition.clone(), earlier).await;
            let (reached, go) = e.store.pause_after_next_get(state_key(&old).unwrap());
            let stored = async {
                reached.await.unwrap();
                if is_rule {
                    e.rule_naming(&org(), "late", condition).await;
                } else {
                    e.binding_naming(&web(), condition, None).await;
                }
                drop(go);
            };
            let asked = ("DELETE", uri, json!({}));
            let (status, v) = e.call_beside(Roles::default(), asked, stored).await;
            assert_eq!(status, 400, "{v}");
            assert!(v.contains("is named in the conditions of"), "{v}");
            assert_eq!(e.does("GET", ENV, json!({})).await, env);
            e.store.shutdown().await.unwrap();
        }
    }
}

/// Q746: a project with a tag of its own that a deny rule on it or on its organization reads is not
/// deleted, whichever value the rule names, until the tag is taken off. The refusal names the tag, and
/// writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_whose_own_tag_a_deny_rule_reads_is_not_deleted() {
    for on in [org(), web()] {
        let e = Env::new().await;
        let env = e.does("POST", KEYS, env_key()).await;
        e.does("POST", WEB_TAGS, tag("env", "dev")).await;
        e.rule_naming(&on, "prod", naming(&env, Some("prod"))).await;
        let before = e.state(&web()).await;
        let says = "orgs/acme/projects/web has tags that deny rules read, take them off first: env";
        refused(e.deletes_web().await, 400, says);
        assert_eq!(e.state(&web()).await, before);
        e.does("DELETE", &format!("{WEB_TAGS}/env"), json!({}))
            .await;
        assert_eq!(e.deletes_web().await.0, 200);
        e.store.shutdown().await.unwrap();
    }
}

/// What does not count for it: a tag that the project has from its organization, one that only a rule
/// on another project, a role binding or nobody reads, and what an earlier project of the name had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_is_kept_only_for_a_tag_of_its_own_that_a_rule_reads() {
    for case in ["inherited", "other project", "binding", "nobody", "earlier"] {
        let e = Env::new().await;
        testing::write_project(&e.store, "acme", "shop").await;
        let env = e.does("POST", KEYS, env_key()).await;
        let tier = e.does("POST", KEYS, named("tier")).await;
        let reads = naming(&env, None);
        let tags = if case == "inherited" {
            ACME_TAGS
        } else {
            WEB_TAGS
        };
        e.does("POST", tags, tag("env", "prod")).await;
        match case {
            "inherited" => e.rule_naming(&org(), "r", reads).await,
            "other project" => e.rule_naming(&in_acme("shop"), "r", reads).await,
            "binding" => e.binding_naming(&org(), reads, None).await,
            "nobody" => e.rule_naming(&org(), "r", naming(&tier, None)).await,
            _ => {
                let earlier = Some(Uuid::from_u128(80));
                e.tagged(&web(), &env, "prod", earlier).await;
                e.rule_naming(&org(), "r", reads).await;
            }
        }
        let (status, v) = e.deletes_web().await;
        assert_eq!(status, 200, "{case}: {v}");
        e.store.shutdown().await.unwrap();
    }
}

/// A rule that cannot be read, and more rules than there can be, may read any tag of the project; tags
/// that cannot be read may be the one that a rule reads. Where there is nothing on the other side,
/// neither keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_is_kept_when_nobody_can_tell_whether_a_rule_reads_its_tag() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "dev")).await;
    e.put(&rule_key("damaged"), json!({"v": 9})).await;
    let says = "orgs/acme/denyRules/damaged cannot be read: delete it first";
    refused(e.deletes_web().await, 400, says);
    e.no_rule("damaged").await;
    let name = |i| format!("r{i}");
    for i in 0..=MAX_DENY_RULES_PER_ORGANIZATION {
        e.rule(&org(), &name(i)).await;
    }
    refused(e.deletes_web().await, 400, "has more than 32 deny rules");
    for i in 0..=MAX_DENY_RULES_PER_ORGANIZATION {
        e.no_rule(&name(i)).await;
    }
    e.put(&tags_of(&web()), json!({"v": 9})).await;
    e.rule_naming(&org(), "prod", naming(&env, None)).await;
    let says = "/projects/web/tagBindings?all=true";
    refused(e.deletes_web().await, 400, says);
    e.no_rule("prod").await;
    assert_eq!(e.deletes_web().await.0, 200);
    e.store.shutdown().await.unwrap();

    let e = Env::new().await;
    e.put(&rule_key("damaged"), json!({"v": 9})).await;
    assert_eq!(e.deletes_web().await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// A tag attached, or a rule made, between the look of a project's delete and its mark: the delete
/// looks again, by the organization's state key, and marks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_or_a_rule_made_before_the_mark_keeps_the_project() {
    for is_rule in [true, false] {
        let e = Env::new().await;
        let env = e.does("POST", KEYS, env_key()).await;
        let reads = naming(&env, None);
        if is_rule {
            e.does("POST", WEB_TAGS, tag("env", "prod")).await;
        } else {
            e.rule_naming(&org(), "prod", reads.clone()).await;
        }
        let uid = uid(&e.store, &web()).await;
        // Read after the tags and the rules.
        let suspension = crate::tenancy::delete::suspension_key(&web()).unwrap();
        let (reached, go) = e.store.pause_after_next_get(suspension);
        let made = async {
            reached.await.unwrap();
            if is_rule {
                e.rule_naming(&org(), "prod", reads).await;
            } else {
                e.does("POST", WEB_TAGS, tag("env", "prod")).await;
            }
            drop(go);
        };
        let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
        let asked = ("DELETE", &uri[..], json!({}));
        let (status, v) = e.call_beside(Roles::default(), asked, made).await;
        assert_eq!(status, 400, "{v}");
        assert!(v.contains("take them off first: env"), "{v}");
        assert!(e.web_is_active().await);
        e.store.shutdown().await.unwrap();
    }
}

/// After the mark, the delete came first: a rule made then does not stop it, and no tag is attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_made_after_the_mark_does_not_stop_the_delete() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "prod")).await;
    let uid = uid(&e.store, &web()).await;
    let (reached, go) = e.store.pause_after_next_put(at(WEB_STATE));
    let made = async {
        reached.await.unwrap();
        e.rule_naming(&org(), "late", naming(&env, None)).await;
        let got = e.key("POST", WEB_TAGS, tag("env", "dev")).await;
        refused(got, 400, "is being deleted");
        drop(go);
    };
    let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
    let asked = ("DELETE", &uri[..], json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, made).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.value(WEB_STATE).await, None);
    e.store.shutdown().await.unwrap();
}

/// Two deletes at once: a rule made after the mark of the first is seen by the second, which puts the
/// project back. The first then ends nothing, and says that the project changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_put_back_by_another_delete_is_not_ended() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "prod")).await;
    let uid = uid(&e.store, &web()).await;
    let ended = torngat_seam::project_key::key(uid).unwrap();
    let (reached, go) = e.store.pause_after_next_put(at(WEB_STATE));
    let second = async {
        reached.await.unwrap();
        e.rule_naming(&org(), "late", naming(&env, None)).await;
        assert!(!e.web_is_active().await);
        refused(e.deletes_web().await, 400, "take them off first: env");
        assert!(e.web_is_active().await);
        drop(go);
    };
    let uri = format!("/v1/orgs/acme/projects/web?uid={uid}");
    let asked = ("DELETE", &uri[..], json!({}));
    let (status, v) = e.call_beside(Roles::default(), asked, second).await;
    assert_eq!(status, 409, "{v}");
    assert!(v.contains("changed: read it again"), "{v}");
    assert!(e.web_is_active().await);
    assert!(e.store.get(&ended).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

/// A delete cut after its mark and sent again, when a rule reads the project's tag by then: the
/// project is active again with its tag, and its key was not destroyed. Without the rule it ends, and
/// its key does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_delete_sent_again_puts_a_project_back_that_a_rule_keeps() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "prod")).await;
    let uid = uid(&e.store, &web()).await;
    let ended = torngat_seam::project_key::key(uid).unwrap();
    let tags = e.value(&tags_of(&web())).await;
    change_state(&e.st, &web(), uid, Meanwhile::DeleteBegan).await;
    e.rule_naming(&org(), "prod", naming(&env, None)).await;
    refused(e.deletes_web().await, 400, "take them off first: env");
    assert!(e.web_is_active().await);
    assert_eq!(e.value(&tags_of(&web())).await, tags);
    assert!(e.store.get(&ended).await.unwrap().is_none());

    e.no_rule("prod").await;
    change_state(&e.st, &web(), uid, Meanwhile::DeleteBegan).await;
    assert_eq!(e.deletes_web().await.0, 200);
    assert!(e.store.get(&ended).await.unwrap().is_some());
    e.store.shutdown().await.unwrap();
}

//! Who sets the limits of a project (#145): the permission is asked on the organization, and then on the
//! project too.

use super::custom::give_own;
use super::grants::{ACME, WEB, parsed};
use super::*;
use crate::auth::proof::let_in_as;

const QUOTA: &str = "/v1/orgs/acme/projects/web/quota";
const LIMITS_KEY: &str = "quotas/projects/acme/web";
const SETS: &[&str] = &["tenancy.projectQuotas.update"];

impl Env {
    /// The limits `{"networks": 3}`, on the condition of what is there now.
    async fn limits(&self) -> Value {
        let now = self.call(Roles::default(), "GET", QUOTA, json!({})).await;
        assert_eq!(now.0, StatusCode::OK, "{}", now.2);
        json!({"limits": {"networks": 3}, "etag": parsed(&now.2)["etag"]})
    }

    /// Whether `who` sets the limits of `web` and takes them off: the status of both, which is one, and
    /// what the last says. A refusal leaves them as they are.
    async fn sets(&self, who: &str) -> (u16, String) {
        let before = self.web_limits().await;
        let put = self.limits().await;
        let put = self.call(self.user(who), "PUT", QUOTA, put).await;
        let gone = self.call(self.user(who), "DELETE", QUOTA, json!({})).await;
        assert_eq!(put.0, gone.0, "{who}: {}, {}", put.2, gone.2);
        if put.0 != StatusCode::OK {
            assert_eq!(self.web_limits().await, before, "{who}");
        }
        (gone.0.as_u16(), gone.2)
    }

    async fn web_limits(&self) -> Option<Vec<u8>> {
        let limits = self.store.get(&at(LIMITS_KEY)).await.unwrap();
        limits.map(|v| v.value)
    }
}

/// Who runs a project reads its limits and may not lift them, and is told who does. Who has the permission
/// from a role on the organization sets them, its own roles among them; such a role on the project gives
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limits_of_a_project_are_set_from_the_organization() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    e.grant(&org(), "editor", "edd").await;
    e.grant(&web(), "admin", "pat").await;
    e.role("caps", 1, SETS).await;
    e.give_own(ACME, "caps", "cat").await;
    e.give_own(WEB, "caps", "dan").await;
    for (who, want) in [
        ("ann", 200),
        ("cat", 200),
        ("edd", 403),
        ("pat", 403),
        ("dan", 403),
    ] {
        let (status, said) = e.sets(who).await;
        assert_eq!(status, want, "{who}: {said}");
        let told = said.contains("an administrator of the organization sets the limits");
        assert_eq!(told, want == 403, "{who}: {said}");
    }
    let read = e.call(e.user("pat"), "GET", QUOTA, json!({})).await;
    assert_eq!(read.0, StatusCode::OK, "{}", read.2);
    // Such a role is given like any other: the permission is of none of the classes that are kept back.
    let (status, _, made) = e
        .call(e.user("ann"), "POST", ACME, give_own("caps", "eve"))
        .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    e.store.shutdown().await.unwrap();
}

/// Who changes the limits and may not read them, by their role or by a deny rule on the project, changes
/// them and is told these alone: not what the project holds, nor what of it is too much, nor the limits of
/// its organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_may_not_read_a_quota_is_told_none_of_it_after_a_change() {
    let e = Env::filled().await;
    e.grant(&org(), "admin", "ann").await;
    e.role("caps", 1, SETS).await;
    e.give_own(ACME, "caps", "cat").await;
    let told = async |who: &str, reads: bool| {
        for (method, limits) in [("PUT", json!({"networks": 0})), ("DELETE", json!({}))] {
            let mut body = e.limits().await;
            body["limits"] = limits.clone();
            let (status, _, said) = e.call(e.user(who), method, QUOTA, body).await;
            assert_eq!(status, StatusCode::OK, "{who} {method}: {said}");
            let said = parsed(&said);
            assert_eq!(said["limits"], limits, "{who} {method}: {said}");
            assert!(said["etag"].is_string(), "{who} {method}: {said}");
            for (field, there) in [
                ("usage", reads),
                ("organization_limits", reads),
                ("over", reads && method == "PUT"),
            ] {
                let is = said.get(field).is_some();
                assert_eq!(is, there, "{who} {method} {field}: {said}");
            }
        }
    };
    told("ann", true).await;
    let read = e.call(e.user("cat"), "GET", QUOTA, json!({})).await;
    assert_eq!(read.0, StatusCode::FORBIDDEN, "{}", read.2);
    told("cat", false).await;

    let mut rule = e.rule_on(&web(), "unread").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["tenancy.projectQuotas.get"]);
    e.put_rule("unread", rule.to_string().into_bytes()).await;
    told("ann", false).await;
    e.no_rule("unread").await;
    told("ann", true).await;
    e.store.shutdown().await.unwrap();
}

/// A suspension or a deny rule that is made after the request was let in and before its write refuses it too,
/// on the organization and on the project, which the route itself does not ask about: the limits stay as
/// they were. A change there that takes nothing from who asks does not refuse it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_or_a_rule_made_meanwhile_keeps_the_limits_of_a_project() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    let first = e.limits().await;
    let first = e.call(e.user("ann"), "PUT", QUOTA, first).await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    let before = e.web_limits().await;
    assert!(before.is_some());
    // The answer to `method`, during which `what` is made on `on`.
    let changed = async |method: &str, what: &str, on: &Scope| {
        let asked = match method {
            "PUT" => Some(serde_json::from_value(e.limits().await).unwrap()),
            _ => None,
        };
        let sets = Permission::TenancyProjectQuotasUpdate;
        let by = let_in_as(&e.st, e.user("ann"), sets, &org()).await.unwrap();
        // The suspension's uid.
        let made = std::cell::RefCell::new(Vec::new());
        let between = async || {
            let mut suspension = String::new();
            match what {
                "rule" => e.rule(on, "kept").await,
                "nothing" => e.moves(on, Vec::new()).await,
                level => suspension = e.suspension_to(on, level).await,
            }
            made.borrow_mut().push(suspension);
        };
        let of = ("acme".to_owned(), "web".to_owned());
        let answer = crate::quotas::change(e.st.clone(), by, of, asked, between).await;
        let [made] = <[String; 1]>::try_from(made.into_inner()).unwrap();
        (answer.map(drop), made)
    };
    for on in [web(), org()] {
        for method in ["PUT", "DELETE"] {
            for what in super::suspension::LEVELS.into_iter().chain(["rule"]) {
                let case = format!("{method} {what} on {on:?}");
                let (said, made) = changed(method, what, &on).await;
                assert!(said.is_err(), "{case}");
                let said = said.unwrap_err();
                let suspended = matches!(said, ApiError::Suspended { .. });
                assert_eq!(suspended, what != "rule", "{case}: {said:?}");
                match suspended {
                    true => e.resume(&made).await,
                    false => e.no_rule("kept").await,
                }
                let status = axum::response::IntoResponse::into_response(said).status();
                assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
                assert_eq!(e.web_limits().await, before, "{case}");
            }
        }
    }
    for method in ["PUT", "DELETE"] {
        for on in [web(), org()] {
            changed(method, "nothing", &on).await.0.unwrap();
        }
    }
    assert_eq!(e.web_limits().await, None);
    e.store.shutdown().await.unwrap();
}

/// A suspension and a deny rule hold for them wherever they are: on the organization, and on the project,
/// where the route itself does not ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_or_a_rule_on_either_keeps_the_limits_of_a_project() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    for on in [web(), org()] {
        for level in super::suspension::LEVELS {
            let suspension = e.suspension_to(&on, level).await;
            let (status, said) = e.sets("ann").await;
            assert_eq!(status, 403, "{on:?} {level}: {said}");
            assert!(said.contains("SUSPENDED"), "{on:?} {level}: {said}");
            e.resume(&suspension).await;
        }
        assert_eq!(e.sets("ann").await.0, 200, "{on:?}");

        e.rule(&on, "kept").await;
        let (status, said) = e.sets("ann").await;
        assert_eq!(status, 403, "{on:?}: {said}");
        e.no_rule("kept").await;
        assert_eq!(e.sets("ann").await.0, 200, "{on:?}");
    }
    e.store.shutdown().await.unwrap();
}

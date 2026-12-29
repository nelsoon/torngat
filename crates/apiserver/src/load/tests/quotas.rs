//! Who sets the limits of a project (#145): the permission is asked on the organization, and then on the
//! project too.

use super::custom::give_own;
use super::grants::{ACME, WEB, parsed};
use super::*;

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

/// A freeze and a deny rule hold for them wherever they are: on the organization, and on the project,
/// where the route itself does not ask. That one made after the request was let in holds too is what
/// `the_proof_takes_at_most_seven_conditions` says: both state keys are in the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_freeze_or_a_rule_on_either_keeps_the_limits_of_a_project() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    for on in [web(), org()] {
        for level in super::freeze::LEVELS {
            let freeze = e.freeze_to(&on, level).await;
            let (status, said) = e.sets("ann").await;
            assert_eq!(status, 403, "{on:?} {level}: {said}");
            assert!(said.contains("FROZEN"), "{on:?} {level}: {said}");
            e.lift(&freeze).await;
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

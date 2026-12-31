//! Switches: a person of `acme` with a session at `partner`, which both agreed to (`crate::auth::switch`).

mod folders;
mod roles;
pub(super) mod services;

use torngat_api::session::{ORGANIZATION_SESSIONS_FULL, SESSION_ENDED};
use torngat_iam::SessionCount;
use torngat_pki::{SessionToken, SwitchToken};
use torngat_store::Prefix;

use super::super::conditions::{Says, cond};
use super::super::tags::{env_key, named::naming};
use super::bound::REGISTRATION;
use super::exchange::endless;
use super::judged::passes;
use super::session::key_of;
use super::web::{APP, cooked, from};
use super::*;
use crate::auth::exchange::{ARRIVING_IN_ORGANIZATION, MAX_SESSIONS_PER_PERSON};
use crate::auth::switch::{MAX_SWITCHES, clear};
use crate::body_time::{BODY_TIME, SIGN_IN_BODY_TIME};

pub(super) const SWITCHES: &str = "/v1/orgs/acme/sessions:switch";
/// Whose person somebody is there, and their session there.
pub(super) const WHO: &str = "/v1/orgs/partner/whoami";
pub(super) const HERE: &str = "/v1/orgs/partner/sessions/current";
const SITES: &str = "/v1/orgs/partner/projects/web/networks";
const SITE: &str = "/v1/orgs/partner/projects/web/networks/n1";
const SITE_KEY: &str = "network/orgs/partner/projects/web/networks/n1";
/// What each says of the other: `acme` lets its people go, `partner` lets them in.
const LETS_OUT: &str = "/v1/orgs/acme/externalOrganizations/partner";
const LETS_IN: &str = "/v1/orgs/partner/externalOrganizations/acme";
pub(super) const LETS_OUT_KEY: &str = "iam/orgs/acme/outside/partner";
pub(super) const LETS_IN_KEY: &str = "iam/orgs/partner/outside/acme";
const COUNT: &str = "iam/orgs/partner/visits/acme/count";
const ACME_STATE: &str = "tenancy/state/organizations/acme";

fn site() -> Scope {
    Scope::Project {
        org: Name::new("partner").unwrap(),
        project: Name::new("web").unwrap(),
    }
}

fn says(inbound_access: bool, outbound_access: bool) -> Value {
    json!({"inbound_access": inbound_access, "outbound_access": outbound_access})
}

fn ended((status, _, v): &Answered) -> bool {
    *status == 401 && reason(v) == SESSION_ENDED
}

/// What a switch rests on, each ended in the way that its writer does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    SignOut,
    ProviderStopped,
    ProviderChanged,
    LetsOut,
    LetsIn,
    Gone,
}

impl SignedIn {
    /// With `partner`, its project `web` and the network `n1` in it, and the agreement of the two.
    pub(super) async fn agreed() -> Self {
        let s = Self::new().await;
        testing::write_project(&s.e.store, "partner", "web").await;
        let new = format!("{SITES}?network_id=n1");
        s.e.done("POST", &new, network()).await;
        s.agree().await;
        s
    }

    pub(super) async fn agree(&self) {
        self.e.done("PUT", LETS_OUT, says(false, true)).await;
        self.e.done("PUT", LETS_IN, says(true, false)).await;
    }

    /// Each lets the other's people in, and its own go to the other.
    pub(super) async fn agree_both_ways(&self) {
        for uri in [LETS_OUT, LETS_IN] {
            self.e.done("PUT", uri, says(true, true)).await;
        }
    }

    /// The organization `org` has a provider of its own, the same as `acme`'s by its settings.
    async fn provider_at(&self, org: &str) {
        let of = Scope::Organization {
            org: Name::new(org).unwrap(),
        };
        let record = self.record(&of, Uuid::now_v7());
        let key = format!("iam/orgs/{org}/providers/idp");
        self.e.put(&key, record).await;
        // The first sign-in has its keys fetched.
        assert_eq!(self.signs_in_at(org, "first").await.0, 503);
        self.keys.settled().await;
    }

    /// The answer to a sign-in of `subject` at `org`, by the provider that it has.
    async fn signs_in_at(&self, org: &str, subject: &str) -> Answered {
        let mut req = exchange(&self.token(subject));
        *req.uri_mut() = format!("/v1/orgs/{org}/sessions").parse().unwrap();
        self.send(req).await
    }

    /// Asks with the session `token` for one at `to`.
    async fn goes(&self, token: &str, to: &str) -> Answered {
        let body = json!({"organization": to});
        self.send(request("POST", SWITCHES, token, body)).await
    }

    /// The token of a new switch made with the session `token`.
    pub(super) async fn switches(&self, token: &str) -> String {
        let (status, _, v) = self.goes(token, "partner").await;
        assert_eq!(status, 201, "{v}");
        v["token"].as_str().unwrap().to_owned()
    }

    /// Gives `role` on `on` to the user `id` of `acme`'s provider, as a guest.
    pub(super) async fn grant_guest(&self, on: &Scope, role: &str, id: &str) {
        self.grant_guest_under(on, role, id, None).await;
    }

    async fn grant_guest_under(&self, on: &Scope, role: &str, id: &str, condition: Option<Value>) {
        let (binding, of) = (Uuid::now_v7(), uid(&self.e.store, on).await);
        let mut record = grant(binding, on, Some(of), role, id);
        record["principal"]["organization"] = json!("acme");
        record["principal"]["organization_uid"] = json!(self.e.acme);
        if let Some(condition) = condition {
            record["condition"] = condition;
        }
        let key = at(&format!(
            "iam/{}/bindings/{binding}",
            on.segments().join("/")
        ));
        let value = record.to_string().into_bytes();
        let put = Operation::Put { key, value };
        self.e.moves(on, vec![put]).await;
    }

    /// The rule `r` of `partner` on its project, under `condition`: whoever comes from the organization
    /// `from` with the `uid` changes nothing.
    async fn rule_there(&self, (from, from_uid): (&str, Uuid), condition: Value) {
        let mut rule = self.e.rule_on(&site(), "r").await;
        let outside = json!({
            "kind": "outside", "organization": from, "organization_uid": from_uid,
        });
        rule["spec"]["principals"] = json!([outside]);
        rule["condition"] = condition;
        let key = at("iam/orgs/partner/denyrules/r");
        let value = rule.to_string().into_bytes();
        let org = Name::new("partner").unwrap();
        let put = Operation::Put { key, value };
        self.e.moves(&Scope::Organization { org }, vec![put]).await;
    }

    /// The answer to the guest `token`'s change of the network, with `meanwhile` before its write.
    async fn changes(&self, token: &str, meanwhile: impl AsyncFnOnce()) -> (u16, Value) {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let req = request("PATCH", SITE, token, body);
        self.write(req, SITE_KEY, meanwhile).await
    }

    async fn ends(&self, what: End, home: &str) {
        match what {
            End::SignOut => {
                let out = request("DELETE", CURRENT, home, json!(null));
                assert_eq!(self.send(out).await.0, 200);
            }
            End::ProviderStopped => self.change(|r| r["spec"]["disabled"] = json!(true)).await,
            End::ProviderChanged => {
                let other = |r: &mut Value| r["spec"]["max_token_age_seconds"] = json!(3600);
                self.change(other).await;
            }
            End::LetsOut => {
                self.e.done("DELETE", LETS_OUT, json!({})).await;
            }
            End::LetsIn => {
                self.e.done("PUT", LETS_IN, says(false, true)).await;
            }
            End::Gone => self.gone(Vec::new()).await,
        }
    }

    async fn switch_rows(&self) -> usize {
        let all = Prefix::new("iam", ["orgs", "partner", "visits", "acme", "sessions"]).unwrap();
        let (rows, _) = self.e.store.read_prefixes(&[all]).await.unwrap();
        rows.len()
    }

    /// The count says how many there are: how many.
    async fn exact_switches(&self) -> usize {
        let rows = self.switch_rows().await;
        let count = self.e.raw(COUNT).await.value;
        assert_eq!(SessionCount::decode(&count).unwrap().0, rows as u32);
        rows
    }
}

/// A person whose organization and another agreed gets a session there by the one they have. It says who
/// they are and that they are a guest, and does there what a role there gives, and nothing before. It is
/// nobody's anywhere else, and the session at home is none there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_switches_an_organization_that_agreed() {
    let s = SignedIn::agreed().await;
    testing::write_project(&s.e.store, "partner", "back").await;
    testing::write_project(&s.e.store, "third", "web").await;
    let ann = s.signed("ann").await;
    let (status, _, v) = s.goes(&ann, "partner").await;
    assert_eq!(status, 201, "{v}");
    let switch = v["token"].as_str().unwrap().to_owned();
    assert!(switch.starts_with("torngatv1.acme."), "{switch}");
    let who = json!({
        "kind": "user", "organization": "acme", "provider": "idp", "provider_uid": IDP,
        "subject": "ann", "groups": v["who"]["groups"], "guest": true,
        "groups_are_names": true, "until": v["session"]["expire_time"],
    });
    assert_eq!(v["who"], who);
    let (_, _, told) = s.get(WHO, &switch).await;
    assert_eq!(told, who);
    let at_home = s.get(WHOAMI, &ann).await.2;
    assert_eq!(at_home.get("guest"), None, "{at_home}");
    let (_, _, session) = s.get(HERE, &switch).await;
    assert_eq!(session["id"], v["session"]["id"]);

    for (uri, token) in [
        (WHO, &ann),
        (WHOAMI, &switch),
        (CURRENT, &switch),
        ("/v1/orgs/third/whoami", &switch),
        ("/v1/orgs/nowhere/whoami", &switch),
    ] {
        assert_eq!(s.get(uri, token).await.0, 401, "{uri}");
    }
    let nobody = s.get(SITE, &switch).await;
    assert_eq!(nobody.0, 403, "{}", nobody.2);
    s.grant_guest(&site(), "viewer", "ann").await;
    assert_eq!(s.get(SITE, &switch).await.0, 200);
    for uri in [
        "/v1/orgs/partner/projects/back/networks",
        "/v1/orgs/partner",
    ] {
        assert_eq!(s.get(uri, &switch).await.0, 403, "{uri}");
    }
    let change = request("PATCH", SITE, &switch, json!({"labels": {"a": "b"}}));
    assert_eq!(s.send(change).await.0, 403);
    s.grant_guest(&site(), "editor", "ann").await;
    let (status, v) = s.changes(&switch, async || ()).await;
    assert_eq!(status, 200, "{v}");
    // The role is of that person of that organization's: another one of it, and their own `ann`, get nothing.
    let bob = s.switches(&s.signed("bob").await).await;
    assert_eq!(s.get(SITE, &bob).await.0, 403);

    assert_eq!(s.exact_switches().await, 2);
    let out = request("DELETE", HERE, &switch, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    assert_eq!(s.get(WHO, &switch).await.0, 401);
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);
    assert_eq!(s.exact_switches().await, 1);
    let own = s.e.store.get(&at("iam/orgs/partner/sessioncount")).await;
    assert!(
        own.unwrap().is_none(),
        "no place of its own people is taken"
    );
    s.end().await;
}

/// The record of an impersonation and its token let nobody in by themselves, though it is stored whole,
/// both organizations agree and the account has every role: not without the key that it was made with, nor
/// before anybody allowed the service there and trusted it (`services` has the switches that are let in).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_switch_of_a_service_lets_nobody_in_yet() {
    let s = SignedIn::agreed().await;
    let (partner, acme) = (Name::new("partner").unwrap(), Name::new("acme").unwrap());
    let of = Scope::Organization {
        org: partner.clone(),
    };
    let make = "/v1/orgs/partner/serviceAccounts?service_account_id=app";
    let made = s.e.done("POST", make, json!({})).await;
    let account = made["metadata"]["uid"].as_str().unwrap().parse().unwrap();
    let owner = json!({"kind": "organization", "org": "partner"});
    let to = json!({"kind": "service_account", "owner": owner, "account": "app"});
    let admin = json!({"spec": {"role": "admin", "principal": to}});
    s.e.done("POST", "/v1/orgs/partner/roleBindings", admin)
        .await;
    let at_partner = uid(&s.e.store, &of).await;
    let switch = torngat_iam::Impersonation {
        account: torngat_iam::Account {
            owner: AccountOwner::Organization {
                org: partner.clone(),
            },
            owner_uid: Some(at_partner),
            name: Name::new("app").unwrap(),
            uid: account,
            acting_for: Some(torngat_iam::ActingFor {
                organization: acme.clone(),
                organization_uid: s.e.acme,
                account: Name::new("prog").unwrap(),
                account_uid: Uuid::now_v7(),
            }),
        },
        reference: torngat_api::external::ExternalId::new("00".repeat(16)).unwrap(),
        key: testing::admin_key().1,
        key_name: Name::new("ci").unwrap(),
    };
    let (ends, cli) = (now() + time::Duration::hours(2), Name::new("cli").unwrap());
    let made = torngat_iam::StoredSession::make_service(&switch, ends, cli, now());
    let (session, stored) = made.unwrap();
    let (keyspace, path) = torngat_iam::switch_path(&partner, &acme, session.id());
    let key = format!("{keyspace}/{}", path.join("/"));
    let value = stored.encode().unwrap().unwrap();
    // It is not refused as damaged.
    let read = torngat_iam::StoredSession::decode_switch(at_partner, &acme, session.id(), &value);
    assert_eq!(read.unwrap().service(), Some(switch));
    s.e.put_raw(&key, value).await;
    assert_eq!(s.switch_rows().await, 1);

    let home = acme.clone();
    let token = SwitchToken { home, session }.encode();
    for uri in [WHO, HERE, SITE, "/v1/orgs/partner", WHOAMI] {
        assert_eq!(s.get(uri, &token).await.0, 401, "{uri}");
    }
    s.end().await;
}

/// Whoever may not switch is told so in one way, byte for byte, so that nothing is learnt of an
/// organization that did not agree: not that it is there, nor what is wrong with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_may_not_switch_is_told_one_thing() {
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    let ask = async |to: &str| {
        let (status, _, v) = s.goes(&ann, to).await;
        (status.as_u16(), v)
    };
    let nowhere = ask("nowhere").await;
    assert_eq!(nowhere.0, 403, "{}", nowhere.1);

    for (ours, theirs) in [
        (says(true, false), says(true, false)),
        (says(false, true), says(false, true)),
        (says(true, false), says(false, true)),
    ] {
        s.e.done("PUT", LETS_OUT, ours).await;
        s.e.done("PUT", LETS_IN, theirs).await;
        assert_eq!(ask("partner").await, nowhere);
    }
    // One that cannot be read agrees to nothing.
    s.agree().await;
    for key in [LETS_IN_KEY, LETS_OUT_KEY] {
        let was = s.e.raw(key).await.value;
        s.e.put(key, json!({"v": 2})).await;
        assert_eq!(ask("partner").await, nowhere, "{key}");
        s.e.put_raw(key, was).await;
    }
    // What is wrong there is told once both agree, and not before.
    let state = "tenancy/state/organizations/partner";
    let was = s.e.raw(state).await.value;
    s.e.put(state, json!({"v": 9})).await;
    assert_eq!(ask("partner").await.0, 503);
    let agreed = s.e.raw(LETS_IN_KEY).await.value;
    s.e.delete(LETS_IN_KEY).await;
    assert_eq!(ask("partner").await, nowhere);
    s.e.put_raw(LETS_IN_KEY, agreed).await;
    for life in ["deleting", "gone"] {
        let mut other: Value = serde_json::from_slice(&was).unwrap();
        other[life] = json!("2026-12-26T00:00:00Z");
        s.e.put(state, other).await;
        assert_eq!(ask("partner").await, nowhere, "{life}");
    }
    s.e.put_raw(state, was).await;
    assert_eq!(ask("partner").await.0, 201);

    // From a switch, though `partner` lets its own people out to an organization that lets them in.
    testing::write_project(&s.e.store, "third", "web").await;
    let out = "/v1/orgs/partner/externalOrganizations/third";
    s.e.done("PUT", out, says(false, true)).await;
    let back = "/v1/orgs/third/externalOrganizations/partner";
    s.e.done("PUT", back, says(true, false)).await;
    let switch = {
        assert_eq!(s.get(WHO, &switch).await.0, 401, "agreed again since");
        s.switches(&ann).await
    };
    let on = json!({"organization": "third"});
    let on = request("POST", "/v1/orgs/partner/sessions:switch", &switch, on);
    let (status, _, v) = s.send(on).await;
    assert_eq!((status.as_u16(), v), nowhere);

    // What the request itself says is told before any of it.
    for bad in ["acme", "system", "Not A Name"] {
        assert_eq!(ask(bad).await.0, 400, "{bad}");
    }
    let (status, v) =
        s.e.by_key("POST", SWITCHES, json!({"organization": "partner"}))
            .await;
    assert_eq!(status, 400, "a key has no session: {v}");
    s.end().await;
}

/// A switch is over as soon as what it rests on is, whichever side ended it, and then a write that was let
/// in is not made. While the switch is stored every end has the same answer, and none is taken back: what
/// is agreed again, and a provider that is started again, let nobody back in with the old switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_ends_with_what_it_rests_on() {
    let s = SignedIn::agreed().await;
    s.grant_guest(&site(), "editor", "ann").await;
    let mut told = Vec::new();
    for what in [
        End::SignOut,
        End::ProviderStopped,
        End::ProviderChanged,
        End::LetsOut,
        End::LetsIn,
        End::Gone,
    ] {
        tokio::time::sleep(crate::tokens::KEPT).await;
        let ann = s.signed("ann").await;
        let switch = s.switches(&ann).await;
        assert_eq!(s.get(SITE, &switch).await.0, 200, "{what:?}");
        let was = s.e.raw(SITE_KEY).await;
        let (status, v) = s.changes(&switch, async || s.ends(what, &ann).await).await;
        assert_eq!(s.e.raw(SITE_KEY).await, was, "{what:?}");
        // Whoever changes what they say of the other removes the switches: they are nobody's then.
        let is_removed = matches!(what, End::LetsOut | End::LetsIn);
        let want = match is_removed {
            true => json!(null),
            false => json!(SESSION_ENDED),
        };
        assert_eq!((status, reason(&v)), (401, &want), "{what:?}: {v}");
        if !is_removed {
            told.push(v);
        }
        for uri in [WHO, SITE, HERE] {
            let (status, _, v) = s.get(uri, &switch).await;
            assert_eq!(
                (status.as_u16(), reason(&v)),
                (401, &want),
                "{what:?} {uri}"
            );
        }
        match what {
            End::SignOut | End::Gone => {}
            End::ProviderStopped => s.change(|r| r["spec"]["disabled"] = json!(false)).await,
            End::ProviderChanged => {
                let as_before = |r: &mut Value| r["spec"]["max_token_age_seconds"] = json!(7200);
                s.change(as_before).await;
            }
            End::LetsOut | End::LetsIn => s.agree().await,
        }
        assert_eq!(s.get(WHO, &switch).await.0, 401, "{what:?}: it came back");
    }
    assert!(told.iter().all(|v| *v == told[0]), "{told:?}");
    s.end().await;
}

/// Ended, agreed again: the old switch stays over, on either side, also when it was not removed when the
/// agreement ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_from_before_an_agreement_stays_over() {
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    for key in [LETS_OUT_KEY, LETS_IN_KEY] {
        let switch = s.switches(&ann).await;
        assert_eq!(s.get(WHO, &switch).await.0, 200, "{key}");
        let was = s.e.raw(key).await.value;
        // By hand, so that nothing removes the switch.
        s.e.delete(key).await;
        assert!(ended(&s.get(WHO, &switch).await), "{key}");
        s.e.put_raw(key, was).await;
        assert!(ended(&s.get(WHO, &switch).await), "{key}: agreed again");
    }
    // Those are removed for the next one, and counted.
    s.switches(&ann).await;
    assert_eq!(s.exact_switches().await, 1);
    // Said again as it was, nothing is written: the switch goes on.
    let switch = s.switches(&ann).await;
    s.agree().await;
    assert_eq!(s.get(WHO, &switch).await.0, 200);
    // Ended by its administrator, those there were are removed too.
    s.e.done("DELETE", LETS_OUT, json!({})).await;
    assert_eq!(s.exact_switches().await, 0);
    s.end().await;
}

/// The suspension of either organization keeps a guest from changing anything, says whose it is, and lets
/// them read; also when it comes between the decision and the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_of_either_organization_holds_a_guest_s_switch() {
    for suspended in ["acme", "partner"] {
        let s = SignedIn::agreed().await;
        s.grant_guest(&site(), "editor", "ann").await;
        let ann = s.signed("ann").await;
        let switch = s.switches(&ann).await;
        let was = s.e.raw(SITE_KEY).await;
        let suspension = async || {
            let suspension =
                json!({"organization": suspended, "level": "stopped", "reason": "unpaid"});
            s.e.done("POST", "/v1/platform/suspensions", suspension)
                .await;
        };
        let raced = s.changes(&switch, suspension).await;
        let body = json!({"labels": {"a": "b"}});
        let after = s.send(request("PATCH", SITE, &switch, body)).await;
        for (status, v) in [raced, (after.0.as_u16(), after.2)] {
            assert_eq!(
                (status, reason(&v)),
                (403, &json!("SUSPENDED")),
                "{suspended}: {v}"
            );
            let said = v["error"]["message"].as_str().unwrap();
            assert!(
                said.starts_with(&format!("orgs/{suspended} is suspended")),
                "{said}"
            );
        }
        assert_eq!(s.e.raw(SITE_KEY).await, was, "{suspended}");
        assert_eq!(s.get(SITE, &switch).await.0, 200, "{suspended}");
        // A session gives nothing that the suspension holds, so another is made.
        s.switches(&ann).await;
        s.end().await;
    }
}

/// A condition counts for a guest as for anybody: on their role, and on a rule about everybody of their
/// organization. A suspension at home holds them though the condition of their role is true.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_holds_a_guest_as_anybody() {
    let mut s = SignedIn::agreed().await;
    let _program = s.e.judged_by(|r| {
        let texts = r["formulas"].as_array().unwrap().iter();
        let said = texts.map(|text| match text.as_str().unwrap() {
            "yes" => json!({"value": true}),
            "no" => json!({"value": false}),
            "tagless" => json!({"failed": "missing_key"}),
            _ => json!({"failed": "other"}),
        });
        Some(said.collect())
    });
    s.app = customers(&s.e.st, &s.keys);
    testing::write_project(&s.e.store, "third", "web").await;
    let third = Name::new("third").unwrap();
    let third = uid(&s.e.store, &Scope::Organization { org: third }).await;
    let env =
        s.e.done("POST", "/v1/orgs/partner/tagKeys", env_key())
            .await;
    let under = |text: &str| {
        // One that names a tag, which the project does not have.
        let mut condition = naming(&env, Some("prod"));
        condition["formula"]["text"] = json!(text);
        if text == "tagless" {
            condition
        } else {
            cond(text)
        }
    };
    let told = |(status, v): &(u16, Value), want: u16, what: &str| {
        assert_eq!(*status, want, "{what}: {v}");
        if want == 503 {
            assert_eq!(reason(v), "CONDITION_UNANSWERED", "{what}: {v}");
        }
    };
    let names_the_tag = |v: &Value| v.to_string().contains("a condition needs the tag env");

    for (text, want) in [("yes", 200), ("no", 403), ("tagless", 403), ("silent", 503)] {
        let person = format!("of-{text}");
        s.grant_guest_under(&site(), "viewer", &person, Some(under(text)))
            .await;
        let switch = s.switches(&s.signed(&person).await).await;
        let (status, _, v) = s.get(SITE, &switch).await;
        assert!(!names_the_tag(&v), "{text}, to who may not read tags: {v}");
        told(&(status.as_u16(), v), want, text);
    }

    s.grant_guest_under(&site(), "editor", "ann", Some(under("yes")))
        .await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    let change = async || {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let (status, _, v) = s.send(request("PATCH", SITE, &switch, body)).await;
        (status.as_u16(), v)
    };
    for (text, want) in [("yes", 403), ("no", 200), ("tagless", 403), ("silent", 503)] {
        s.rule_there(("acme", s.e.acme), under(text)).await;
        let (status, v) = change().await;
        if want == 403 {
            let by = &v["error"]["details"][0]["decided_by"];
            assert_eq!(by, &json!(["orgs/partner/denyRules/r"]), "{text}: {v}");
        }
        // An editor may read tags.
        assert_eq!(names_the_tag(&v), text == "tagless", "{text}: {v}");
        told(&(status, v), want, text);
        s.rule_there(("third", third), under(text)).await;
        let (status, v) = change().await;
        assert_eq!(status, 200, "{text}, about another one: {v}");
    }

    let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
    s.e.done("POST", "/v1/platform/suspensions", suspension)
        .await;
    let (status, v) = change().await;
    assert_eq!((status, reason(&v)), (403, &json!("SUSPENDED")), "{v}");
    assert_eq!(s.get(SITE, &switch).await.0, 200);
    s.end().await;
}

/// The write of the rule with the most conditions (`the_largest_deny_rule_is_made`) is taken from a guest
/// too, whose request has two more of their own organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_makes_the_largest_deny_rule() {
    use torngat_api::deny::{MAX_DENY_EXCEPTIONS, MAX_DENY_PRINCIPALS};
    let s = SignedIn::agreed().await;
    let partner = Scope::Organization {
        org: Name::new("partner").unwrap(),
    };
    s.grant_guest(&partner, "admin", "ann").await;
    let switch = s.switches(&s.signed("ann").await).await;
    let mut accounts = Vec::new();
    for i in 0..MAX_DENY_PRINCIPALS + MAX_DENY_EXCEPTIONS {
        let name = format!("a{i}");
        let make = format!("/v1/orgs/partner/serviceAccounts?service_account_id={name}");
        s.e.done("POST", &make, json!({})).await;
        let owner = json!({"kind": "organization", "org": "partner"});
        accounts.push(json!({"kind": "service_account", "owner": owner, "account": name}));
    }
    let (about, except) = accounts.split_at(MAX_DENY_PRINCIPALS);
    let on = json!({"kind": "project", "org": "partner", "project": "web"});
    let spec = json!({"principals": about, "except": except, "sets": ["changes"]});
    let rule = json!({"node": on, "spec": spec});
    let make = "/v1/orgs/partner/denyRules?deny_rule_id=wide";
    let (status, _, v) = s.send(request("POST", make, &switch, rule)).await;
    assert_eq!(status, 200, "{v}");
    s.end().await;
}

/// A guest without a role is told of every route what a stranger there is, but for who they are and the
/// session they came with: what is for the organization's own people is not for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_without_a_role_is_denied_on_every_route() {
    use crate::routes::{Access, Verb};
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    let mut switch = s.switches(&ann).await;
    let table = crate::routes::table();
    let mut denied = 0;
    let of_customers = |r: &&crate::routes::Route| r.path.starts_with("/v1/orgs/");
    for route in table.routes().iter().filter(of_customers) {
        let named = route.path.replace("{org}", "partner");
        let named = named.replace("{project}", "web").replace("{part}", "1");
        let uri = named.replace(['{', '}'], "");
        let method = format!("{:?}", route.verb).to_uppercase();
        let (status, _, v) = s.send(request(&method, &uri, &switch, json!({}))).await;
        let want = match (route.access, route.verb) {
            (Access::Session, Verb::Post) => 403,
            (Access::Session, _) => 200,
            (Access::SignedIn { .. }, _) if route.path.ends_with("/whoami") => 200,
            (Access::Exchange | Access::Stranger, _) => 401,
            _ => 403,
        };
        assert_eq!(status, want, "{method} {uri}: {v}");
        denied += usize::from(want == 403);
        if (route.access, route.verb) == (Access::Session, Verb::Delete) {
            switch = s.switches(&ann).await;
        }
    }
    assert!(denied > 20, "{denied}");
    s.end().await;
}

/// A switch lasts no longer than the session it was made with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_ends_no_later_than_the_session_at_home() {
    let s = SignedIn::agreed().await;
    let soon = now().unix_timestamp() + 90;
    let ann = s.exchanged(&s.token_with(json!({"exp": soon}))).await;
    let (_, _, at_home) = s.get(CURRENT, &ann).await;
    let (_, _, v) = s.goes(&ann, "partner").await;
    assert_eq!(v["session"]["expire_time"], at_home["expire_time"], "{v}");
    s.end().await;
}

/// The people of one organization have places of their own at another: when they are taken, nobody else
/// is kept out, and one person has a few of them alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switches_have_places_of_their_own() {
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    let first = s.switches(&ann).await;
    for _ in 0..MAX_SESSIONS_PER_PERSON {
        s.switches(&ann).await;
    }
    assert_eq!(s.exact_switches().await, MAX_SESSIONS_PER_PERSON);
    assert_eq!(s.get(WHO, &first).await.0, 401, "the oldest went");

    let full = SessionCount(MAX_SWITCHES).encode().unwrap();
    s.e.put_raw(COUNT, full.clone()).await;
    let bob = s.signed("bob").await;
    let (status, _, v) = s.goes(&bob, "partner").await;
    let full_said = (status.as_u16(), reason(&v));
    assert_eq!(full_said, (429, &json!(ORGANIZATION_SESSIONS_FULL)), "{v}");
    assert_eq!(s.e.raw(COUNT).await.value, full);
    // Somebody who has one there already takes no other place.
    s.switches(&ann).await;
    s.end().await;
}

/// While the people of one organization fill their places at another, that one's own people sign in and
/// those of a third switch it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_switches_keep_nobody_else_out() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    testing::write_project(&s.e.store, "third", "web").await;
    s.provider_at("third").await;
    let said = says(false, true);
    let outbound_access = "/v1/orgs/third/externalOrganizations/partner";
    s.e.done("PUT", outbound_access, said).await;
    let inbound_access = "/v1/orgs/partner/externalOrganizations/third";
    s.e.done("PUT", inbound_access, says(true, false)).await;

    let full = SessionCount(MAX_SWITCHES).encode().unwrap();
    s.e.put_raw(COUNT, full.clone()).await;
    let ann = s.signed("ann").await;
    assert_eq!(s.goes(&ann, "partner").await.0, 429);

    assert_eq!(s.signs_in_at("partner", "own").await.0, 201);
    let (status, _, v) = s.signs_in_at("third", "ann").await;
    assert_eq!(status, 201, "{v}");
    let switch = request(
        "POST",
        "/v1/orgs/third/sessions:switch",
        v["token"].as_str().unwrap(),
        json!({"organization": "partner"}),
    );
    let (status, _, v) = s.send(switch).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(s.e.raw(COUNT).await.value, full);
    s.end().await;
}

/// `n` requests for a switch from `org` with the session `token`, whose bodies never end.
fn stuck(s: &SignedIn, (org, token): (&str, &str), read: &Arc<Semaphore>) -> Vec<Waiting> {
    let one = |_| {
        let mut req = request(
            "POST",
            &format!("/v1/orgs/{org}/sessions:switch"),
            token,
            json!({}),
        );
        *req.body_mut() = endless(read);
        tokio::spawn(s.app.clone().oneshot(req))
    };
    (0..ARRIVING_IN_ORGANIZATION).map(one).collect()
}

type Waiting = tokio::task::JoinHandle<Result<axum::response::Response, std::convert::Infallible>>;

/// A guest asks for a switch where they are none's own person: refused without their body and without a
/// place, so that those who sign in there have all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_takes_no_place_of_who_signs_in() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let switch = s.switches(&s.signed("ann").await).await;
    let read = Arc::new(Semaphore::new(0));
    let bodies = stuck(&s, ("partner", &switch), &read);
    // Each is answered, or its body is waited for.
    let refused = futures_util::future::join_all(bodies);
    let refused = tokio::time::timeout(SIGN_IN_BODY_TIME / 2, refused).await;
    let own = s.signs_in_at("partner", "own").await;
    assert_eq!(own.0, 201, "{}", own.2);
    for answer in refused.unwrap() {
        assert_eq!(answer.unwrap().unwrap().status(), 403);
    }
    s.end().await;
}

/// A request for a switch has one of the places of its organization's sign-ins from before its body is
/// read, and as little time for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_switch_that_arrives_holds_a_place_of_the_sign_ins() {
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    let read = Arc::new(Semaphore::new(0));
    let began = std::time::Instant::now();
    let bodies = stuck(&s, ("acme", &ann), &read);
    let all = read.acquire_many(ARRIVING_IN_ORGANIZATION as u32).await;
    all.unwrap().forget();
    assert_eq!(s.exchange(&s.token("bob")).await.0, 503);
    for answer in bodies {
        let status = answer.await.unwrap().unwrap().status();
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    }
    let took = began.elapsed();
    assert!(took >= SIGN_IN_BODY_TIME && took < BODY_TIME, "{took:?}");
    s.signed("bob").await;
    s.end().await;
}

/// What an agreement ended is removed wherever it is among the switches, and nothing is written into an
/// organization that is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_agreement_ended_is_removed_whole() {
    let s = SignedIn::agreed().await;
    let (partner, acme) = (Name::new("partner").unwrap(), Name::new("acme").unwrap());
    let row = |n: usize| {
        let (part, rest) = (if n == 0 { "ff" } else { "00" }, "0".repeat(62));
        format!("iam/orgs/partner/visits/acme/sessions/{part}/{rest}/{n:032x}")
    };
    // One of before, after more than a page of those made since.
    s.e.put_raw(&row(0), b"{}".to_vec()).await;
    let since = s.e.raw(&row(0)).await.revision + 1;
    s.e.put_raw(COUNT, SessionCount(121).encode().unwrap())
        .await;
    for n in 1..=120 {
        s.e.put_raw(&row(n), b"{}".to_vec()).await;
    }
    clear(&s.e.st, &partner, &acme, since).await;
    assert_eq!(s.exact_switches().await, 120);

    let state = "tenancy/state/organizations/partner";
    let mut gone: Value = serde_json::from_slice(&s.e.raw(state).await.value).unwrap();
    gone["gone"] = json!("2026-12-26T00:00:00Z");
    s.e.put(state, gone).await;
    s.e.delete(COUNT).await;
    clear(&s.e.st, &partner, &acme, u64::MAX).await;
    assert!(s.e.store.get(&at(COUNT)).await.unwrap().is_none());
    s.end().await;
}

/// What is left of an ended agreement is logged, also when the organization's state cannot be read. Both
/// organizations are asked at once, so that one that is slow takes no time from the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_agreement_ended_and_is_left_is_logged() {
    let mut s = SignedIn::agreed().await;
    let (partner, acme) = (Name::new("partner").unwrap(), Name::new("acme").unwrap());
    let (_set, left) = crate::places::tests::logged("not all removed");
    clear(&s.e.st, &partner, &acme, u64::MAX).await;
    assert_eq!(left(), [""; 0]);

    let held = Held::new(&s.e.store);
    s.e.st.seam = s.e.st.seam.clone().with_read_index(held.clone());
    tokio::select! {
        () = clear(&s.e.st, &partner, &acme, u64::MAX) => panic!("nothing was read yet"),
        () = held.until_entered(2) => {}
    }
    assert_eq!(
        left(),
        [""; 0],
        "one was given up before the other was asked"
    );
    held.go.add_permits(1000);

    s.e.put(ACME_STATE, json!({"v": 9})).await;
    clear(&s.e.st, &partner, &acme, u64::MAX).await;
    let left = left();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].contains("org=acme home=partner"), "{left:?}");
    s.end().await;
}

/// What cannot be read of a guest's own organization is no answer to them, and nobody else notices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_cannot_be_read_at_home_is_told_to_guests_alone() {
    let s = SignedIn::agreed().await;
    s.grant_guest(&site(), "viewer", "ann").await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    for key in [ACME_STATE, IDP_KEY] {
        let was = s.e.raw(key).await.value;
        s.e.put(key, json!({"v": 9})).await;
        for uri in [WHO, SITE] {
            let (status, headers, v) = s.get(uri, &switch).await;
            assert_eq!(status, 503, "{key} {uri}: {v}");
            assert!(headers.contains_key(header::RETRY_AFTER), "{key}");
        }
        s.e.done("GET", SITE, json!({})).await;
        s.e.put_raw(key, was).await;
        assert_eq!(s.get(SITE, &switch).await.0, 200, "{key}");
    }
    // A session at home that cannot be read is nobody's, there and here.
    s.e.put(&key_of(&ann), json!({"v": 9})).await;
    assert!(ended(&s.get(WHO, &switch).await));
    s.end().await;
}

/// What ends between the reads of a switch and its commit wins: none is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ends_while_a_switch_is_made_wins() {
    for (what, want) in [
        (End::SignOut, 401),
        (End::ProviderStopped, 401),
        (End::LetsOut, 403),
        (End::LetsIn, 403),
        (End::Gone, 401),
    ] {
        let mut s = SignedIn::agreed().await;
        let ann = s.signed("ann").await;
        // Only the reads that a switch is written on have it among their keys, for somebody at home.
        let held = s.held_after_reading_of(LETS_IN_KEY);
        let plain = std::mem::replace(&mut s.app, customers(&s.e.st, &s.keys));
        let meanwhile = async {
            held.until_entered(1).await;
            if what == End::SignOut {
                let out = request("DELETE", CURRENT, &ann, json!(null));
                assert_eq!(plain.clone().oneshot(out).await.unwrap().status(), 200);
            } else {
                s.ends(what, &ann).await;
            }
            held.go.add_permits(50);
        };
        let ((status, _, v), ()) = tokio::join!(s.goes(&ann, "partner"), meanwhile);
        assert_eq!(status, want, "{what:?}: {v}");
        assert_eq!(s.switch_rows().await, 0, "{what:?}");
        s.end().await;
    }
}

/// The web interface's: the switch is in the cookie of the other organization, of no other kind, no longer
/// than that organization lets a session in a browser last, and made for its pages alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_in_a_browser_is_a_cookie_of_the_other_organization() {
    let mut s = SignedIn::agreed().await;
    s.opens_to_browsers().await;
    // As long as the organization lets a session in a browser last, which is not as long as at home.
    let short = json!({"spec": {"web_session_seconds": 900}});
    s.e.done("PATCH", "/v1/orgs/partner", short).await;
    let ann = s.cookie("ann").await;
    let ask = || cooked("POST", SWITCHES, &ann, json!({"organization": "partner"}));
    for origin in [None, Some("https://blog.example")] {
        assert_eq!(s.send(from(origin, ask())).await.0, 403, "{origin:?}");
    }
    assert_eq!(s.switch_rows().await, 0);
    let (status, headers, v) = s.send(from(Some(APP), ask())).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(v.get("token"), None);
    let lasts = v["session"]["expires_in"].as_u64().unwrap();
    assert!((800..=900).contains(&lasts), "{lasts}");
    assert!(
        headers.contains_key(REGISTRATION),
        "its browser may bind it"
    );
    let set = headers[header::SET_COOKIE].to_str().unwrap();
    assert!(set.starts_with("__Host-torngat-session-partner=torngatv1.acme."));
    let switch = set.split(';').next().unwrap();
    let who = s.send(cooked("GET", WHO, switch, json!(null))).await;
    assert_eq!((who.0.as_u16(), &who.2["guest"]), (200, &json!(true)));
    let text = switch.split_once('=').unwrap().1;
    assert_eq!(s.get(WHO, text).await.0, 401, "it is no bearer");
    s.end().await;
}

/// A switch comes by the door of its kind (`each_credential_has_one_door`): one in a cookie by the listener
/// for browsers alone, and one of the command line never by that, where none is made of such a session
/// either, for a page to read. Another client for the web interface at home ends it, as its session there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_has_one_door() {
    let mut s = SignedIn::agreed().await;
    s.opens_to_browsers().await;
    let at = |door: Listener, mut req: Request<Body>| {
        req.extensions_mut().insert(door);
        req
    };
    let to = json!({"organization": "partner"});
    let bob = s.signed("bob").await;
    let of_bob = s.switches(&bob).await;
    for req in [
        request("GET", WHO, &of_bob, json!(null)),
        request("POST", SWITCHES, &bob, to.clone()),
    ] {
        assert_eq!(s.send(from(Some(APP), req)).await.0, 401);
    }
    assert_eq!(s.switch_rows().await, 1);

    let ann = s.cookie("ann").await;
    let ask = || cooked("POST", SWITCHES, &ann, to.clone());
    assert_eq!(s.send(at(Listener::Network, ask())).await.0, 401);
    assert_eq!(s.switch_rows().await, 1);
    let (status, headers, v) = s.send(ask()).await;
    assert_eq!(status, 201, "{v}");
    let set = headers[header::SET_COOKIE].to_str().unwrap();
    let switch = set.split(';').next().unwrap();
    let who = || cooked("GET", WHO, switch, json!(null));
    assert_eq!(s.send(who()).await.0, 200);
    for door in [Listener::Network, Listener::Loopback] {
        assert_eq!(s.send(at(door, who())).await.0, 401, "{door:?}");
    }
    s.change(|r| r["spec"]["web_client_id"] = json!(null)).await;
    assert!(ended(&s.send(who()).await));
    s.end().await;
}

/// Q762 a for a guest: none of the providers of the organization they switch vouches for them, so the record
/// of one that cannot be read, which refuses all its own people, holds a guest back from nothing. They stop
/// another one, by their role there, and are not asked whether they know that it locks them out, though it
/// has the name of their own. Of their own, that cannot be read, they stop none. A suspension of the organization
/// they switch lets it pass, as from its own people. One of their own organization does not, nor anything else
/// that passes a suspension, and is the one that is named; they still end their own switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_stops_a_provider_beside_a_damaged_one() {
    const THEIRS: &str = "iam/orgs/partner/providers/idp";
    const STOP: &str = "/v1/orgs/partner/identityProviders/idp:disable";
    const START: &str = "/v1/orgs/partner/identityProviders/idp:enable";
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let partner = Scope::Organization {
        org: Name::new("partner").unwrap(),
    };
    s.grant_guest(&partner, "admin", "ann").await;
    s.grant_guest(&partner, "viewer", "bob").await;
    let switch = s.switches(&s.signed("ann").await).await;
    let of_bob = s.switches(&s.signed("bob").await).await;
    let (_, _, v) = s.signs_in_at("partner", "ann").await;
    let own = v["token"].as_str().unwrap().to_owned();
    assert_eq!(s.get(WHO, &own).await.0, 200);

    let was = s.e.raw(THEIRS).await.value;
    let damaged = async || {
        let key = at("iam/orgs/partner/providers/other");
        let value = b"{}".to_vec();
        s.e.moves(&partner, vec![Operation::Put { key, value }])
            .await;
    };
    let stop = request("POST", STOP, &switch, json!({}));
    let (status, v) = s.write(stop, THEIRS, damaged).await;
    assert_eq!((status, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
    assert_eq!(s.get(WHO, &own).await.0, 503);
    assert_eq!(s.get(SITE, &switch).await.0, 200);

    s.e.put_raw(THEIRS, was.clone()).await;
    assert_eq!(s.stop(STOP, &of_bob, json!({})).await.0, 403);
    let own_was = s.e.raw(IDP_KEY).await.value;
    s.e.put(IDP_KEY, json!({"v": 9})).await;
    assert_eq!(s.stop(STOP, &switch, json!({})).await.0, 503);
    s.e.put_raw(IDP_KEY, own_was).await;
    assert!(!s.is_stopped(THEIRS).await);

    let ends_agreement = || request("DELETE", LETS_IN, &switch, json!(null));
    let refused = |status: u16, v: &Value, by: &str| {
        assert_eq!((status, reason(v)), (403, &json!("SUSPENDED")), "{v}");
        let names = &v["error"]["details"][0]["metadata"]["resource"];
        assert_eq!(names, &json!(by), "{v}");
    };
    let home = s.e.suspension_to(&org(), "changes").await;
    // Alone, and beside one of the other organization that is stricter and lets it pass.
    for both in [false, true] {
        if both {
            s.e.suspension_to(&partner, "stopped").await;
        }
        let (status, v) = s.stop(STOP, &switch, json!({})).await;
        refused(status, &v, "orgs/acme");
        let (status, _, v) = s.send(ends_agreement()).await;
        refused(status.as_u16(), &v, "orgs/acme");
    }
    assert!(!s.is_stopped(THEIRS).await);
    let out = request("DELETE", HERE, &of_bob, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    assert_eq!(s.get(WHO, &of_bob).await.0, 401);

    s.e.resume(&home).await;
    let (status, v) = s.stop(STOP, &switch, json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert!(s.is_stopped(THEIRS).await);
    let (status, v) = s.stop(START, &switch, json!({})).await;
    refused(status, &v, "orgs/partner");
    let (status, _, v) = s.send(ends_agreement()).await;
    assert_eq!(status, 200, "{v}");
    s.end().await;
}

/// `a_write_does_not_rest_on_an_old_answer`, for a guest: their write is made on what the condition of
/// their role says then, and on what their own organization is then.
#[tokio::test]
async fn a_guest_s_write_does_not_rest_on_an_old_answer() {
    let mut s = SignedIn::agreed().await;
    let condition = Says::new();
    let program = s.judged_by(&condition);
    s.grant_guest_under(&site(), "editor", "ann", Some(cond("x")))
        .await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    for (then, want) in [(Some(true), 200), (Some(false), 403), (None, 503)] {
        condition.now(Some(true));
        let (was, before) = (s.e.raw(SITE_KEY).await, program.asked().len());
        let meanwhile = async || {
            condition.now(then);
            passes().await;
        };
        let (status, v) = s.changes(&switch, meanwhile).await;
        assert_eq!(status, want, "{then:?}: {v}");
        assert_eq!(s.e.raw(SITE_KEY).await != was, want == 200, "{then:?}");
        assert_eq!(program.asked().len() - before, 2, "{then:?}");
    }
    condition.now(Some(true));
    let was = s.e.raw(SITE_KEY).await;
    let suspension = async || {
        let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
        s.e.done("POST", "/v1/platform/suspensions", suspension)
            .await;
        passes().await;
    };
    let (status, v) = s.changes(&switch, suspension).await;
    assert_eq!((status, reason(&v)), (403, &json!("SUSPENDED")), "{v}");
    assert_eq!(s.e.raw(SITE_KEY).await, was);
    s.end().await;
}

/// The operations of a project are read by a guest as by anybody (#555): with a role there alone, one whose
/// condition is true, and by no rule that takes it from who comes from their organization; under a suspension
/// of either organization too. Without one, an operation that is there is told as one that is not. A create
/// of theirs is followed at the name that it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_follows_the_operations_of_a_project() {
    let mut s = SignedIn::agreed().await;
    let _program = s.e.judged_by(|asked| {
        let all = asked["formulas"].as_array().unwrap().iter();
        Some(all.map(|f| json!({"value": f == "yes"})).collect())
    });
    s.app = customers(&s.e.st, &s.keys);
    let of = uid(&s.e.store, &site()).await;
    s.e.operation(&site(), 1, Some(of)).await;
    let all = "/v1/orgs/partner/projects/web/operations";
    let one = format!("{all}/{}", Uuid::from_u128(1));
    let none = format!("{all}/{}", Uuid::from_u128(2));
    let read = async |switch: &str| {
        let mut told = Vec::new();
        for uri in [all, &one, &none] {
            told.push(s.get(uri, switch).await.0.as_u16());
        }
        told
    };
    let guest = async |who: &str| s.switches(&s.signed(who).await).await;

    let bob = guest("bob").await;
    assert_eq!(read(&bob).await, [403, 403, 403]);
    assert_eq!(s.get(&one, &bob).await.2, s.get(&none, &bob).await.2);
    for (who, want) in [("yes", [200, 200, 404]), ("no", [403, 403, 403])] {
        s.grant_guest_under(&site(), "viewer", who, Some(cond(who)))
            .await;
        assert_eq!(read(&guest(who).await).await, want, "{who}");
    }

    s.grant_guest(&site(), "editor", "ann").await;
    let ann = guest("ann").await;
    let id = Uuid::now_v7();
    let new = format!("/v1/orgs/partner/projects/web/instances?instance_id=vm&request_id={id}");
    let body = json!({"spec": {"vcpus": 1, "memory_mib": 64}});
    let mut made = Vec::new();
    for _ in 0..2 {
        let (status, _, v) = s.send(request("POST", &new, &ann, body.clone())).await;
        assert_eq!(status, 200, "{v}");
        made.push(v);
    }
    assert_eq!(made[0], made[1], "sent again");
    let name = made[0]["name"].as_str().unwrap();
    let (status, _, followed) = s.get(&format!("/v1/{name}"), &ann).await;
    assert_eq!((status.as_u16(), &followed), (200, &made[0]));
    let (_, _, list) = s.get(all, &ann).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");

    // The place is held until the answer, a list too, is sent.
    let asks = request("GET", all, &ann, json!(null));
    let unread = s.app.clone().oneshot(asks).await.unwrap();
    assert_eq!(s.e.st.places.in_flight(), 1);
    drop(unread);
    assert_eq!(s.e.st.places.in_flight(), 0);

    for suspended in ["partner", "acme"] {
        let suspension = json!({"organization": suspended, "level": "stopped", "reason": "unpaid"});
        s.e.done("POST", "/v1/platform/suspensions", suspension)
            .await;
        assert_eq!(
            read(&ann).await,
            [200, 200, 404],
            "{suspended} is suspended"
        );
    }

    let mut rule = s.e.rule_on(&site(), "quiet").await;
    let outside = json!({
        "kind": "outside", "organization": "acme", "organization_uid": s.e.acme,
    });
    rule["spec"]["principals"] = json!([outside]);
    rule["spec"]["permissions"] = json!(["ops.operations.get", "ops.operations.list"]);
    rule["spec"]["sets"] = json!([]);
    let key = at("iam/orgs/partner/denyrules/quiet");
    let value = rule.to_string().into_bytes();
    let org = Name::new("partner").unwrap();
    let put = Operation::Put { key, value };
    s.e.moves(&Scope::Organization { org }, vec![put]).await;
    assert_eq!(read(&ann).await, [403, 403, 403]);
    s.end().await;
}

/// A guest deletes a volume with a role that may, and follows it; without one, nothing is marked and no
/// operation is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_deletes_a_volume_and_follows_it() {
    let s = SignedIn::agreed().await;
    let key = at("storage/orgs/partner/projects/web/volumes/data");
    let volume = json!({
        "metadata": {"name": "data", "scope": site(), "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"volume_type": "fast", "size_gib": 1},
        "status": {"phase": "ready", "pool": {"name": "p1", "uid": Uuid::now_v7()}},
    });
    let value = volume.to_string().into_bytes();
    let put = s.e.store.put(key.clone(), value, Precondition::None);
    let made = put.await.unwrap();
    let mut answers = Vec::new();
    for (who, role) in [("bob", "viewer"), ("ann", "editor"), ("eve", "editor")] {
        s.grant_guest(&site(), role, who).await;
        let switch = s.switches(&s.signed(who).await).await;
        let uri = "/v1/orgs/partner/projects/web/volumes/data";
        let (status, _, op) = s.send(request("DELETE", uri, &switch, json!(null))).await;
        if role == "viewer" {
            assert_eq!(status, 403);
            let there = s.e.store.get(&key).await.unwrap().unwrap();
            assert_eq!(there.revision, made);
            continue;
        }
        assert_eq!((status.as_u16(), &op["done"]), (200, &json!(false)), "{op}");
        let name = format!("/v1/{}", op["name"].as_str().unwrap());
        assert_eq!(s.get(&name, &switch).await.2, op);
        answers.push(op);
    }
    assert_eq!(answers[0], answers[1], "one operation for both");
    s.end().await;
}

/// The place of a request for a switch, and of one with a switch, is held until its answer is sent, as every
/// other's (`crate::sending`).
#[tokio::test]
async fn the_answers_to_a_guest_hold_their_places() {
    let s = SignedIn::agreed().await;
    s.grant_guest(&site(), "viewer", "ann").await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    let to = json!({"organization": "partner"});
    let mut unread = Vec::new();
    for (taken, req) in [
        request("POST", SWITCHES, &ann, to),
        request("GET", WHO, &switch, json!(null)),
        request("GET", SITE, &switch, json!(null)),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(s.e.st.places.in_flight(), taken as u32);
        let answer = s.app.clone().oneshot(req).await.unwrap();
        assert!(answer.status().is_success(), "{taken}");
        unread.push(answer);
    }
    assert_eq!(s.e.st.places.in_flight(), 3);
    drop(unread);
    assert_eq!(s.e.st.places.in_flight(), 0);
    s.end().await;
}

/// Which session a switch was made with is in no answer to it and in no line of the log about it, and its
/// secret nowhere.
#[tokio::test]
async fn the_session_at_home_is_not_told_there() {
    let s = SignedIn::agreed().await;
    let ann = s.signed("ann").await;
    let (_, _, v) = s.goes(&ann, "partner").await;
    let switch = v["token"].as_str().unwrap().to_owned();
    let (_set, lines) = crate::places::tests::logged_from(tracing::Level::DEBUG, "");
    let mut told = vec![v["session"].to_string(), v["who"].to_string()];
    for uri in [WHO, HERE, SITE] {
        told.push(s.get(uri, &switch).await.2.to_string());
    }
    s.ends(End::SignOut, &ann).await;
    let mut lines = lines();
    // The sign-out at home names the session that it ends.
    lines.retain(|l| l.contains("partner"));
    told.push(s.get(WHO, &switch).await.2.to_string());
    let all = told.join("\n") + &lines.join("\n");
    let home = SessionToken::parse(&ann).unwrap();
    let secret = switch.rsplit('.').next().unwrap();
    let id = SwitchToken::parse(&switch).unwrap().session.id().clone();
    assert!(all.contains(id.id()), "{all}");
    for never in [home.id().id(), &home.secret_sha256(), secret] {
        assert!(!all.contains(never), "{all}");
    }
    s.end().await;
}

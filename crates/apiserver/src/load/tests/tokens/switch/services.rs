//! A service account of `acme`, `prog`, that acts as `app` of `partner` (`crate::auth::switch`).

use torngat_api::session::SERVICE_SESSIONS_FULL;
use torngat_pki::admin::AdminFingerprint;

use super::super::account::by;
use super::super::addresses::at_address;
use super::super::bounds::sent_from;
use super::super::session::nothing;
use super::*;
use crate::auth::MAX_REFUSALS;
use crate::auth::exchange::MAX_SESSIONS_OF_SERVICE;
use crate::load::tests::accounts::key;

pub(in super::super) const PROG: &str = "/v1/orgs/acme/serviceAccounts/prog";
pub(in super::super) const APP_THERE: &str = "/v1/orgs/partner/serviceAccounts/app";
pub(in super::super) const ALLOWED: &str =
    "/v1/orgs/acme/serviceAccounts/prog/externalOrganizations/partner";
pub(in super::super) const TRUST: &str = "/v1/orgs/partner/serviceAccounts/app/trusts/acme/prog";
const ROLES_THERE: &str = "/v1/orgs/partner/projects/web/roleBindings";
/// The keys: `prog`'s, another of its own, `app`'s, and one that nobody recorded.
pub(in super::super) const CI: u8 = 1;
const SPARE: u8 = 2;
const OF_APP: u8 = 3;
const NOBODY_S: u8 = 9;

/// The request of a connection that proved the key number `n`, with the bearer `token` beside it.
pub(in super::super) fn beside(
    n: u8,
    token: &str,
    method: &str,
    uri: &str,
    body: Value,
) -> Request<Body> {
    let mut req = request(method, uri, token, body);
    let proved = testing::proved(Some(AdminFingerprint([n; 32])));
    req.extensions_mut().insert(proved);
    req
}

/// Asks to act as `account` of `org`.
fn act_as(org: &str, account: &str, reference: &str) -> Value {
    json!({"organization": org, "service_account": account, "external_id": reference})
}

const IMPERSONATE: &str = "/v1/orgs/acme/sessions:impersonate";

fn labels() -> Value {
    json!({"labels": {"at": Uuid::now_v7()}})
}

/// How long the session of `answer` lasts, in seconds.
fn lasts(answer: &Value) -> i64 {
    let at = |field: &str| {
        let at = answer["session"][field].as_str().unwrap();
        time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).unwrap()
    };
    (at("expire_time") - at("create_time")).whole_seconds()
}

/// What ends it, each a request of an administrator of `acme` or of `partner`.
#[derive(Debug, Clone, Copy)]
enum Ended {
    NewReference,
    NotAllowed,
    KeyRemoved,
    ProgDisabled,
    ProgDeleted,
    ProgElsewhere,
    LetsOut,
    NotTrusted,
    AppDisabled,
    AppDeleted,
    AppElsewhere,
    LetsIn,
    AcmeGone,
}

impl SignedIn {
    /// With `prog`, which is allowed at `partner`, and `app` there, which trusts it and may write in `web`.
    /// Each has a key. The reference that they share.
    pub(in super::super) async fn with_services() -> (Self, String) {
        let s = Self::agreed().await;
        let (reference, _) = s.has_services().await;
        (s, reference)
    }

    /// [`SignedIn::with_services`], of two that agreed: the reference, and where the role of `app` is.
    pub(in super::super) async fn has_services(&self) -> (String, String) {
        self.e.new_account("prog").await;
        self.e.new_key("prog", "ci", CI).await;
        self.e.new_key("prog", "spare", SPARE).await;
        let new = "/v1/orgs/partner/serviceAccounts?service_account_id=app";
        self.e.done("POST", new, json!({})).await;
        let keys = format!("{APP_THERE}/keys");
        self.e.done("POST", &keys, key("own", OF_APP)).await;
        let owner = json!({"kind": "organization", "org": "partner"});
        let to = json!({"kind": "service_account", "owner": owner, "account": "app"});
        let role = json!({"spec": {"role": "editor", "principal": to}});
        let role = self.e.done("POST", ROLES_THERE, role).await;
        let role = role["metadata"]["uid"].as_str().unwrap();
        let reference = self.reference().await;
        self.trusts(&reference).await;
        (reference, format!("{ROLES_THERE}/{role}"))
    }

    /// The reference of `partner` for `prog`, which is allowed there from now on.
    async fn reference(&self) -> String {
        let allowed = self.e.done("PUT", ALLOWED, json!({})).await;
        allowed["external_id"].as_str().unwrap().to_owned()
    }

    async fn trusts(&self, reference: &str) {
        let asked = json!({"external_id": reference});
        self.e.done("PUT", TRUST, asked).await;
    }

    /// The answer to `prog`, which asks to act as `account` of `org`, with its key `ci`.
    async fn asks_to_act(&self, org: &str, account: &str, reference: &str) -> (u16, Value) {
        let asked = act_as(org, account, reference);
        let (status, _, v) = self.send(by(CI, "POST", IMPERSONATE, asked)).await;
        (status.as_u16(), v)
    }

    /// The administrator's change of the account at `uri`, with its etag as it is now.
    pub(in super::super) async fn change_account(&self, uri: &str, spec: Value) {
        let etag = self.e.done("GET", uri, json!({})).await["metadata"]["etag"].clone();
        let body = json!({"etag": etag, "spec": spec});
        self.e.done("PATCH", uri, body).await;
    }

    /// The token of a new session of `prog` as `app`.
    pub(in super::super) async fn acts(&self, reference: &str) -> String {
        let (status, v) = self.asks_to_act("partner", "app", reference).await;
        assert_eq!(status, 201, "{v}");
        v["token"].as_str().unwrap().to_owned()
    }

    /// The status and the answer to `method uri` of who has the key number `n` and `token`.
    async fn with_both(&self, (n, token): (u8, &str), uri: &str) -> (u16, Value) {
        let (status, _, v) = self.send(beside(n, token, "GET", uri, json!(null))).await;
        (status.as_u16(), v)
    }

    async fn ends_service(&self, what: Ended) {
        let done = async |method: &str, uri: &str, body: Value| {
            self.e.done(method, uri, body).await;
        };
        let disabled = json!({"disabled": true});
        let elsewhere = json!({"usable_from": {"addresses": ["198.51.100.0/24"]}});
        match what {
            Ended::NewReference => {
                done("POST", &format!("{ALLOWED}:newExternalId"), json!({})).await;
            }
            Ended::NotAllowed => done("DELETE", ALLOWED, json!({})).await,
            Ended::KeyRemoved => done("DELETE", &format!("{PROG}/keys/ci"), json!({})).await,
            Ended::ProgDisabled => self.change_account(PROG, disabled).await,
            Ended::ProgDeleted => done("DELETE", PROG, json!({})).await,
            Ended::ProgElsewhere => self.change_account(PROG, elsewhere).await,
            Ended::LetsOut => done("DELETE", LETS_OUT, json!({})).await,
            Ended::NotTrusted => done("DELETE", TRUST, json!({})).await,
            Ended::AppDisabled => self.change_account(APP_THERE, disabled).await,
            Ended::AppDeleted => done("DELETE", APP_THERE, json!({})).await,
            Ended::AppElsewhere => self.change_account(APP_THERE, elsewhere).await,
            Ended::LetsIn => done("PUT", LETS_IN, says(false, true)).await,
            Ended::AcmeGone => self.gone(Vec::new()).await,
        }
    }
}

/// A service account whose organization and the other one say so, of both accounts, acts as the account
/// there: it has the roles of that one, in that organization, and nothing of its own is asked. It is told who
/// it is there and how long its session lasts, and ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_acts_as_the_account_that_trusts_it() {
    let (s, reference) = SignedIn::with_services().await;
    testing::write_project(&s.e.store, "partner", "back").await;
    let (status, v) = s.asks_to_act("partner", "app", &reference).await;
    assert_eq!(status, 201, "{v}");
    let token = v["token"].as_str().unwrap();
    assert!(token.starts_with("torngatv1.acme."), "{token}");
    let app = s.e.done("GET", APP_THERE, json!({})).await["metadata"]["uid"].clone();
    let who = json!({
        "kind": "service_account", "name": "orgs/partner/serviceAccounts/app", "uid": app,
        "acting_for": {"organization": "acme", "account": "prog"},
    });
    assert_eq!(v["who"], who);
    assert_eq!(lasts(&v), 3600);
    assert_eq!(v["session"]["client"], "service-account");

    let me = (CI, token);
    assert_eq!(s.with_both(me, WHO).await, (200, who));
    let (_, session) = s.with_both(me, HERE).await;
    assert_eq!(session["id"], v["session"]["id"]);
    assert_eq!(s.with_both(me, SITE).await.0, 200);
    let write = beside(CI, token, "PATCH", SITE, labels());
    assert_eq!(s.send(write).await.0, 200);
    let back = SITES.replace("web", "back");
    assert_eq!(s.with_both(me, &back).await.0, 403);
    // It is itself at home, and nobody there with the session.
    assert_eq!(s.with_both(me, WHOAMI).await.0, 401);
    let (_, _, v) = s.send(by(CI, "GET", WHOAMI, json!(null))).await;
    assert_eq!(v["name"], "orgs/acme/serviceAccounts/prog");

    let out = beside(CI, token, "DELETE", HERE, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    assert_eq!(s.with_both(me, WHO).await, (401, nothing(&s).await));
    assert_eq!(s.exact_switches().await, 0);
    s.end().await;
}

/// The session is worth nothing without the key that it was made with, and that key alone nothing there: each
/// pair of a key and a bearer is judged by one rule, on every kind of route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_pair_of_a_key_and_a_bearer_is_judged_by_one_rule() {
    /// Who a pair is taken for.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Is {
        Nobody,
        Administrator,
        Service,
        /// `app` itself.
        App,
        /// `ann` of `acme`, a guest.
        Guest,
    }
    let (s, reference) = SignedIn::with_services().await;
    s.grant_guest(&site(), "editor", "ann").await;
    let key = testing::admin_key().1;
    let ann = s.signed("ann").await;
    let of_ann = s.switches(&ann).await;
    let service = s.acts(&reference).await;
    let wrong = format!("{}.{}", service.rsplit_once('.').unwrap().0, "0".repeat(64));
    let bearers = [
        ("none", None),
        ("an impersonation", Some(service.as_str())),
        ("the same with another secret", Some(&wrong)),
        ("a person's visit", Some(&of_ann)),
        ("a session at home", Some(&ann)),
        ("no token", Some("torngatv1.acme.x")),
    ];
    let numbered = |n: u8| Some(AdminFingerprint([n; 32]));
    let keys = [
        ("none", None),
        ("an administrator's", Some(key)),
        ("the service's", numbered(CI)),
        ("another of the service's", numbered(SPARE)),
        ("the account's own", numbered(OF_APP)),
        ("nobody's", numbered(NOBODY_S)),
    ];
    let mut let_in = 0;
    for (key, proved) in keys {
        for (bearer, token) in bearers {
            let is = match (key, bearer) {
                ("an administrator's", _) => Is::Administrator,
                ("the service's", "an impersonation") => Is::Service,
                ("none", "a person's visit") => Is::Guest,
                ("the account's own", "none" | "a session at home" | "no token") => Is::App,
                _ => Is::Nobody,
            };
            let ask = async |method: &str, uri: &str, body: Value| {
                let mut req = request(method, uri, token.unwrap_or_default(), body);
                if token.is_none() {
                    req.headers_mut().remove(header::AUTHORIZATION);
                }
                req.extensions_mut().insert(testing::proved(proved));
                let (status, _, v) = s.send(req).await;
                (status.as_u16(), v)
            };
            let what = format!("{key} key, {bearer}: {is:?}");
            let third = json!({"organization": "third"});
            let known = ![Is::Nobody, Is::Administrator].contains(&is);
            // An administrator's key is known, and does nothing on the customers' API.
            let refused = if is == Is::Administrator { 403 } else { 401 };
            let want = if known { 200 } else { refused };
            assert_eq!(ask("GET", SITE, json!(null)).await.0, want, "{what}");
            assert_eq!(ask("PATCH", SITE, labels()).await.0, want, "{what}");
            let (status, v) = ask("GET", WHO, json!(null)).await;
            assert_eq!(status, want, "{what}");
            let kind = match is {
                Is::Nobody | Is::Administrator => json!(null),
                Is::Service | Is::App => json!("service_account"),
                Is::Guest => json!("user"),
            };
            assert_eq!(v["kind"], kind, "{what}");
            let session = match is {
                Is::Nobody | Is::Administrator => refused,
                Is::App => 400,
                Is::Service | Is::Guest => 200,
            };
            assert_eq!(ask("GET", HERE, json!(null)).await.0, session, "{what}");
            let switch = match is {
                Is::Nobody | Is::Administrator => refused,
                Is::App => 400,
                Is::Service | Is::Guest => 403,
            };
            let (status, v) = ask("POST", "/v1/orgs/partner/sessions:switch", third).await;
            assert_eq!(status, switch, "{what}: {v}");
            // Of no organization, and no path here.
            let version = ask("GET", "/v1/version", json!(null)).await;
            assert_eq!(version.0, refused, "{what}");
            let_in += usize::from(known);
        }
    }
    assert_eq!(let_in, 1 + 1 + 3);
    // Beside a key that is nobody's, or another one, nothing more is told of a session that is over.
    s.ends_service(Ended::NotTrusted).await;
    let (status, v) = s.with_both((CI, &service), WHO).await;
    assert_eq!((status, reason(&v)), (401, &json!(SESSION_ENDED)));
    let nothing = nothing(&s).await;
    for n in [SPARE, NOBODY_S] {
        assert_eq!(
            s.with_both((n, &service), WHO).await,
            (401, nothing.clone())
        );
    }
    s.end().await;
}

/// Whoever may not act there is told so in one way, byte for byte: with another customer's reference or one
/// that is over, as an account that does not trust it, is disabled or is not there, where its own
/// organization does not allow it or the two did not agree, and at an organization that is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_that_may_not_act_there_is_told_one_thing() {
    let (s, reference) = SignedIn::with_services().await;
    testing::write_project(&s.e.store, "third", "web").await;
    let of_third = ALLOWED.replace("partner", "third");
    let of_third = s.e.done("PUT", &of_third, json!({})).await["external_id"].clone();
    let of_third = of_third.as_str().unwrap();
    let new = "/v1/orgs/partner/serviceAccounts?service_account_id=other";
    s.e.done("POST", new, json!({})).await;
    let refused = s.asks_to_act("nowhere", "app", &reference).await;
    assert_eq!(refused.0, 403, "{}", refused.1);
    for (org, account, reference) in [
        ("partner", "app", of_third),
        ("partner", "app", "00".repeat(16).as_str()),
        ("partner", "other", &reference),
        ("partner", "nobody", &reference),
        ("third", "app", of_third),
    ] {
        let told = s.asks_to_act(org, account, reference).await;
        assert_eq!(told, refused, "{org} {account} {reference}");
    }
    for ended in [Ended::NewReference, Ended::NotAllowed] {
        s.ends_service(ended).await;
        let told = s.asks_to_act("partner", "app", &reference).await;
        assert_eq!(told, refused, "{ended:?}");
    }
    // The new one, before the account there has it and after.
    let now = s.reference().await;
    assert_ne!(now, reference);
    let told = s.asks_to_act("partner", "app", &now).await;
    assert_eq!(told, refused);
    s.trusts(&now).await;
    s.acts(&now).await;
    for ended in [Ended::AppDisabled, Ended::LetsOut] {
        s.ends_service(ended).await;
        let told = s.asks_to_act("partner", "app", &now).await;
        assert_eq!(told, refused, "{ended:?}");
        s.change_account(APP_THERE, json!({"disabled": false}))
            .await;
    }
    s.agree().await;
    s.acts(&now).await;

    // What the request itself says is told before any of it; so is who has no session.
    let of_person = json!({"organization": "partner"});
    let of_service = act_as("partner", "app", &now);
    let ann = s.signed("ann").await;
    for (req, told) in [
        (
            by(CI, "POST", SWITCHES, of_person.clone()),
            "a service account uses",
        ),
        (
            request("POST", IMPERSONATE, &ann, of_service.clone()),
            "for a service account",
        ),
    ] {
        let (status, _, v) = s.send(req).await;
        let said = v["error"]["message"].as_str().unwrap();
        assert!(status == 400 && said.contains(told), "{v}");
    }
    let (status, v) = s.e.by_key("POST", IMPERSONATE, of_service).await;
    assert_eq!(status, 400, "an administrator's key: {v}");
    assert_eq!(s.asks_to_act("acme", "app", &now).await.0, 400);
    s.end().await;
}

/// Whatever either organization does to end it ends it at the next request, and a write that was let in
/// before is not made. The account there, asked with the old reference, is then no way back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_ends_with_what_it_rests_on() {
    for what in [
        Ended::NewReference,
        Ended::NotAllowed,
        Ended::KeyRemoved,
        Ended::ProgDisabled,
        Ended::ProgDeleted,
        Ended::ProgElsewhere,
        Ended::LetsOut,
        Ended::NotTrusted,
        Ended::AppDisabled,
        Ended::AppDeleted,
        Ended::AppElsewhere,
        Ended::LetsIn,
        Ended::AcmeGone,
    ] {
        let (s, reference) = SignedIn::with_services().await;
        let token = s.acts(&reference).await;
        let at_web = |req| at_address("203.0.113.7:4000", req);
        let get = |uri: &str| at_web(beside(CI, &token, "GET", uri, json!(null)));
        assert_eq!(s.send(get(SITE)).await.0, 200, "{what:?}");
        let was = s.e.raw(SITE_KEY).await;
        let req = at_web(beside(CI, &token, "PATCH", SITE, labels()));
        let (status, v) = s
            .write(req, SITE_KEY, async || s.ends_service(what).await)
            .await;
        assert_eq!(s.e.raw(SITE_KEY).await, was, "{what:?}");
        // Whoever changes what one organization says of the other removes the switches.
        let want = match what {
            Ended::LetsOut | Ended::LetsIn => json!(null),
            _ => json!(SESSION_ENDED),
        };
        assert_eq!((status, reason(&v)), (401, &want), "{what:?}: {v}");
        for uri in [WHO, SITE, HERE] {
            let (status, _, v) = s.send(get(uri)).await;
            let told = (status.as_u16(), reason(&v));
            assert_eq!(told, (401, &want), "{what:?} {uri}");
        }
        let asked = act_as("partner", "app", &reference);
        let again = s.send(at_web(by(CI, "POST", IMPERSONATE, asked))).await;
        assert!([401, 403].contains(&again.0.as_u16()), "{what:?}");
        s.end().await;
    }
}

/// Of the same names, another account and another organization are not those that were trusted; and a session
/// from before an agreement that was ended and made again stays over, also when it was not removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_is_of_what_was_there_when_it_was_made() {
    let (s, reference) = SignedIn::with_services().await;
    for key in [LETS_OUT_KEY, LETS_IN_KEY] {
        let token = s.acts(&reference).await;
        let was = s.e.raw(key).await.value;
        s.e.delete(key).await;
        s.e.put_raw(key, was).await;
        let (status, v) = s.with_both((CI, &token), WHO).await;
        assert_eq!((status, reason(&v)), (401, &json!(SESSION_ENDED)), "{key}");
    }

    let token = s.acts(&reference).await;
    let is_over = async |key: &str, field: &[&str], what: &str| {
        let was = s.e.raw(key).await.value;
        let mut other: Value = serde_json::from_slice(&was).unwrap();
        let mut at = &mut other;
        for part in field {
            at = match part.parse::<usize>() {
                Ok(n) => &mut at[n],
                Err(_) => &mut at[*part],
            };
        }
        *at = json!(Uuid::from_u128(77));
        s.e.put(key, other).await;
        let (status, v) = s.with_both((CI, &token), WHO).await;
        let told = (status, reason(&v));
        assert_eq!(told, (401, &json!(SESSION_ENDED)), "{what} {field:?}");
        s.e.put_raw(key, was).await;
        assert_eq!(s.with_both((CI, &token), WHO).await.0, 200, "{what}");
    };
    let half = "01".repeat(16);
    let of_key = format!("iam/orgs/acme/accountkeys/{half}/{half}");
    let app = "iam/orgs/partner/serviceaccounts/app";
    is_over(&of_key, &["account_uid"], "the key").await;
    is_over(&of_key, &["organization_uid"], "the key").await;
    let allowed = "iam/orgs/acme/outsideaccounts/prog/partner";
    is_over(allowed, &["account_uid"], "what is allowed").await;
    is_over(app, &["uid"], "the account").await;
    is_over(app, &["owner_uid"], "the account").await;
    is_over(app, &["trusts", "0", "account_uid"], "the trust").await;
    is_over(app, &["trusts", "0", "organization_uid"], "the trust").await;
    s.end().await;
}

/// A service has 32 sessions as one account at most. One more is refused and ends none; one that is over
/// makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_has_a_number_of_sessions_and_none_is_ended_for_another() {
    let (s, reference) = SignedIn::with_services().await;
    let first = s.acts(&reference).await;
    for _ in 1..MAX_SESSIONS_OF_SERVICE {
        s.acts(&reference).await;
    }
    assert_eq!(
        (MAX_SESSIONS_OF_SERVICE, s.exact_switches().await),
        (32, 32)
    );
    let (status, v) = s.asks_to_act("partner", "app", &reference).await;
    let told = (status, reason(&v));
    assert_eq!(told, (429, &json!(SERVICE_SESSIONS_FULL)), "{v}");
    assert_eq!(s.exact_switches().await, 32);
    assert_eq!(s.with_both((CI, &first), WHO).await.0, 200);
    // People of the same organization still go there.
    let ann = s.signed("ann").await;
    s.switches(&ann).await;

    let out = beside(CI, &first, "DELETE", HERE, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    let last = s.acts(&reference).await;
    assert_eq!(s.exact_switches().await, 33);
    // One whose hour is over goes for the next.
    let id = last.rsplit('.').nth(1).unwrap();
    let all = Prefix::new("iam", ["orgs", "partner", "visits", "acme", "sessions"]).unwrap();
    let (rows, _) = s.e.store.read_prefixes(&[all]).await.unwrap();
    let mut rows = rows.into_iter();
    let (key, v) = rows.find(|(key, _)| key.as_str().ends_with(id)).unwrap();
    let mut over: Value = serde_json::from_slice(&v.value).unwrap();
    let now = now();
    let ago = |minutes| {
        let at = now - time::Duration::minutes(minutes);
        let at = at.format(&time::format_description::well_known::Rfc3339);
        json!(at.unwrap())
    };
    (over["create_time"], over["expire_time"]) = (ago(61), ago(1));
    s.e.put(key.as_str(), over).await;
    let (status, v) = s.with_both((CI, &last), WHO).await;
    assert_eq!((status, reason(&v)), (401, &json!(SESSION_ENDED)));
    s.acts(&reference).await;
    assert_eq!(s.exact_switches().await, 33);
    assert_eq!(s.asks_to_act("partner", "app", &reference).await.0, 429);
    s.end().await;
}

/// The sessions of a key that was removed let nobody in, and do not keep the service's other key out; nor
/// do those of a reference that is replaced, which go for the next ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_that_let_nobody_in_do_not_keep_a_service_out() {
    let (s, reference) = SignedIn::with_services().await;
    for _ in 0..MAX_SESSIONS_OF_SERVICE {
        s.acts(&reference).await;
    }
    s.ends_service(Ended::KeyRemoved).await;
    let spare = async |reference: &str| {
        let asked = act_as("partner", "app", reference);
        let (status, _, v) = s.send(by(SPARE, "POST", IMPERSONATE, asked)).await;
        (status.as_u16(), v)
    };
    for made in 1..=MAX_SESSIONS_OF_SERVICE {
        let (status, v) = spare(&reference).await;
        assert_eq!(status, 201, "{made}: {v}");
    }
    let (status, v) = spare(&reference).await;
    let told = (status, reason(&v));
    assert_eq!(told, (429, &json!(SERVICE_SESSIONS_FULL)), "{v}");
    assert_eq!(s.exact_switches().await, 64);

    // Eight of those of the old reference go for each new one, as many as one write removes.
    s.ends_service(Ended::NewReference).await;
    let new = s.reference().await;
    assert_ne!(new, reference);
    s.trusts(&new).await;
    for left in [57, 50] {
        let (status, v) = spare(&new).await;
        assert_eq!(status, 201, "{v}");
        assert_eq!(s.exact_switches().await, left);
    }
    s.end().await;
}

/// A session lasts no longer than the key it was made with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_ends_no_later_than_its_key() {
    let (s, reference) = SignedIn::with_services().await;
    s.key_ends(CI, now() + time::Duration::minutes(10)).await;
    let (_, v) = s.asks_to_act("partner", "app", &reference).await;
    assert!((590..=600).contains(&lasts(&v)), "{v}");
    s.end().await;
}

/// The addresses that the account's keys work from hold its session elsewhere too. There it is told that the
/// session is over; at home, where it then goes, the key is refused as one that nobody has (S-R27), and
/// `whoami` from a good address says what is compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_is_used_from_its_addresses_alone() {
    const INSIDE: &str = "203.0.113.7:4000";
    const EXTERNAL: &str = "198.51.100.7:4000";
    let (s, reference) = SignedIn::with_services().await;
    let ranges = json!({"usable_from": {"addresses": ["203.0.113.0/24"]}});
    s.change_account(PROG, ranges).await;
    let asked = act_as("partner", "app", &reference);
    let make = |peer| at_address(peer, by(CI, "POST", IMPERSONATE, asked.clone()));
    let (status, _, v) = s.send(make(INSIDE)).await;
    assert_eq!(status, 201, "{v}");
    let token = v["token"].as_str().unwrap();
    let get = |uri: &str| beside(CI, token, "GET", uri, json!(null));
    assert_eq!(s.send(at_address(INSIDE, get(SITE))).await.0, 200);
    let (_, _, v) = s.send(at_address(INSIDE, get(WHO))).await;
    assert_eq!(v["source"], "203.0.113.7");
    // An address that is not known is in no range.
    for req in [at_address(EXTERNAL, get(SITE)), get(SITE)] {
        let (status, _, v) = s.send(req).await;
        let told = (status.as_u16(), reason(&v));
        assert_eq!(told, (401, &json!(SESSION_ENDED)), "{v}");
    }
    let (status, _, v) = s.send(make(EXTERNAL)).await;
    assert_eq!((status.as_u16(), v), (401, nothing(&s).await));
    s.end().await;
}

/// The addresses of the account that it acts as hold it too: a session is made, and each request with it
/// let in, only from an address that both accounts have. The refusals are those of whatever else is missing,
/// so nothing is told of the list there, and a list set later counts at the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_is_used_from_the_addresses_of_both_accounts() {
    const PROG_S: &str = "203.0.113.7:4000";
    const BOTH: &str = "192.0.2.7:4000";
    const APP_S: &str = "198.51.100.7:4000";
    let (s, reference) = SignedIn::with_services().await;
    let ranges = async |account: &str, ranges: &[&str]| {
        let from = json!({"usable_from": {"addresses": ranges}});
        s.change_account(account, from).await;
    };
    let asked = async |peer: &str, reference: &str| {
        let req = by(CI, "POST", IMPERSONATE, act_as("partner", "app", reference));
        let (status, _, v) = s.send(at_address(peer, req)).await;
        (status.as_u16(), v)
    };
    let refused = asked(APP_S, &"00".repeat(16)).await;
    assert_eq!(refused.0, 403, "{}", refused.1);
    let (_, made) = asked(APP_S, &reference).await;
    let token = made["token"].as_str().unwrap();
    let used = async |peer: Option<&str>, method: &str, uri: &str| {
        let req = beside(CI, token, method, uri, labels());
        let req = match peer {
            Some(peer) => at_address(peer, req),
            None => req,
        };
        let (status, _, v) = s.send(req).await;
        (status.as_u16(), reason(&v).clone())
    };
    let over = (401, json!(SESSION_ENDED));

    // The list there alone, set while the session lasts.
    ranges(APP_THERE, &["192.0.2.0/24", "198.51.100.0/24"]).await;
    for peer in [Some(PROG_S), None] {
        for (method, uri) in [
            ("GET", SITE),
            ("PATCH", SITE),
            ("GET", WHO),
            ("DELETE", HERE),
        ] {
            assert_eq!(used(peer, method, uri).await, over, "{method} {uri}");
        }
    }
    assert_eq!(asked(PROG_S, &reference).await, refused);
    assert_eq!(s.asks_to_act("partner", "app", &reference).await, refused);
    for peer in [BOTH, APP_S] {
        assert_eq!(used(Some(peer), "PATCH", SITE).await.0, 200, "{peer}");
        assert_eq!(asked(peer, &reference).await.0, 201, "{peer}");
    }

    // Both lists: what one of them has is not enough.
    ranges(PROG, &["192.0.2.0/24", "203.0.113.0/24"]).await;
    for peer in [PROG_S, APP_S] {
        assert_eq!(used(Some(peer), "GET", SITE).await, over, "{peer}");
    }
    assert_eq!(asked(PROG_S, &reference).await, refused);
    assert_eq!(asked(APP_S, &reference).await, (401, nothing(&s).await));
    assert_eq!(used(Some(BOTH), "GET", SITE).await.0, 200);
    assert_eq!(asked(BOTH, &reference).await.0, 201);

    // Without its list the account there takes every address again.
    s.change_account(APP_THERE, json!({"usable_from": null}))
        .await;
    assert_eq!(used(Some(PROG_S), "GET", SITE).await.0, 200);
    assert_eq!(asked(PROG_S, &reference).await.0, 201);
    s.end().await;
}

/// The log says which of the two accounts an address is not one of, for the operator alone.
#[tokio::test]
async fn the_log_says_whose_addresses_refused_a_service() {
    use crate::places::tests::logged;
    let (s, reference) = SignedIn::with_services().await;
    let token = s.acts(&reference).await;
    let uid = async |uri: &str| {
        let read = s.e.done("GET", uri, json!({})).await;
        read["metadata"]["uid"].as_str().unwrap().to_owned()
    };
    let (app, prog) = (uid(APP_THERE).await, uid(PROG).await);
    let from = |peer, req| at_address(peer, req);
    let outside = "203.0.113.7:4000";
    s.ends_service(Ended::AppElsewhere).await;
    {
        let (_set, lines) = logged("the account it would act as does not work from");
        let ask = by(
            CI,
            "POST",
            IMPERSONATE,
            act_as("partner", "app", &reference),
        );
        assert_eq!(s.send(from(outside, ask)).await.0, 403);
        let lines = lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&app) && lines[0].contains("203.0.113.7"));
    }
    for whose in ["the account that it acts as", "its own account"] {
        if whose == "its own account" {
            s.change_account(APP_THERE, json!({"usable_from": null}))
                .await;
            s.ends_service(Ended::ProgElsewhere).await;
        }
        // At most one line in a few seconds, and another test of this process can have had it.
        let (_set, lines) = logged("an account does not work from");
        let said = async {
            while lines().is_empty() {
                let req = beside(CI, &token, "GET", SITE, json!(null));
                assert_eq!(s.send(from(outside, req)).await.0, 401);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        };
        let waited = tokio::time::timeout(std::time::Duration::from_secs(60), said).await;
        assert!(waited.is_ok(), "{whose}");
        let line = &lines()[0];
        assert!(line.contains(&format!("not_of=\"{whose}\"")), "{line}");
        assert!(line.contains(&app) && line.contains(&prog), "{line}");
    }
    s.end().await;
}

/// A program that goes on with a session that is no longer stored costs its address one refusal, as an
/// unknown key does. A session that is there with another secret, or beside another key, costs one each time,
/// and one that is over none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_s_switch_that_is_gone_counts_once() {
    let (s, reference) = SignedIn::with_services().await;
    let (gone, good) = (s.acts(&reference).await, s.acts(&reference).await);
    let out = beside(CI, &gone, "DELETE", HERE, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    let wrong = format!("{}.{}", good.rsplit_once('.').unwrap().0, "0".repeat(64));
    let ask = async |from: &Limited, n: u8, token: &str| {
        let req = beside(n, token, "GET", WHO, json!(null));
        s.send(sent_from(from, req)).await.0.as_u16()
    };
    let one = an_address();
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(ask(&one, CI, &gone).await, 401);
    }
    assert_eq!(ask(&one, CI, &good).await, 200);
    for (n, token) in [(CI, &wrong), (SPARE, &good)] {
        let from = an_address();
        for _ in 0..MAX_REFUSALS {
            assert_eq!(ask(&from, n, token).await, 401);
        }
        assert_eq!(ask(&from, CI, &good).await, 429);
    }
    s.ends_service(Ended::NotTrusted).await;
    let over = an_address();
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(ask(&over, CI, &good).await, 401);
    }
    s.end().await;
}

/// The suspension of either organization keeps a service from changing anything, says whose it is, and lets it
/// read; also when it comes between the decision and the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_of_either_organization_holds_a_service_s_switch() {
    for suspended in ["acme", "partner"] {
        let (s, reference) = SignedIn::with_services().await;
        let token = s.acts(&reference).await;
        let was = s.e.raw(SITE_KEY).await;
        let suspension = async || {
            let suspension =
                json!({"organization": suspended, "level": "stopped", "reason": "unpaid"});
            s.e.done("POST", "/v1/platform/suspensions", suspension)
                .await;
        };
        let write = || beside(CI, &token, "PATCH", SITE, labels());
        let raced = s.write(write(), SITE_KEY, suspension).await;
        let after = s.send(write()).await;
        for (status, v) in [raced, (after.0.as_u16(), after.2)] {
            assert_eq!(
                (status, reason(&v)),
                (403, &json!("SUSPENDED")),
                "{suspended}: {v}"
            );
            let said = v["error"]["message"].as_str().unwrap();
            let named = format!("orgs/{suspended} is suspended");
            assert!(said.starts_with(&named), "{said}");
        }
        assert_eq!(s.e.raw(SITE_KEY).await, was, "{suspended}");
        assert_eq!(s.with_both((CI, &token), SITE).await.0, 200, "{suspended}");
        s.end().await;
    }
}

/// Without a role of the account that it acts as, a service does nothing: it calls what needs no permission
/// of a guest, and no more. With `admin` it makes no key there: a way to stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_without_a_role_is_denied_on_every_route() {
    use crate::routes::{Access, Verb};
    let s = SignedIn::agreed().await;
    let (reference, role) = s.has_services().await;
    let token = s.acts(&reference).await;
    let keys = format!("{APP_THERE}/keys");
    let owner = json!({"kind": "organization", "org": "partner"});
    let to = json!({"kind": "service_account", "owner": owner, "account": "app"});
    let admin = json!({"spec": {"role": "admin", "principal": to}});
    let on = "/v1/orgs/partner/roleBindings";
    let admin = s.e.done("POST", on, admin).await["metadata"]["uid"].clone();
    let new = beside(CI, &token, "POST", &keys, key("mine", 7));
    let (status, _, v) = s.send(new).await;
    assert_eq!(status, 403, "{v}");
    let read = beside(CI, &token, "GET", APP_THERE, json!(null));
    assert_eq!(s.send(read).await.0, 200);
    let gone = format!("{on}/{}", admin.as_str().unwrap());
    s.e.done("DELETE", &gone, json!({})).await;
    s.e.done("DELETE", &role, json!({})).await;

    let mut token = s.acts(&reference).await;
    let table = crate::routes::table();
    let mut denied = 0;
    let of_customers = |r: &&crate::routes::Route| r.path.starts_with("/v1/orgs/");
    for route in table.routes().iter().filter(of_customers) {
        let named = route.path.replace("{org}", "partner");
        let named = named.replace("{project}", "web").replace("{part}", "1");
        let uri = named.replace(['{', '}'], "");
        let method = format!("{:?}", route.verb).to_uppercase();
        let (status, _, v) = s.send(beside(CI, &token, &method, &uri, json!({}))).await;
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
            token = s.acts(&reference).await;
        }
    }
    assert!(denied > 20, "{denied}");
    s.end().await;
}

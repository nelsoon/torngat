//! A person's token through the gate (`crate::tokens`), against a provider on loopback.

use axum::http::{HeaderMap, HeaderValue, Method};
use torngat_oidc::testing::{Answer as Sends, DISCOVERY, Double};
use torngat_oidc::{ProviderKeys, Record, Unverified};
use torngat_store::Operation;

mod account;
mod addresses;
mod bound;
mod bounds;
mod code;
mod console;
mod exchange;
mod groups;
mod judged;
mod local;
mod passkey;
mod providers;
mod renewal;
mod requests;
mod session;
mod switch;
mod users;
mod web;

use super::custom::{READS as ROLE_READS, give_own};
use super::custom_routes::{NEW_OPS, OPS, OPS_KEY, ROLES};
use super::grants::ACME;
use super::rules::{denied_by, rule_key};
use super::suspension::LEVELS;
use super::*;
use crate::Listener;
use crate::auth::{Limited, RefusalLimit, Source};
use crate::handlers::now;
use crate::tokens::{Checked, MAX_KEPT, READS, SignIn, Token, checks, take_token, verified};

const WHOAMI: &str = "/v1/orgs/acme/whoami";
const SESSIONS: &str = "/v1/orgs/acme/sessions";
const CURRENT: &str = "/v1/orgs/acme/sessions/current";
const NETWORK_KEY: &str = "network/orgs/acme/projects/web/networks/n1";
const NETWORK: &str = "/v1/orgs/acme/projects/web/networks/n1";

/// The secret of every sign-in here, and the `nonce` made of it. Made apart, by another program.
const SECRET: &str = "c2lnbi1pbi1zZWNyZXQtb2YtdGhlLXRlc3RzLTAwMDA";
const NONCE: &str = "torngatc1.dSyXDVhV18p5iWfENsclhwYrwbkve1U3P76CMn-khSU";

/// An API that reads the tokens of `idp`, whose keys it holds already, for `acme`.
struct SignedIn {
    e: Env,
    idp: Double,
    keys: ProviderKeys,
    app: axum::Router,
}

type Answered = (StatusCode, HeaderMap, Value);

/// What `app` answers.
async fn answer_of(app: axum::Router, req: Request<Body>) -> Answered {
    let (head, body) = app.oneshot(req).await.unwrap().into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (head.status, head.headers, body)
}

impl SignedIn {
    async fn new() -> Self {
        let s = Self::without_keys().await;
        assert_eq!(s.exchange(&s.token("ann")).await.0, 503);
        s.keys.settled().await;
        s
    }

    async fn without_keys() -> Self {
        let e = Env::new().await;
        let idp = Double::start().await;
        let keys = ProviderKeys::for_tests(idp.names());
        let app = customers(&e.st, &keys);
        let s = Self { e, idp, keys, app };
        s.e.put(IDP_KEY, s.record(&org(), IDP)).await;
        s
    }

    /// The record of `idp` in the organization `of`.
    fn record(&self, of: &Scope, uid: Uuid) -> Value {
        let mut record = provider(of, uid);
        record["spec"]["issuer"] = json!(torngat_oidc::testing::ISSUER);
        record["spec"]["ca"] = json!(self.idp.ca());
        record["spec"]["groups_are_names"] = json!(true);
        record
    }

    /// Changes the record of `acme`'s provider, as every writer of one does: other settings are another
    /// generation of it.
    async fn change(&self, change: impl FnOnce(&mut Value)) {
        let value = self.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap();
        let was: Value = serde_json::from_slice(&value.value).unwrap();
        let mut record = was.clone();
        change(&mut record);
        let generation = was["metadata"]["generation"].as_u64().unwrap();
        let another = u64::from(record["spec"] != was["spec"]);
        record["metadata"]["generation"] = json!(generation + another);
        let value = record.to_string().into_bytes();
        let key = at(IDP_KEY);
        self.e
            .moves(&org(), vec![Operation::Put { key, value }])
            .await;
    }

    /// The claims of `subject`'s token, issued now and good for ten minutes, of a sign-in with [`SECRET`].
    fn claims(subject: &str) -> Value {
        let now = now().unix_timestamp();
        json!({"iss": torngat_oidc::testing::ISSUER, "aud": "torngat", "sub": subject,
               "iat": now, "exp": now + 600, "groups": ["dev"], "nonce": NONCE})
    }

    fn token(&self, subject: &str) -> String {
        self.idp.token(&Self::claims(subject))
    }

    /// A token of `ann` whose claims are the usual ones with `claims` in their place.
    fn token_with(&self, claims: Value) -> String {
        let mut all = Self::claims("ann");
        for (name, value) in claims.as_object().unwrap() {
            all[name] = value.clone();
        }
        self.idp.token(&all)
    }

    async fn send(&self, req: Request<Body>) -> Answered {
        answer_of(self.app.clone(), req).await
    }

    /// The answer to `req` with an administrator's key.
    async fn send_by_key(&self, mut req: Request<Body>) -> Answered {
        req.extensions_mut().insert(testing::admin());
        self.send(req).await
    }

    async fn exchange(&self, token: &str) -> Answered {
        self.send(exchange(token)).await
    }

    /// The text of a session made with the provider's `token`.
    async fn exchanged(&self, token: &str) -> String {
        let (status, _, v) = self.exchange(token).await;
        assert_eq!(status, 201, "{v}");
        v["token"].as_str().unwrap().to_owned()
    }

    /// The text of a new session of `subject`.
    async fn signed(&self, subject: &str) -> String {
        self.exchanged(&self.token(subject)).await
    }

    async fn get(&self, uri: &str, token: &str) -> Answered {
        self.send(request("GET", uri, token, json!(null))).await
    }

    /// The answer to `token`'s change of the network `n1`, with `meanwhile` between its decision and its
    /// write.
    async fn patch(&self, token: &str, meanwhile: impl AsyncFnOnce()) -> (u16, Value) {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let req = request("PATCH", NETWORK, token, body);
        self.write(req, NETWORK_KEY, meanwhile).await
    }

    /// The answer to `req`, which writes `key`, with `meanwhile` between its decision and its write.
    async fn write(
        &self,
        req: Request<Body>,
        key: &str,
        meanwhile: impl AsyncFnOnce(),
    ) -> (u16, Value) {
        let (reached, go) = self.e.store.pause_next_get(at(key));
        let mut sent = std::pin::pin!(self.send(req));
        tokio::select! {
            (status, _, v) = &mut sent => panic!("answered before its write: {status} {v}"),
            reached = reached => reached.unwrap(),
        }
        meanwhile().await;
        drop(go);
        let (status, _, v) = sent.await;
        (status.as_u16(), v)
    }

    async fn end(self) {
        self.e.store.shutdown().await.unwrap();
    }
}

/// For a test of what is not a sign-in: the customers' API of an [`Env`], and a session in `acme` of each of
/// `people`.
pub(super) async fn signed_in<const N: usize>(
    people: [&str; N],
) -> (Env, axum::Router, [String; N]) {
    let s = SignedIn::new().await;
    let mut sessions = people.map(str::to_owned);
    for one in &mut sessions {
        *one = s.signed(one).await;
    }
    (s.e, s.app, sessions)
}

/// What `app` answers to who has the session `token`, done.
pub(super) async fn done_by(
    (app, token): (&axum::Router, &str),
    method: &str,
    uri: &str,
    body: Value,
) -> Value {
    let (status, _, v) = answer_of(app.clone(), request(method, uri, token, body)).await;
    assert_eq!(status, 200, "{method} {uri}: {v}");
    v
}

/// The customers' API of `st`, on the handle that it is to have as a program (#571): whatever it reads
/// and writes for a person is on its own lists.
fn customers(st: &AppState, keys: &ProviderKeys) -> axum::Router {
    let state = testing::given_to(crate::routes::Side::Tenant, st.clone());
    crate::customers_router(state, keys.clone())
}

/// A request from the network, of a connection that proved no key.
fn request(method: &str, uri: &str, token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .extension(testing::proved(None))
        .extension(Listener::Network)
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// The request that exchanges `token` for a session.
fn exchange(token: &str) -> Request<Body> {
    let asked = json!({"grant": "provider_token", "client": "cli", "secret": SECRET});
    request("POST", SESSIONS, token, asked)
}

/// `token` as a request brings it.
fn taken(token: &str) -> Token {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
    headers.insert(header::AUTHORIZATION, value);
    take_token(&mut headers).unwrap()
}

fn acme() -> Name {
    Name::new("acme").unwrap()
}

fn reason(v: &Value) -> &Value {
    &v["error"]["details"][0]["reason"]
}

/// Somebody whose provider signed the token they made a session of is who it says, in that organization, without any role,
/// and does what the roles granted to them or to their group give. Until the provider's keys were
/// fetched, they are told to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_signs_in_and_has_what_is_granted_to_them() {
    let s = SignedIn::without_keys().await;
    let ann = s.token("ann");
    let (status, head, v) = s.exchange(&ann).await;
    assert_eq!(
        (status.as_u16(), &head["retry-after"]),
        (503, &"1".parse().unwrap())
    );
    assert_eq!(
        v["error"]["message"],
        "a sign-in cannot be checked now: retry"
    );
    s.keys.settled().await;

    let ann = s.exchanged(&ann).await;
    let (status, _, v) = s.get(WHOAMI, &ann).await;
    assert_eq!(status, 200, "{v}");
    let until = v["until"].clone();
    let want = json!({
        "kind": "user", "organization": "acme", "provider": "idp", "provider_uid": IDP,
        "subject": "ann", "groups": ["dev"], "groups_are_names": true, "until": until,
    });
    assert_eq!(v, want);
    // What a token says nothing of is told apart from "in no group".
    let mut silent = SignedIn::claims("ann");
    silent.as_object_mut().unwrap().remove("groups");
    let (_, _, v) = s
        .get(WHOAMI, &s.exchanged(&s.idp.token(&silent)).await)
        .await;
    assert_eq!(v["groups"], json!(null));
    let none = s.exchanged(&s.token_with(json!({"groups": []}))).await;
    let (_, _, v) = s.get(WHOAMI, &none).await;
    assert_eq!(v["groups"], json!([]));

    assert_eq!(s.get(NETWORKS, &ann).await.0, 403);
    s.e.grant(&web(), "viewer", "ann").await;
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    let bob = s.signed("bob").await;
    assert_eq!(s.get(NETWORKS, &bob).await.0, 403);
    let new = request("POST", NEW_NETWORK, &ann, network());
    assert_eq!(s.send(new).await.0, 403, "a viewer does not write");
    s.e.grant(&web(), "editor", "ann").await;
    let new = request("POST", NEW_NETWORK, &ann, network());
    let (status, _, v) = s.send(new).await;
    assert_eq!(status, 200, "{v}");
    s.end().await;
}

/// Somebody who signed in gives a role of their organization's own to another, who has from then on
/// what it holds and gives it to nobody, and takes it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_signed_in_gives_an_own_role_and_takes_it_back() {
    let s = SignedIn::new().await;
    s.e.role("reader", 1, &["network.networks.list"]).await;
    s.e.grant(&org(), "admin", "ann").await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    assert_eq!(s.get(NETWORKS, &bob).await.0, 403);
    let give = |by: &str, to: &str| request("POST", ACME, by, give_own("reader", to));
    let (status, _, made) = s.send(give(&ann, "bob")).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(s.get(NETWORKS, &bob).await.0, 200);
    let new = request("POST", NEW_NETWORK, &bob, network());
    assert_eq!(s.send(new).await.0, 403);
    assert_eq!(s.send(give(&bob, "eve")).await.0, 403);
    let one = format!("{ACME}/{}", made["metadata"]["uid"].as_str().unwrap());
    let (status, _, v) = s.send(request("DELETE", &one, &ann, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.get(NETWORKS, &bob).await.0, 403);
    s.end().await;
}

/// Everyone who signed in to an organization reads its roles, also without any, and who may makes
/// one of what they hold; its record names them. A write of a role by somebody whose provider was
/// stopped since it was decided is refused. Nobody else reads any of it, and is not told whether
/// there is such an organization; nor does a person read the platform's list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_signed_in_reads_and_makes_the_organization_s_roles() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    let make = |by: &str| {
        let body = json!({"title": "Operations", "permissions": ROLE_READS});
        request("POST", NEW_OPS, by, body)
    };
    assert_eq!(s.send(make(&bob)).await.0, 403);
    let (status, _, made) = s.send(make(&ann)).await;
    assert_eq!(status, 200, "{made}");
    let stored = async || s.e.store.get(&at(OPS_KEY)).await.unwrap().unwrap();
    let was = stored().await;
    let record: Value = serde_json::from_slice(&was.value).unwrap();
    let by = record["created_by"].as_str().unwrap();
    assert!(by.contains("\"ann\""), "{by}");

    let (status, _, all) = s.get(ROLES, &bob).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(all["items"].as_array().unwrap().last(), Some(&made));
    let (status, _, one) = s.get(OPS, &bob).await;
    assert_eq!((status.as_u16(), one), (200, made));

    let stop = async || s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    for (method, body) in [("PATCH", json!({"title": "New"})), ("DELETE", json!({}))] {
        // Of a new session each time, as the stop ended the one before.
        let req = request(method, OPS, &s.signed("ann").await, body);
        let (status, v) = s.write(req, OPS_KEY, stop).await;
        assert_eq!(status, 401, "{method}: {v}");
        assert_eq!(stored().await, was, "{method}");
        s.change(|r| r["spec"]["disabled"] = json!(false)).await;
        tokio::time::sleep(crate::tokens::KEPT).await;
    }
    let ann = s.signed("ann").await;

    testing::write_project(&s.e.store, "beta", "web").await;
    for path in ["roles", "roles/ops", "roles/viewer"] {
        let there = s.get(&format!("/v1/orgs/beta/{path}"), &ann).await;
        let nowhere = s.get(&format!("/v1/orgs/none/{path}"), &ann).await;
        assert_eq!((there.0.as_u16(), &there.2), (401, &nowhere.2), "{path}");
        assert_eq!(there.0, nowhere.0, "{path}");
    }
    for platform in ["/v1/roles", "/v1/roles/viewer"] {
        assert_eq!(s.get(platform, &ann).await.0, 401, "{platform}");
    }
    s.end().await;
}

/// A decision about somebody who signed in reads the tags and their provider's record together: who
/// may attaches a value, and not once their provider was stopped. Tags that cannot be read refuse who
/// belongs to the organization, and are no news to who does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_signed_in_attaches_a_tag() {
    const TAGS: &str = "/v1/orgs/acme/tagBindings";
    const STORED: &str = "iam/orgs/acme/tags";
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let ann = s.signed("ann").await;
    let key = json!({"name": "env", "values": [{"name": "prod"}, {"name": "dev"}]});
    let made = request("POST", "/v1/orgs/acme/tagKeys", &ann, key);
    let (status, _, v) = s.send(made).await;
    assert_eq!(status, 200, "{v}");
    let attach = |by: &str, value| request("POST", TAGS, by, json!({"key": "env", "value": value}));
    let (status, _, v) = s.send(attach(&ann, "prod")).await;
    assert_eq!(status, 200, "{v}");
    let stored = async || s.e.store.get(&at(STORED)).await.unwrap();
    let was = stored().await;
    assert!(was.is_some());

    let stop = async || s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    let tag_key = "iam/orgs/acme/tag-keys/env";
    let (status, v) = s.write(attach(&ann, "dev"), tag_key, stop).await;
    assert_eq!(status, 401, "{v}");
    assert_eq!(stored().await, was);
    s.change(|r| r["spec"]["disabled"] = json!(false)).await;
    // The stop ended the session.
    tokio::time::sleep(crate::tokens::KEPT).await;
    let ann = s.signed("ann").await;
    let (status, _, v) = s.send(attach(&ann, "dev")).await;
    assert_eq!(status, 200, "{v}");

    s.e.put(STORED, json!({"v": 9, "text": "secret-text"}))
        .await;
    for uri in [TAGS, WHOAMI, ROLES] {
        let (status, _, v) = s.get(uri, &ann).await;
        assert_eq!(status, 503, "{uri}: {v}");
        assert!(!v.to_string().contains("secret-text"), "{v}");
    }
    testing::write_project(&s.e.store, "beta", "web").await;
    s.e.put("iam/orgs/beta/tags", json!({"v": 9})).await;
    let there = s.get("/v1/orgs/beta/tagBindings", &ann).await;
    let nowhere = s.get("/v1/orgs/none/tagBindings", &ann).await;
    assert_eq!((there.0.as_u16(), &there.2), (401, &nowhere.2));
    s.end().await;
}

const RULES: &str = "/v1/orgs/acme/denyRules";

impl SignedIn {
    /// Writes the rule `name` on the organization, about `principals`, on what changes something.
    async fn rule_about(&self, name: &str, principals: Value) {
        let mut rule = self.e.rule_on(&org(), name).await;
        rule["spec"]["principals"] = principals;
        self.e.put_rule(name, rule.to_string().into_bytes()).await;
    }

    /// The answer to a change of the labels of the network `n1`.
    async fn change_network(&self, token: &str) -> (u16, Value) {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let (status, _, v) = self.send(request("PATCH", NETWORK, token, body)).await;
        (status.as_u16(), v)
    }

    /// One whose network `n1` is there, for `ann` and `bob` to change.
    async fn with_network() -> Self {
        let s = Self::new().await;
        for who in ["ann", "bob"] {
            s.e.grant(&web(), "editor", who).await;
        }
        let made = request("POST", NEW_NETWORK, &s.signed("ann").await, network());
        let (status, _, v) = s.send(made).await;
        assert_eq!(status, 200, "{v}");
        s
    }
}

/// Asserts that `v` is the refusal by the rule `rule`, of a change of the network.
fn refused_by(rule: &str, (status, v): (u16, Value)) {
    let details = denied_by("network.networks.update", "orgs/acme/projects/web", &[rule]);
    assert_eq!((status, &v["error"]["details"]), (403, &details), "{v}");
}

/// A deny rule takes from somebody who signed in what a grant gives them, and says which rule it is;
/// they still read, and who has no grant is told what they are without the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_refuses_a_person_who_signed_in() {
    let s = SignedIn::with_network().await;
    let (ann, eve) = (s.signed("ann").await, s.signed("eve").await);
    let without = s.change_network(&eve).await;
    s.rule_about("suspension", json!([{"kind": "users"}])).await;
    refused_by("suspension", s.change_network(&ann).await);
    assert_eq!(s.get(NETWORK, &ann).await.0, 200);
    assert_eq!(without.0, 403);
    assert_eq!(s.change_network(&eve).await, without);
    s.e.no_rule("suspension").await;
    assert_eq!(s.change_network(&ann).await.0, 200);
    s.end().await;
}

/// The groups in a token are held against a rule about one, and against an exception for one. A token
/// that does not state them is in every group that a rule is about, and in none that one lets
/// through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_groups_of_a_token_meet_a_deny_rule() {
    let s = SignedIn::with_network().await;
    let in_dev = s.signed("ann").await;
    let in_ops = s.exchanged(&s.token_with(json!({"groups": ["ops"]}))).await;
    let in_none = s.exchanged(&s.token_with(json!({"groups": []}))).await;
    let mut claims = SignedIn::claims("ann");
    claims.as_object_mut().unwrap().remove("groups");
    let silent = s.exchanged(&s.idp.token(&claims)).await;
    let dev = json!({"kind": "group", "provider": "idp", "provider_uid": IDP, "id": "dev"});

    s.rule_about("not-dev", json!([dev])).await;
    for token in [&in_dev, &silent] {
        refused_by("not-dev", s.change_network(token).await);
    }
    for token in [&in_ops, &in_none] {
        let (status, v) = s.change_network(token).await;
        assert_eq!(status, 200, "{v}");
    }
    s.e.no_rule("not-dev").await;

    let mut rule = s.e.rule_on(&org(), "only-dev").await;
    rule["spec"]["except"] = json!([dev]);
    s.e.put_rule("only-dev", rule.to_string().into_bytes())
        .await;
    let (status, v) = s.change_network(&in_dev).await;
    assert_eq!(status, 200, "{v}");
    for token in [&in_ops, &in_none, &silent] {
        refused_by("only-dev", s.change_network(token).await);
    }
    s.end().await;
}

/// A rule about a user is about the one of that provider's record, known by its uid: it reaches them
/// with their token and nobody else, and one about the same identifier through another provider does
/// not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_names_a_user_of_a_provider() {
    let s = SignedIn::with_network().await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    let user = |provider: Uuid| json!([{"kind": "user", "provider": "idp", "provider_uid": provider, "id": "ann"}]);
    s.rule_about("not-ann", user(IDP)).await;
    refused_by("not-ann", s.change_network(&ann).await);
    let (status, v) = s.change_network(&bob).await;
    assert_eq!(status, 200, "{v}");
    s.rule_about("not-ann", user(Uuid::from_u128(77))).await;
    let (status, v) = s.change_network(&ann).await;
    assert_eq!(status, 200, "{v}");
    s.end().await;
}

/// A rule that cannot be read stops who signed in to the organization, and tells them that it is
/// that. They still learn who they are, and delete the rule if they administer the organization.
/// Somebody of another organization is told what they are without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_deny_rule_does_not_hide_who_signed_in() {
    let s = SignedIn::with_network().await;
    s.e.grant(&org(), "admin", "ada").await;
    let (ann, ada) = (s.signed("ann").await, s.signed("ada").await);
    s.e.put_rule("x", b"secret-text".to_vec()).await;
    let (status, head, v) = s.get(NETWORK, &ann).await;
    assert_eq!(
        (status.as_u16(), reason(&v), &head["retry-after"]),
        (503, &json!("DENY_RULES_UNREADABLE"), &"1".parse().unwrap())
    );
    assert!(!v.to_string().contains("secret-text"), "{v}");
    let (status, _, v) = s.get(WHOAMI, &ann).await;
    assert_eq!((status.as_u16(), &v["subject"]), (200, &json!("ann")));
    assert_eq!(s.get(ROLES, &ann).await.0, 200);

    testing::write_project(&s.e.store, "beta", "web").await;
    s.e.put("iam/orgs/beta/denyrules/x", json!({"v": 9})).await;
    for path in ["whoami", "projects/web/networks"] {
        let there = s.get(&format!("/v1/orgs/beta/{path}"), &ann).await;
        let nowhere = s.get(&format!("/v1/orgs/none/{path}"), &ann).await;
        assert_eq!((there.0.as_u16(), &there.2), (401, &nowhere.2), "{path}");
    }

    let gone = request("DELETE", &format!("{RULES}/x"), &ada, json!({}));
    let (status, _, v) = s.send(gone).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.get(NETWORK, &ann).await.0, 200);
    s.end().await;
}

/// A write by somebody who signed in, let in before a rule was made, is decided again and refused by
/// it; a rule about somebody else does not hold it back, and one that cannot be read answers that
/// nothing was done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_made_before_the_commit_refuses_a_person_s_write() {
    let s = SignedIn::with_network().await;
    let ann = s.signed("ann").await;
    let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap().unwrap();
    let was = stored().await;
    let suspension = async || s.rule_about("suspension", json!([{"kind": "users"}])).await;
    refused_by("suspension", s.patch(&ann, suspension).await);
    assert_eq!(stored().await, was);
    s.e.no_rule("suspension").await;

    let damage = async || s.e.put_rule("suspension", b"x".to_vec()).await;
    let (status, v) = s.patch(&ann, damage).await;
    assert_eq!(
        (status, reason(&v)),
        (503, &json!("DENY_RULES_UNREADABLE")),
        "{v}"
    );
    assert_eq!(stored().await, was);
    s.e.no_rule("suspension").await;

    let others = async || {
        s.rule_about("suspension", json!([{"kind": "service_accounts"}]))
            .await;
    };
    let (status, v) = s.patch(&ann, others).await;
    assert_eq!(status, 200, "{v}");
    assert_ne!(stored().await, was);
    s.end().await;
}

/// A person who administers the organization makes a rule about their own provider's people with their
/// token, and deletes it; not once their provider was stopped since that was decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_signed_in_makes_a_deny_rule_and_deletes_it() {
    let s = SignedIn::with_network().await;
    s.e.grant(&org(), "admin", "ada").await;
    let (ada, bob) = (s.signed("ada").await, s.signed("bob").await);
    let make = |by: &str| {
        let bob = json!([{"kind": "user", "provider": "idp", "id": "bob"}]);
        let body = json!({"node": node(&org()), "spec": {"principals": bob, "sets": ["changes"]}});
        request("POST", &format!("{RULES}?deny_rule_id=not-bob"), by, body)
    };
    assert_eq!(s.send(make(&bob)).await.0, 403);
    let (status, _, v) = s.send(make(&ada)).await;
    assert_eq!(status, 200, "{v}");
    refused_by("not-bob", s.change_network(&bob).await);

    let stored = async || s.e.store.get(&at(&rule_key("not-bob"))).await.unwrap();
    let was = stored().await;
    assert!(was.is_some());
    let delete = |by: &str| request("DELETE", &format!("{RULES}/not-bob"), by, json!({}));
    let stop = async || s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    let (status, v) = s.write(delete(&ada), &rule_key("not-bob"), stop).await;
    assert_eq!(status, 401, "{v}");
    assert_eq!(stored().await, was);
    s.change(|r| r["spec"]["disabled"] = json!(false)).await;
    // The stop ended the sessions.
    tokio::time::sleep(crate::tokens::KEPT).await;
    let (ada, bob) = (s.signed("ada").await, s.signed("bob").await);
    let (status, _, v) = s.send(delete(&ada)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.change_network(&bob).await.0, 200);
    s.end().await;
}

/// N1: only the gate that was given keys reads a token, and only on its network listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_customers_network_listener_reads_a_token() {
    let s = SignedIn::new().await;
    let (token, session) = (s.token("ann"), s.signed("ann").await);
    let on = |mut req: Request<Body>, listener: Option<Listener>| {
        req.extensions_mut().remove::<Listener>();
        listener.map(|l| req.extensions_mut().insert(l));
        req
    };
    // Both that are read: a provider's token, at the exchange, and a session.
    let read = |listener| {
        [
            on(exchange(&token), listener),
            on(request("GET", WHOAMI, &session, json!(null)), listener),
        ]
    };
    for (listener, want) in [
        (Some(Listener::Network), [201, 200]),
        (Some(Listener::Loopback), [401, 401]),
        (None, [401, 401]),
    ] {
        for (req, want) in read(listener).into_iter().zip(want) {
            assert_eq!(s.send(req).await.0, want, "{listener:?}");
        }
    }
    for app in [
        crate::router(s.e.st.clone()),
        crate::router_for(
            Some(crate::routes::Side::Tenant),
            s.e.st.clone(),
            Arc::new(Roles::default()),
        ),
    ] {
        for req in read(Some(Listener::Network)) {
            let answer = app.clone().oneshot(req).await.unwrap();
            assert_eq!(answer.status(), 401);
        }
    }
    s.end().await;
}

/// #553: a side reads no provider's token and no session for an organization that the other serves,
/// whatever is recorded there: it answers as to a caller without a credential, and as of an
/// organization of its own side that nobody made, reads nothing of the other's and fetches no keys.
/// The operators' side has nothing to check a token with today; it is held to the same when given it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_reads_no_token_for_an_organization_of_the_other() {
    use crate::routes::Side;
    let s = SignedIn::new().await;
    let (ann, session) = (s.token("ann"), s.signed("ann").await);
    // Those for the keys that are held: the list is empty from here.
    assert_eq!(s.idp.requests().len(), 2);
    let of = |side, tokens| {
        let state = testing::given_to(side, s.e.st.clone());
        crate::gated(Some(side), state, Arc::new(Roles::default()), tokens)
    };
    let ask = async |app: &axum::Router, org: &str, tokens: bool| {
        let mut answers = Vec::new();
        let session = |uri| request("GET", uri, &session, json!(null));
        for mut req in [exchange(&ann), session(WHOAMI), session(CURRENT)] {
            let uri = req.uri().path().replace("acme", org);
            *req.uri_mut() = uri.parse().unwrap();
            if !tokens {
                req.headers_mut().remove(header::AUTHORIZATION);
            }
            let (head, body) = app.clone().oneshot(req).await.unwrap().into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            assert_eq!(head.status, 401, "{uri}: {body:?}");
            answers.push((format!("{:?}", head.headers), body));
        }
        answers
    };
    let reads = |side| of(side, Some(SignIn::new(s.keys.clone())));
    // Each side's answer of one of its own that nobody made: the operators' side has one name.
    let customers = ask(&reads(Side::Tenant), "none", true).await;
    let operators = ask(&reads(Side::Platform), "system", true).await;
    let made = crate::ensure_platform_organization(&s.e.store).await;
    made.unwrap();
    let system = Name::new("system").unwrap();
    let record = s.record(&Scope::Organization { org: system }, IDP);
    s.e.put("iam/orgs/system/providers/idp", record).await;
    let mut told = Vec::new();
    for (side, other_s, not_made) in [
        (Side::Tenant, "system", customers),
        (Side::Platform, "acme", operators),
    ] {
        let tokens = SignIn::new(s.keys.clone());
        let app = of(side, Some(tokens.clone()));
        let answer = ask(&app, other_s, true).await;
        assert_eq!(answer, ask(&app, other_s, false).await, "{side:?}");
        assert_eq!(answer, not_made, "{side:?}");
        let kept = tokens.kept();
        assert_eq!(kept, 0, "{side:?}: {other_s}'s providers were read");
        told.push((app, other_s, answer));
    }
    // As the operators' listeners are today, in the organization that they serve.
    let app = of(Side::Platform, None);
    let answer = ask(&app, "system", true).await;
    assert_eq!(answer, ask(&app, "system", false).await);
    told.push((app, "system", answer));
    s.keys.settled().await;
    assert_eq!(s.idp.requests(), Vec::<String>::new());
    // Whoever reads now is told to try again.
    s.e.store.shutdown().await.unwrap();
    for (app, org, answer) in told {
        assert_eq!(ask(&app, org, true).await, answer, "{org}");
    }
}

/// Q839: an administrator's key does nothing on the customers' API: every route there is refused to it with
/// one answer, which says so, and so are a path that is none and the platform's own organization. Nothing
/// is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_s_key_does_nothing_on_the_customers_api() {
    use crate::routes::{Access, Side, sides_of};
    let s = SignedIn::new().await;
    let table = crate::routes::table();
    let mut asked = vec![
        (Method::GET, "/v1/nothing".to_owned()),
        (Method::GET, "/v1/version".to_owned()),
        (Method::GET, "/v1/platform/nodes".to_owned()),
        (Method::GET, "/v1/orgs/system/projects".to_owned()),
        (Method::DELETE, "/v1/orgs/none".to_owned()),
    ];
    let mut strangers = Vec::new();
    for route in table.routes() {
        if !sides_of(route.path).contains(&Side::Tenant) {
            continue;
        }
        // The gate takes the key away for these: nobody is known, or a browser's session is by its cookie.
        if route.access == Access::Stranger {
            strangers.push(route.path);
            continue;
        }
        let path = route.path.replace("{org}", "acme");
        let path = path.replace("{project}", "web");
        let path: Vec<_> = (path.split('/'))
            .map(|s| if s.starts_with('{') { "x" } else { s })
            .collect();
        asked.push((route.verb.method(), path.join("/")));
    }
    assert!(asked.len() > 100, "{}", asked.len());
    let nobody_known = [
        "/v1/orgs/{org}/passkeys:beginEnrolment",
        "/v1/orgs/{org}/passkeys:challenge",
        "/v1/orgs/{org}/passkeys:confirmEnrolment",
        "/v1/orgs/{org}/passkeys:enrol",
        "/v1/orgs/{org}/passkeys:redeem",
        "/v1/orgs/{org}/passkeys:signIn",
        "/v1/orgs/{org}/passkeys:signInProgram",
        "/v1/orgs/{org}/sessions/current:refresh",
        "/v1/orgs/{org}/sessions/current:register",
        "/v1/orgs/{org}/signIn",
    ];
    strangers.sort_unstable();
    assert_eq!(strangers, nobody_known);
    let all = torngat_store::Prefix::new("iam", ["orgs"]).unwrap();
    let stored = async || s.e.store.list(&all, None, 1000).await.unwrap();
    let before = stored().await;
    let times = asked.len() as u64;
    for (method, path) in asked {
        let mut req = request(method.as_str(), &path, "", json!({}));
        req.headers_mut().remove(header::AUTHORIZATION);
        let (status, _, v) = s.send_by_key(req).await;
        assert_eq!(status, 403, "{method} {path}: {v}");
        assert_eq!(reason(&v), "ADMIN_KEY_REFUSED", "{method} {path}");
    }
    assert_eq!(stored().await, before);
    // Each is in the log's line of a minute, where an operator finds who still uses the key.
    assert_eq!(s.e.st.places.denied_so_far(), times);
    s.end().await;
}

/// N1: a connection that proved a key is judged by the key, whatever token is beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_beside_a_token_is_judged_alone() {
    let s = SignedIn::new().await;
    let (ann, session) = (s.token("ann"), s.signed("ann").await);
    let other = testing::proved(Some(torngat_pki::admin::AdminFingerprint([9; 32])));
    for (key, token, want) in [
        (other, &*ann, 401),
        (other, &*session, 401),
        (testing::admin(), &*session, 403),
        (testing::admin(), &*ann, 403),
        (testing::admin(), "nothing", 403),
    ] {
        let mut req = request("GET", WHOAMI, token, json!(null));
        req.extensions_mut().insert(key);
        let (status, _, v) = s.send(req).await;
        assert_eq!(status, want, "{v}");
        if want == 403 {
            assert_eq!(reason(&v), "ADMIN_KEY_REFUSED");
        }
    }
    s.end().await;
}

/// N1: a token is read from one `Authorization` header that holds `Bearer` and one token. The header
/// is taken off the request in every case.
#[test]
fn two_authorization_headers() {
    let take = |values: &[&str]| {
        let mut headers = HeaderMap::new();
        for value in values {
            let value = HeaderValue::from_str(value).unwrap();
            headers.append(header::AUTHORIZATION, value);
        }
        let token = take_token(&mut headers);
        assert!(headers.is_empty(), "{values:?}");
        if let Some(token) = &token {
            assert_eq!(format!("{token:?}"), "Token(..)");
        }
        token.is_some()
    };
    assert!(take(&["Bearer a.b.c"]));
    assert!(take(&["bearer a.b.c"]));
    for none in [
        &[][..],
        &["Bearer a.b.c", "Bearer a.b.c"],
        &["Bearer a.b.c", "Basic YTpi"],
        &["Basic YTpi"],
        &["Bearer"],
        &["Bearer "],
        &["Bearer a b"],
        &["Bearer  a"],
        &["a.b.c"],
    ] {
        assert!(!take(none), "{none:?}");
    }
}

/// Before the signature held, every refusal is the answer to a request without a token, byte for
/// byte. After it, the sender is told why, and nothing that the token says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_s_refusal_has_a_reason_only_after_its_signature() {
    let s = SignedIn::new().await;
    let mut without = exchange("");
    without.headers_mut().remove(header::AUTHORIZATION);
    let (status, _, nothing) = s.send(without).await;
    assert_eq!(status, 401);
    let ann = s.token("ann");
    let mut forged = ann.clone();
    let within = forged.len() - 40..forged.len() - 39;
    let other = if &forged[within.clone()] == "A" {
        "Q"
    } else {
        "A"
    };
    forged.replace_range(within, other);
    let mut unsigned = ann.rsplit_once('.').unwrap().0.to_owned();
    unsigned.push('.');
    for token in [
        "x",
        &unsigned,
        &forged,
        &s.token_with(json!({"iss": "https://other.example"})),
        &s.token_with(json!({"aud": "other"})),
        &s.token_with(json!({"exp": "soon"})),
    ] {
        let (status, _, v) = s.exchange(token).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing), "{token}");
    }

    let now = now().unix_timestamp();
    let many: Vec<String> = (0..257).map(|n| format!("g{n}")).collect();
    for (claims, why) in [
        (json!({"exp": now - 61}), "TOKEN_EXPIRED"),
        (json!({"iat": now - 3700}), "TOKEN_TOO_OLD"),
        (json!({"iat": now + 200}), "TOKEN_FROM_THE_FUTURE"),
        (json!({"sub": "secret\u{200b}"}), "NO_SUBJECT"),
        (json!({"groups": "secret"}), "BAD_GROUPS"),
        (json!({"groups": many}), "TOO_MANY_GROUPS"),
        (
            json!({"groups": null, "_claim_names": {"groups": "secret"}}),
            "GROUPS_NOT_IN_TOKEN",
        ),
    ] {
        let (status, head, v) = s.exchange(&s.token_with(claims)).await;
        assert_eq!((status.as_u16(), reason(&v)), (401, &json!(why)), "{v}");
        assert_eq!(v["error"]["status"], "UNAUTHENTICATED");
        assert_eq!(head["connection"], "close");
        assert!(!v.to_string().contains("secret"), "{v}");
        if why == "GROUPS_NOT_IN_TOKEN" {
            let said = v["error"]["message"].as_str().unwrap();
            assert!(said.contains("only the groups that are assigned to this application"));
        }
    }
    // A key id that is not held has the keys fetched again, and is told to come back until then. One
    // that the provider does not have is no reason to tell either.
    s.idp.rotate("k2");
    let (status, _, v) = s.exchange(&s.token("ann")).await;
    assert_eq!(status, 503, "{v}");
    s.keys.settled().await;
    assert_eq!(s.exchange(&s.token("ann")).await.0, 201);
    s.idp.rotate("made-up");
    let (status, _, v) = s.exchange(&s.token("ann")).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));
    s.end().await;
}

/// N4, F1, F2: what changed since the providers were last read is seen by the exchange's own read, and
/// the token is checked again against the record as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_changed_before_the_decision_is_checked_again() {
    let s = SignedIn::new().await;
    let ann = s.token("ann");
    let later = json!("2100-01-01T00:00:00Z");
    type Change = (&'static str, Value, u16, Value);
    let changes: [Change; 6] = [
        ("max_token_age_seconds", json!(7200), 201, json!(null)),
        ("disabled", json!(true), 401, json!(null)),
        ("audiences", json!(["other"]), 401, json!(null)),
        ("algorithms", json!(["RS256"]), 401, json!(null)),
        ("tokens_not_before", later, 401, json!("SIGNED_OUT")),
        ("scopes", json!(["profile"]), 201, json!(null)),
    ];
    for (field, value, want, why) in changes {
        let was = s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap().value;
        assert_eq!(s.exchange(&ann).await.0, 201, "{field}: read, and kept");
        s.change(|r| r["spec"][field] = value).await;
        let (status, _, v) = s.exchange(&ann).await;
        assert_eq!((status.as_u16(), reason(&v)), (want, &why), "{field}: {v}");
        // As it was, but for what the keys held go by.
        s.change(|r| *r = serde_json::from_slice(&was).unwrap())
            .await;
        tokio::time::sleep(crate::tokens::KEPT).await;
        let _ = s.exchange(&ann).await;
        s.keys.settled().await;
    }
    s.end().await;
}

/// N4, F3, F4: a write that was allowed is not made once the grant or the sign-in it rests on is gone,
/// and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_that_ended_before_the_commit_writes_nothing() {
    let s = SignedIn::new().await;
    let binding = s.e.grant(&web(), "editor", "ann").await;
    let new = request("POST", NEW_NETWORK, &s.signed("ann").await, network());
    assert_eq!(s.send(new).await.0, 200);
    let network = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap().unwrap();
    let was = network().await;
    let spec = async |field: &'static str, value: Value| {
        s.change(|r| r["spec"][field] = value).await;
    };
    // A new session, once what was changed is no longer kept from before.
    let signed = async || {
        tokio::time::sleep(crate::tokens::KEPT).await;
        s.signed("ann").await
    };
    let ended = json!(torngat_api::session::SESSION_ENDED);

    // Over by its own time while the request waits, though nothing changed in the store.
    // Ten seconds from now, for a busy machine to get as far as the wait in them.
    let ends = now().unix_timestamp() + 10;
    let ending = s.exchanged(&s.token_with(json!({"exp": ends}))).await;
    let wait = async || {
        while now().unix_timestamp() < ends {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (status, v) = s.patch(&ending, wait).await;
    assert_eq!((status, reason(&v)), (401, &ended), "{v}");
    assert_eq!(network().await, was);

    let later = json!("2100-01-01T00:00:00Z");
    for (field, value, off) in [
        ("disabled", json!(true), json!(false)),
        ("tokens_not_before", later, json!(null)),
        // Any change of the settings, a harmless one too.
        ("max_token_age_seconds", json!(3600), json!(7200)),
    ] {
        spec(field, off.clone()).await;
        let stop = async || spec(field, value).await;
        let (status, v) = s.patch(&signed().await, stop).await;
        assert_eq!((status, reason(&v)), (401, &ended), "{field}: {v}");
        assert_eq!(network().await, was, "{field}");
        spec(field, off).await;
    }
    let provider = s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap().value;
    let deleted = async || {
        let gone = Operation::Delete { key: at(IDP_KEY) };
        s.e.moves(&org(), vec![gone]).await;
    };
    let (status, v) = s.patch(&signed().await, deleted).await;
    assert_eq!((status, reason(&v)), (401, &ended), "deleted: {v}");
    assert_eq!(network().await, was);
    s.e.put_raw(IDP_KEY, provider).await;
    let ann = signed().await;
    let (status, v) = s
        .patch(&ann, async || s.e.revoke(&web(), &binding).await)
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(network().await, was);

    // What is no reason to refuse: a change of the provider that is none of its settings, such as other
    // keys than those held, which a session does not need.
    s.e.grant(&web(), "editor", "ann").await;
    let raised = async || {
        s.change(|r| r["status"]["keys_generation"] = json!(1))
            .await
    };
    let (status, v) = s.patch(&ann, raised).await;
    assert_eq!(status, 200, "{v}");
    s.end().await;
}

/// N9: the path says whose providers count. A person of one organization is nobody on another's; where
/// both recorded the same issuer and client id, they are that one's own person, with nothing that
/// was granted in the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_of_one_organization_is_nobody_on_another_s_path() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let (token, ann) = (s.token("ann"), s.signed("ann").await);
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    let of = |org: &str| Scope::Organization {
        org: Name::new(org).unwrap(),
    };
    for name in ["beta", "gamma"] {
        testing::write_project(&s.e.store, name, "web").await;
    }
    let mut other = provider(&of("beta"), Uuid::from_u128(20));
    other["spec"]["issuer"] = json!("https://other.example");
    s.e.put("iam/orgs/beta/providers/idp", other).await;
    let same = s.record(&of("gamma"), Uuid::from_u128(21));
    s.e.put("iam/orgs/gamma/providers/idp", same).await;
    for nobody in ["beta", "nowhere", "Not A Name"] {
        let of = format!("/v1/orgs/{}", nobody.replace(' ', "%20"));
        assert_eq!(
            s.get(&format!("{of}/whoami"), &ann).await.0,
            401,
            "{nobody}"
        );
        let there = request("POST", &format!("{of}/sessions"), &token, json!({}));
        assert_eq!(s.send(there).await.0, 401, "{nobody}");
    }
    let there = || {
        let mut req = exchange(&token);
        *req.uri_mut() = "/v1/orgs/gamma/sessions".parse().unwrap();
        req
    };
    assert_eq!(s.send(there()).await.0, 503);
    s.keys.settled().await;
    let (status, _, v) = s.send(there()).await;
    assert_eq!(status, 201, "{v}");
    let of_acme = ann;
    let ann = v["token"].as_str().unwrap().to_owned();
    let gamma = "/v1/orgs/gamma/whoami";
    assert_eq!(s.get(gamma, &of_acme).await.0, 401);
    assert_eq!(s.get(WHOAMI, &ann).await.0, 401);
    let (status, _, v) = s.get(gamma, &ann).await;
    assert_eq!(
        (status.as_u16(), &v["organization"]),
        (200, &json!("gamma"))
    );
    assert_eq!(v["provider_uid"], json!(Uuid::from_u128(21)));
    let networks = "/v1/orgs/gamma/projects/web/networks";
    assert_eq!(s.get(networks, &ann).await.0, 403);
    s.end().await;
}

/// Whose person somebody is comes from the organization whose providers were read, and its uid from
/// the store: not from a token that names another, or the platform.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_s_owner_is_whose_providers_were_read() {
    let s = SignedIn::new().await;
    let token = s.token_with(json!({
        "organization": "beta", "org": "beta", "owner": "platform", "kind": "platform",
        "organization_uid": Uuid::from_u128(9), "uid": Uuid::from_u128(9),
    }));
    let presented = SignIn::new(s.keys.clone()).presented(taken(&token), acme());
    let owner = torngat_iam::PersonOwner::Organization {
        name: acme(),
        uid: uid(&s.e.store, &org()).await,
    };
    for again in [false, true] {
        let Checked { person, record, .. } = presented.check(&s.e.st.seam, again).await.unwrap();
        assert_eq!(person.owner, owner);
        assert_eq!(person.provider_uid, IDP);
        assert_eq!(record.key, at(IDP_KEY));
    }
    s.end().await;
}

/// F13: a token names somebody in the organization of the path, so nobody where the path has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_nobody_s_where_no_organization_is_named() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let (ann, session) = (s.token("ann"), s.signed("ann").await);
    for uri in [
        "/v1/version",
        "/v1/platform/operations/0193b2a4-0000-7000-8000-000000000001",
        "/v1/orgs/acme/nothing",
        "/v1/platform/nodes",
        "/",
    ] {
        assert_eq!(s.get(uri, &ann).await.0, 401, "{uri}");
        assert_eq!(s.get(uri, &session).await.0, 401, "{uri}");
    }
    s.end().await;
}

/// An address that nothing was refused yet, on a listener that limits refusals.
fn an_address() -> Limited {
    Limited {
        limit: RefusalLimit::default(),
        source: Source::of([192, 0, 2, 1].into()),
    }
}

/// The status that `app` answers the exchange of `token` with, sent from `from`.
async fn asked_from(app: &axum::Router, from: &Limited, token: &str) -> u16 {
    let mut req = exchange(token);
    req.extensions_mut().insert(from.clone());
    app.clone().oneshot(req).await.unwrap().status().as_u16()
}

/// While no read of the list of providers can begin, a token whose signature was checked and which is
/// refused is told to come again, and counts all the same: such checks are not to be had for
/// nothing. One that needed no such check does not count, as its provider may be a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_refused_by_the_last_list_is_counted() {
    let s = SignedIn::new().await;
    let by = SignIn::new(s.keys.clone());
    let side = Some(crate::routes::Side::Tenant);
    let roles = Arc::new(Roles::default());
    let app = crate::gated(side, s.e.st.clone(), roles, Some(by.clone()));
    let ann = s.token("ann");
    let other = s.token_with(json!({"iss": "https://other.example"}));
    let expired = s.token_with(json!({"exp": now().unix_timestamp() - 61}));
    let (of_ann, _) = ann.rsplit_once('.').unwrap();
    let (_, signature) = expired.rsplit_once('.').unwrap();
    let forged = format!("{of_ann}.{signature}");
    for refused in [&forged, &expired] {
        let from = an_address();
        assert_eq!(asked_from(&app, &from, &ann).await, 201);
        let full = by.reads().try_acquire_many(READS as u32).unwrap();
        tokio::time::sleep(crate::tokens::KEPT).await;
        for _ in 0..12 {
            assert_eq!(asked_from(&app, &from, &other).await, 503);
        }
        for _ in 0..crate::auth::MAX_REFUSALS {
            assert_eq!(asked_from(&app, &from, refused).await, 503);
        }
        assert_eq!(asked_from(&app, &from, &ann).await, 429);
        drop(full);
    }
    s.end().await;
}

/// People whose provider signs with a new key are told to come again while it is fetched, or while the
/// provider does not answer, and their address is not held back for it. A key that is not there once
/// the provider was asked, less than a minute ago, is taken for made up: refused, and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_key_of_a_provider_holds_no_address_back() {
    let s = SignedIn::new().await;
    let from = an_address();
    let ask = async |token: &str| asked_from(&s.app, &from, token).await;
    s.idp.rotate("k2");
    let ann = s.token("ann");
    let (status, head, _) = s.exchange(&ann).await;
    let again = &head["retry-after"];
    assert_eq!((status.as_u16(), again), (503, &"1".parse().unwrap()));
    s.keys.settled().await;
    assert_eq!(ask(&ann).await, 201);
    let elsewhere = Double::start().await;
    elsewhere.rotate("made-up");
    let made_up = elsewhere.token(&SignedIn::claims("ann"));
    for _ in 0..crate::auth::MAX_REFUSALS {
        assert_eq!(ask(&made_up).await, 401);
    }
    assert_eq!(ask(&ann).await, 429);
    s.end().await;

    let s = SignedIn::new().await;
    let from = an_address();
    let ask = async |token: &str| asked_from(&s.app, &from, token).await;
    let before = s.token("ann");
    s.idp.rotate("k2");
    let after = s.token("ann");
    let down = b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
    s.idp.answer(DISCOVERY, Some(Sends::Raw(down)));
    for _ in 0..crate::auth::MAX_REFUSALS + 2 {
        assert_eq!(ask(&after).await, 503);
        s.keys.settled().await;
    }
    assert_eq!(ask(&before).await, 201);
    s.end().await;
}

/// The fetch that brings a new key may end between the look at the keys held and the question whether
/// the key may still come: the token is then checked with it, not refused. A key that is not there at
/// the second look either is refused, and one that may come is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_comes_during_the_check_is_used() {
    let s = SignedIn::new().await;
    let stored = s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap();
    let provider = checks(&serde_json::from_slice(&stored.value).unwrap());
    let record = Record {
        provider: &provider,
        organization: uid(&s.e.store, &org()).await,
        certificate: Some(s.idp.ca()),
    };
    let held = || s.keys.keys(record, std::time::Instant::now()).unwrap();
    let old = held();
    s.idp.rotate("k2");
    let ann = s.token("ann");
    assert_eq!(s.exchange(&ann).await.0, 503);
    s.keys.settled().await;
    let new = held();
    let token = Unverified::parse(ann.as_bytes()).unwrap();
    let check = |sets: [_; 2], may_come| {
        let sets = Mutex::new(sets.into_iter());
        let held = || sets.lock().unwrap().next();
        verified(&token, &provider, held, || may_come).map(|_| ())
    };
    assert!(check([&old, &new].map(Arc::clone), false).is_ok());
    let gone = check([&old, &old].map(Arc::clone), false);
    assert!(matches!(gone, Err(ApiError::Unauthenticated)), "{gone:?}");
    let later = check([&old, &new].map(Arc::clone), true);
    assert!(matches!(later, Err(ApiError::SignInUnchecked)), "{later:?}");
    s.end().await;
}

/// Who signed in to an organization that the operator suspended is still somebody there: they are told who
/// they are, read what they may, and read why it is suspended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_of_a_suspended_organization_signs_in_and_reads() {
    let s = SignedIn::with_network().await;
    s.e.grant(&org(), "admin", "ada").await;
    let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
    let asked = ("POST", "/v1/platform/suspensions", suspension);
    let (status, _, said) = s.e.call(Roles::default(), asked.0, asked.1, asked.2).await;
    assert_eq!(status, 200, "{said}");
    let ann = s.signed("ann").await;
    let (status, _, v) = s.get(WHOAMI, &ann).await;
    assert_eq!((status.as_u16(), &v["subject"]), (200, &json!("ann")));
    assert_eq!(s.get(NETWORK, &ann).await.0, 200);
    let (status, _, v) = s
        .get("/v1/orgs/acme/suspensions", &s.signed("ada").await)
        .await;
    assert_eq!(
        (status.as_u16(), &v["items"][0]["reason"]),
        (200, &json!("unpaid"))
    );
    s.end().await;
}

/// What somebody who signed in may change is decided by the suspension, also when it comes between the
/// decision and the write: they are told of it, and nothing is written. Stopping their identity provider
/// passes, and ends their own sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_signed_in_changes_nothing_under_a_suspension() {
    let s = SignedIn::with_network().await;
    s.e.grant(&org(), "admin", "ada").await;
    let (ann, ada) = (s.signed("ann").await, s.signed("ada").await);
    let was = s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
    let suspension = async || {
        let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
        let asked = ("POST", "/v1/platform/suspensions", suspension);
        let (status, _, said) = s.e.call(Roles::default(), asked.0, asked.1, asked.2).await;
        assert_eq!(status, 200, "{said}");
    };
    let let_in = s.patch(&ann, suspension).await;
    for (status, v) in [let_in, s.change_network(&ann).await] {
        assert_eq!((status, reason(&v)), (403, &json!("SUSPENDED")), "{v}");
    }
    assert_eq!(s.e.store.get(&at(NETWORK_KEY)).await.unwrap(), was);

    const IDP: &str = "/v1/orgs/acme/identityProviders/idp";
    let known = json!({"acknowledge_lock_out": true});
    let stop = |by: &str| request("POST", &format!("{IDP}:disable"), by, known.clone());
    // Who may not stop it is told so, and not of the suspension.
    let (status, _, v) = s.send(stop(&ann)).await;
    assert_eq!(status, 403, "{v}");
    assert_ne!(reason(&v), "SUSPENDED", "{v}");
    let (status, _, v) = s.send(stop(&ada)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.get(WHOAMI, &ada).await.0, 401);
    s.end().await;
}

/// #557: who stops the identity provider that they signed in with says that they know it: without that
/// nothing is stopped, and they are still signed in. For another provider they are not asked, nor is an
/// administrator's key for any.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_stops_their_own_provider_is_asked_first() {
    const ALL: &str = "/v1/orgs/acme/identityProviders";
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    let make = json!({"spec": {"issuer": "https://corp.example", "audiences": ["torngat"]}});
    let new = format!("{ALL}?identity_provider_id=corp");
    testing::open_super_admin(&s.e.store, "acme").await;
    s.e.done("POST", &new, make).await;
    let ada = s.signed("ada").await;
    let stop = async |provider: &str, body: Value| {
        let uri = format!("{ALL}/{provider}:disable");
        let (status, _, v) = s.send(request("POST", &uri, &ada, body)).await;
        (status.as_u16(), v)
    };
    let was = s.e.store.get(&at(IDP_KEY)).await.unwrap();
    for body in [json!({}), json!({"acknowledge_lock_out": false})] {
        let (status, v) = stop("idp", body).await;
        let error = &v["error"];
        assert_eq!((status, &error["status"]), (409, &json!("WOULD_LOCK_OUT")));
        let said = error["message"].as_str().unwrap();
        assert!(said.contains("acknowledge_lock_out"), "{said}");
    }
    assert_eq!(s.e.store.get(&at(IDP_KEY)).await.unwrap(), was);
    assert_eq!(s.get(WHOAMI, &ada).await.0, 200);

    let (status, v) = stop("corp", json!({})).await;
    assert_eq!((status, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
    let (status, v) = stop("idp", json!({"acknowledge_lock_out": true})).await;
    assert_eq!((status, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
    assert_eq!(s.get(WHOAMI, &ada).await.0, 401);

    s.change(|r| r["spec"]["disabled"] = json!(false)).await;
    let idp = format!("{ALL}/idp:disable");
    let stopped = s.e.done("POST", &idp, json!({})).await;
    assert_eq!(stopped["spec"]["disabled"], true);
    s.end().await;
}

/// A refused token counts against its address as a refused key does, and an answer that only says to
/// come again does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_token_is_counted_and_a_later_is_not() {
    let s = SignedIn::without_keys().await;
    let from = an_address();
    let send = async |token: &str| asked_from(&s.app, &from, token).await;
    // Its keys cannot be fetched, so each is answered so.
    s.change(|r| r["spec"]["ca"] = json!(null)).await;
    let ann = s.token("ann");
    for _ in 0..12 {
        assert_eq!(send(&ann).await, 503);
    }
    for _ in 0..crate::auth::MAX_REFUSALS {
        assert_eq!(send("x").await, 401);
    }
    assert_eq!(send(&ann).await, 429);
    s.end().await;
}

/// A record that cannot be read refuses everybody of the organization for now: never "no provider",
/// which would be `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_not_refused_for_a_record_that_cannot_be_read() {
    let s = SignedIn::new().await;
    let session = s.signed("ann").await;
    s.e.put_raw("iam/orgs/acme/providers/other", b"{}".to_vec())
        .await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    assert_eq!(s.exchange(&s.token("ann")).await.0, 503);
    assert_eq!(s.get(WHOAMI, &session).await.0, 503);
    s.end().await;
}

const CORP_KEY: &str = "iam/orgs/acme/providers/corp";
const DAMAGED_KEY: &str = "iam/orgs/acme/providers/other";
const STOP_CORP: &str = "/v1/orgs/acme/identityProviders/corp:disable";
const STOP_IDP: &str = "/v1/orgs/acme/identityProviders/idp:disable";

impl SignedIn {
    /// With the provider `corp`, `ada` an administrator, and a session of hers. No record is damaged yet.
    async fn with_corp() -> (Self, String) {
        let s = Self::new().await;
        s.e.grant(&org(), "admin", "ada").await;
        s.put_corp().await;
        let ada = s.signed("ada").await;
        (s, ada)
    }

    /// The provider `corp`, enabled.
    async fn put_corp(&self) {
        let mut corp = provider(&org(), Uuid::now_v7());
        corp["metadata"]["name"] = json!("corp");
        corp["spec"]["issuer"] = json!("https://corp.example");
        self.e.put(CORP_KEY, corp).await;
    }

    /// Writes what cannot be read there, with the organization's state key: a request that is decided by
    /// then is decided again at its write.
    async fn damage(&self, key: &str) {
        let (key, value) = (at(key), b"{}".to_vec());
        self.e
            .moves(&org(), vec![Operation::Put { key, value }])
            .await;
    }

    /// The answer to a stop.
    async fn stop(&self, uri: &str, session: &str, body: Value) -> (u16, Value) {
        let (status, _, v) = self.send(request("POST", uri, session, body)).await;
        (status.as_u16(), v)
    }

    async fn is_stopped(&self, key: &str) -> bool {
        let stored = self.e.store.get(&at(key)).await.unwrap().unwrap();
        let record: Value = serde_json::from_slice(&stored.value).unwrap();
        record["spec"]["disabled"] == json!(true)
    }
}

/// Q762 a: while the record of one provider cannot be read, somebody of another one who may stop a
/// provider does so, their own too once they say that they know it, also under a suspension, and when the
/// record is damaged only between the decision and the write. Nothing else of theirs goes through, a
/// new sign-in neither, nor does the stop of the damaged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_is_stopped_beside_one_that_cannot_be_read() {
    let (s, ada) = SignedIn::with_corp().await;
    let bob = s.signed("bob").await;
    let binding = s.e.grant(&org(), "viewer", "bob").await;
    let req = request("POST", STOP_CORP, &ada, json!({}));
    let damaged = async || s.damage(DAMAGED_KEY).await;
    let (status, v) = s.write(req, CORP_KEY, damaged).await;
    assert_eq!((status, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
    let again = s.e.st.loads.first_seen(format!("provider {DAMAGED_KEY}"));
    assert!(!again, "decided once, or not logged");
    s.put_corp().await;

    // Each of these is allowed to her when all is well.
    let binding = format!("{ACME}/{}", binding.rsplit('/').next().unwrap());
    for (method, uri, body) in [
        ("GET", WHOAMI, json!(null)),
        ("GET", PROVIDERS, json!(null)),
        ("GET", PROVIDER, json!(null)),
        ("GET", NETWORK, json!(null)),
        ("POST", NEW_NETWORK, network()),
        ("DELETE", &binding, json!({})),
        (
            "PATCH",
            PROVIDER,
            json!({"spec": {"max_token_age_seconds": 60}}),
        ),
        ("DELETE", "/v1/orgs/acme/identityProviders/corp", json!({})),
        (
            "POST",
            "/v1/orgs/acme/identityProviders/corp:enable",
            json!({}),
        ),
        (
            "POST",
            "/v1/orgs/acme/identityProviders/other:disable",
            json!({}),
        ),
    ] {
        let (status, _, v) = s.send(request(method, uri, &ada, body)).await;
        assert_eq!(status, 503, "{method} {uri}: {v}");
    }
    tokio::time::sleep(crate::tokens::KEPT).await;
    assert_eq!(s.exchange(&s.token("ada")).await.0, 503);
    assert_eq!(s.stop(STOP_CORP, &bob, json!({})).await.0, 403);
    assert!(!s.is_stopped(CORP_KEY).await);

    s.e.suspension_to(&org(), "stopped").await;
    let (status, v) = s.stop(STOP_CORP, &ada, json!({})).await;
    assert_eq!((status, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
    let (status, v) = s.stop(STOP_IDP, &ada, json!({})).await;
    assert_eq!(
        (status, &v["error"]["status"]),
        (409, &json!("WOULD_LOCK_OUT"))
    );
    assert!(!s.is_stopped(IDP_KEY).await);
    let known = json!({"acknowledge_lock_out": true});
    assert_eq!(s.stop(STOP_IDP, &ada, known).await.0, 200);
    assert!(s.is_stopped(IDP_KEY).await);

    // Of a provider that is disabled now, she stops nothing.
    s.put_corp().await;
    assert_eq!(s.stop(STOP_CORP, &ada, json!({})).await.0, 401);
    assert!(!s.is_stopped(CORP_KEY).await);
    s.end().await;
}

/// Q762 a: a record that cannot be read gives nothing to anybody: who signed in with it stops no
/// provider, and is not told that they are signed out, as it may be repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_of_a_provider_that_cannot_be_read_stops_nothing() {
    let (s, ada) = SignedIn::with_corp().await;
    let was = s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap().value;
    s.damage(IDP_KEY).await;
    let known = json!({"acknowledge_lock_out": true});
    for uri in [STOP_CORP, STOP_IDP] {
        assert_eq!(s.stop(uri, &ada, known.clone()).await.0, 503, "{uri}");
    }
    assert!(!s.is_stopped(CORP_KEY).await);
    s.e.put_raw(IDP_KEY, was).await;
    assert_eq!(s.stop(STOP_CORP, &ada, json!({})).await.0, 200);

    // Nor does one whose provider was deleted and made again: the uid is another.
    s.put_corp().await;
    s.damage(DAMAGED_KEY).await;
    s.e.put(IDP_KEY, s.record(&org(), Uuid::now_v7())).await;
    assert_eq!(s.stop(STOP_CORP, &ada, json!({})).await.0, 503);
    assert!(!s.is_stopped(CORP_KEY).await);
    s.end().await;
}

/// Q762 a leaves the deny rules as they are (Q748): one that denies the stop holds it back, and so
/// does one that cannot be read. The log names the record that was passed over, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_holds_back_a_stop_beside_a_damaged_provider() {
    let (s, ada) = SignedIn::with_corp().await;
    let line = "passed over in deciding the stop of a provider";
    let (_set, passed_over) = crate::places::tests::logged(line);
    s.damage(DAMAGED_KEY).await;
    s.e.rule(&org(), "hold").await;
    let (status, v) = s.stop(STOP_CORP, &ada, json!({})).await;
    let denied = denied_by("iam.identityProviders.update", "orgs/acme", &["hold"]);
    assert_eq!((status, &v["error"]["details"]), (403, &denied));
    s.e.put_rule("hold", b"x".to_vec()).await;
    let (status, v) = s.stop(STOP_CORP, &ada, json!({})).await;
    assert_eq!((status, reason(&v)), (503, &json!("DENY_RULES_UNREADABLE")));
    assert!(!s.is_stopped(CORP_KEY).await);
    s.e.no_rule("hold").await;
    assert_eq!(s.stop(STOP_CORP, &ada, json!({})).await.0, 200);
    let lines = passed_over();
    assert!(
        matches!(&lines[..], [l] if l.contains("WARN") && l.contains(DAMAGED_KEY)),
        "{lines:?}"
    );
    s.end().await;
}

/// N10, F14: an organization's providers are read once for all who ask within the second, made-up
/// names too, and at most [`READS`] organizations' at once: one more is told to come again, and one
/// whose providers are held is not held up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn made_up_organizations_cost_a_bounded_number_of_reads() {
    let s = SignedIn::without_keys().await;
    let by = SignIn::new(s.keys.clone());
    let name = |n: usize| Name::new(format!("made-up-{n}")).unwrap();
    let acme = acme();
    let providers = async |org: &Name| {
        let known = by.providers_of(&s.e.st.seam, org).await?;
        assert!(!known.old);
        Ok::<_, ApiError>(known.providers)
    };
    let (first, again) = tokio::join!(providers(&acme), providers(&acme));
    let first = first.unwrap();
    assert!(Arc::ptr_eq(&first, &again.unwrap()), "one read for both");
    let held = by.reads().try_acquire_many(READS as u32).unwrap();
    let kept = providers(&acme).await.unwrap();
    assert!(Arc::ptr_eq(&first, &kept));
    let refused = providers(&name(0)).await;
    assert!(matches!(refused, Err(ApiError::SignInUnchecked)));
    drop(held);
    let nobody = providers(&name(0)).await.unwrap();
    assert!(Arc::ptr_eq(&nobody, &providers(&name(0)).await.unwrap()));
    tokio::time::sleep(crate::tokens::KEPT).await;
    let later = providers(&acme).await.unwrap();
    assert!(!Arc::ptr_eq(&first, &later), "read again after a second");
    // Names that were asked for and are over make room.
    for n in 0..MAX_KEPT + 10 {
        let _ = by.slot(&name(n)).unwrap();
    }
    assert!(by.kept() <= MAX_KEPT, "{}", by.kept());
    s.end().await;
}

/// F14: a caller that goes away does not end the read it began, nor give its organization's turn to
/// another: sending and going away begins no second read, and what the first finds is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_given_up_begins_no_second_read() {
    let s = SignedIn::without_keys().await;
    let held = Held::new(&s.e.store);
    let seam = s.e.st.seam.clone().with_read_index(held.clone());
    let (by, acme) = (SignIn::new(s.keys.clone()), acme());
    for _ in 0..3 {
        let asked = by.providers_of(&seam, &acme);
        let given_up = tokio::time::timeout(Duration::from_millis(100), asked).await;
        assert!(given_up.is_err());
        held.until_entered(1).await;
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), 1);
    assert_eq!(by.reads().available_permits(), READS - 1);
    held.go.add_permits(READS);
    // Once it ended, with no place for another.
    let _places = by.reads().acquire_many(READS as u32).await.unwrap();
    assert!(by.providers_of(&seam, &acme).await.is_ok());
    assert_eq!(held.entered.load(Ordering::SeqCst), 1);
    s.end().await;
}

/// A source of read indexes that answers nothing, and counts what it is asked.
struct Fails(AtomicUsize);

impl ReadIndexed for Fails {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, _: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("no answer".into()) })
    }
}

/// A read that is not answered is not begun again within the second either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_that_fails_is_made_once_a_second() {
    let s = SignedIn::without_keys().await;
    let fails = Arc::new(Fails(AtomicUsize::new(0)));
    let seam = s.e.st.seam.clone().with_read_index(fails.clone());
    let by = SignIn::new(s.keys.clone());
    let from = Instant::now();
    for _ in 0..50 {
        let told = by.providers_of(&seam, &acme()).await;
        assert!(matches!(told, Err(ApiError::SignInUnchecked)));
    }
    let seconds = from.elapsed().as_secs() as usize;
    let reads = fails.0.load(Ordering::SeqCst);
    assert!((1..=seconds + 1).contains(&reads), "{reads} in {seconds} s");
    tokio::time::sleep(crate::tokens::KEPT).await;
    assert!(by.providers_of(&seam, &acme()).await.is_err());
    assert_eq!(fails.0.load(Ordering::SeqCst), reads + 1);
    s.end().await;
}

/// While no read can begin, an organization's providers as last read let a person on, whose decision
/// reads the record again, and refuse nobody: a provider may have been added or started since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_list_lets_on_and_refuses_nobody() {
    let s = SignedIn::new().await;
    let by = SignIn::new(s.keys.clone());
    let check = async |token: &str| {
        let presented = by.presented(taken(token), acme());
        presented.check(&s.e.st.seam, false).await.map(|_| ())
    };
    let ann = s.token("ann");
    let other = s.token_with(json!({"iss": "https://other.example"}));
    let expired = s.token_with(json!({"exp": now().unix_timestamp() - 61}));
    let later = async || tokio::time::sleep(crate::tokens::KEPT).await;
    assert!(check(&ann).await.is_ok());

    let full = by.reads().try_acquire_many(READS as u32).unwrap();
    later().await;
    assert!(check(&ann).await.is_ok());
    let told = check(&other).await;
    assert!(matches!(told, Err(ApiError::SignInUnchecked)), "{told:?}");
    let told = check(&expired).await;
    let counted = matches!(told, Err(ApiError::SignInRefusedForNow));
    assert!(counted, "{told:?}");
    drop(full);
    let told = check(&other).await;
    assert!(matches!(told, Err(ApiError::Unauthenticated)), "{told:?}");
    let told = check(&expired).await;
    assert!(matches!(told, Err(ApiError::TokenRefused(_))), "{told:?}");

    // One that was stopped then and is started now: its keys are not thrown away for the old list.
    s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    later().await;
    assert!(matches!(
        check(&ann).await,
        Err(ApiError::Unauthenticated | ApiError::SignInUnchecked)
    ));
    s.change(|r| r["spec"]["disabled"] = json!(false)).await;
    let _full = by.reads().try_acquire_many(READS as u32).unwrap();
    let _ = s.exchange(&ann).await;
    s.keys.settled().await;
    later().await;
    assert_eq!(s.exchange(&ann).await.0, 201);
    let told = check(&ann).await;
    assert!(matches!(told, Err(ApiError::SignInUnchecked)), "{told:?}");
    assert_eq!(s.exchange(&ann).await.0, 201, "the keys are held still");
    s.end().await;
}

/// Somebody who signed in and was granted nothing: `403` on every route of an organization and of
/// what is in it, but for `whoami` and the routes about their own session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_without_a_role_is_denied_on_every_route_of_an_organization() {
    let s = SignedIn::new().await;
    let mut ann = s.signed("ann").await;
    let table = crate::routes::table();
    let of_people = |r: &&crate::routes::Route| r.path.starts_with("/v1/orgs/");
    let mut denied = 0;
    for route in table.routes().iter().filter(of_people) {
        let named = route.path.replace("{org}", "acme");
        let named = named.replace("{project}", "web").replace("{part}", "1");
        let uri = named.replace(['{', '}'], "");
        let method = format!("{:?}", route.verb).to_uppercase();
        let (status, _, v) = s.send(request(&method, &uri, &ann, json!({}))).await;
        let want = match (route.access, route.path.ends_with("/{role}")) {
            // The organization has no role `role`.
            (crate::routes::Access::SignedIn { .. }, true) => 404,
            // Whether there is one that does not name them is not said.
            _ if route.path.ends_with("/{eligibility}") => 403,
            // It is let in, and `POST` on a request is its custom methods alone.
            (crate::routes::Access::Named(_), _) if route.path.ends_with("/{request}") => 404,
            // None is asked for with an empty body.
            (crate::routes::Access::Named(_), _) => 400,
            _ if route.path.ends_with("/{request}") => 403,
            // Let in, and told that it names no other organization.
            (crate::routes::Access::Session, _) if route.path.contains("/sessions:") => 400,
            (crate::routes::Access::SignedIn { .. } | crate::routes::Access::Session, _) => 200,
            // It takes a provider's token, and no session.
            (crate::routes::Access::Exchange, _) => 401,
            // It looks at no credential, and there is no web interface here.
            (crate::routes::Access::Stranger, _) => 401,
            _ => 403,
        };
        assert_eq!(status, want, "{method} {uri}: {v}");
        denied += usize::from(want == 403);
        if (route.access, route.verb)
            == (crate::routes::Access::Session, crate::routes::Verb::Delete)
        {
            ann = s.signed("ann").await;
        }
    }
    assert!(denied > 20, "{denied}");
    s.end().await;
}

/// What is wrong with the rest of a path is told to somebody who signed in as it is to a key, and
/// does not count against their address; without a good token it is `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_path_is_told_to_a_person_as_to_a_key() {
    let s = SignedIn::new().await;
    // Where a key is good: no door for people.
    let of_keys = crate::router(s.e.st.clone());
    let ann = s.signed("ann").await;
    for uri in [
        "/v1/orgs/acme/projects/Not%20A%20Name/networks",
        "/v1/orgs/acme/projects/%FF/networks",
        "/v1/orgs/acme:nothing",
    ] {
        let mut by_key = request("GET", uri, "", json!(null));
        by_key.extensions_mut().insert(testing::admin());
        let answer = of_keys.clone().oneshot(by_key).await.unwrap();
        assert_eq!(answer.status(), 400, "{uri}");
        let told = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        // As `SignedIn::send` has it: some of these answers are text.
        let told: Value = serde_json::from_slice(&told).unwrap_or(Value::Null);
        let (status, _, v) = s.get(uri, &ann).await;
        assert_eq!((status.as_u16(), v), (400, told), "{uri}");
        assert_eq!(s.get(uri, "x.y.z").await.0, 401, "{uri}");
    }
    s.end().await;
}

/// N1: the customers' program's listeners on the network take a token, a session or a service account's
/// key: one for programs, one for browsers, with one router. Its file is the one that makes what checks a
/// token, in one place, and from public
/// addresses alone but where a test says where providers are, in no release build. The listeners' own
/// file (`api_program.rs`) passes it on, and no program mounts the router itself.
#[test]
fn only_the_api_server_checks_tokens() {
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")];
    let (mut read, mut named) = (0, Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let apart = ["oidc", "apiserver", "target"];
            if path.is_dir() && !apart.iter().any(|d| path.ends_with(d)) {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                read += 1;
                assert!(!text.contains("customers_router("), "{path:?}");
                if text.contains("ProviderKeys") || text.contains("serve_customers_until(") {
                    named.push((path, text));
                }
            }
        }
    }
    assert!(read > 100, "{read} files");
    named.sort();
    let [(first, serve), (third, of_tests), (second, tenant)] = &named[..] else {
        unreachable!("{named:?}")
    };
    assert!(first.ends_with("torngatd/src/api_program.rs"), "{first:?}");
    assert!(second.ends_with("torngatd/src/tenant.rs"), "{second:?}");
    // The test of the listener for browsers, which checks no token.
    let tests = "torngatd/src/tenant/browsers/tests.rs";
    assert!(third.ends_with(tests), "{third:?}");
    let times = |text: &str, what: &str| text.matches(what).count();
    assert_eq!(times(of_tests, "all_at"), 0);
    assert_eq!(times(serve, "ProviderKeys::"), 0);
    assert_eq!(times(serve, "serve_customers_until("), 2);
    assert_eq!(times(serve, "CustomersApi::new("), 0);
    assert_eq!(times(tenant, "CustomersApi::new("), 1);
    assert_eq!(times(tenant, "Serves::Customers("), 1);
    let listens = "let serves = Serves::Customers(customers.clone());";
    assert_eq!(times(tenant, listens), 1);
    // Q839: no listener takes administrators' keys for the customers' side.
    assert_eq!(times(tenant, "Serves::"), 1);
    assert_eq!(
        times(serve, "serve_tls_until(conns, Side::Platform, state,"),
        1
    );
    assert_eq!(times(serve, "serve_tls_until("), 1);
    assert_eq!(times(tenant, "ProviderKeys::"), 2);
    let made = "        #[cfg(feature = \"test-util\")]
        if let Some(at) = self.providers_at {
            return ProviderKeys::all_at(at);
        }
        ProviderKeys::new()
";
    assert_eq!(times(tenant, made), 1);
}

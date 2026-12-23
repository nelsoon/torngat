//! An organization's identity providers through the API, against a real single-node store (#557).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use torngat_api::tenancy::{State, StateKey};
use torngat_apiserver::{router, testing};
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;

const ACME: &str = "/v1/orgs/acme/identityProviders";
const CORP: &str = "/v1/orgs/acme/identityProviders/corp";
/// Where the store keeps `corp`, and when `acme` last recorded or deleted a provider.
const RECORD: &str = "orgs/acme/providers/corp";
const LAST: &str = "orgs/acme/providerchange";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

fn spec(issuer: &str) -> Value {
    json!({"issuer": issuer, "audiences": ["torngat"]})
}

fn ca() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::default().self_signed(&key);
    cert.unwrap().pem()
}

fn iam(path: &str) -> Key {
    Key::new("iam", path.split('/')).unwrap()
}

fn ago(seconds: i64) -> String {
    let at = OffsetDateTime::now_utc() - Duration::seconds(seconds);
    at.format(&Rfc3339).unwrap()
}

impl Env {
    /// With the organizations `acme` and `other`.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        for org in ["acme", "other"] {
            testing::write_project(&store, org, "web").await;
        }
        let app = router(testing::state(&store, dir.path()));
        Self {
            app,
            store,
            _dir: dir,
        }
    }

    /// With the provider `corp` of `acme` too, recorded over a minute ago.
    async fn with_corp() -> Self {
        let e = Self::new().await;
        e.create("acme", "corp", spec("https://idp.example")).await;
        e.a_minute_later().await;
        e
    }

    /// The status code, `Retry-After` and the body of the answer.
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, String, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let after = resp.headers().get("retry-after");
        let after = after.map_or("", |v| v.to_str().unwrap()).to_owned();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, after, serde_json::from_slice(&bytes).unwrap())
    }

    async fn ok(&self, method: &str, uri: &str, body: Option<Value>) -> Value {
        let (s, _, v) = self.call(method, uri, body).await;
        assert_eq!(s, 200, "{method} {uri}: {v}");
        v
    }

    async fn try_create(&self, org: &str, name: &str, spec: Value) -> (u16, String, Value) {
        let uri = format!("/v1/orgs/{org}/identityProviders?identity_provider_id={name}");
        self.call("POST", &uri, Some(json!({"spec": spec}))).await
    }

    async fn create(&self, org: &str, name: &str, spec: Value) -> Value {
        let (s, _, v) = self.try_create(org, name, spec).await;
        assert_eq!(s, 200, "{org} {name}: {v}");
        v
    }

    /// Changes `corp`'s spec, all of it as read but `field`.
    async fn set(&self, field: &str, value: Value) -> (u16, String, Value) {
        let mut spec = self.ok("GET", CORP, None).await["spec"].take();
        spec[field] = value;
        self.call("PATCH", CORP, Some(json!({"spec": spec}))).await
    }

    /// The generation of `corp`'s keys.
    async fn generation(&self) -> u64 {
        let v = self.ok("GET", CORP, None).await;
        v["status"]["keys_generation"].as_u64().unwrap()
    }

    /// Every key of the keyspace with its value.
    async fn stored(&self) -> Vec<(String, Value)> {
        let all = Prefix::new("iam", []).unwrap();
        let rows = self.store.list(&all, None, 1000).await.unwrap();
        let read = |v: Vec<u8>| serde_json::from_slice(&v).unwrap();
        rows.into_iter()
            .map(|(k, v)| (k.as_str().to_owned(), read(v.value)))
            .collect()
    }

    /// Writes in the store what `change` makes of the value at `path`, if there is one.
    async fn edit(&self, path: &str, change: impl FnOnce(&mut Value)) {
        let Some(v) = self.store.get(&iam(path)).await.unwrap() else {
            return;
        };
        let mut value: Value = serde_json::from_slice(&v.value).unwrap();
        change(&mut value);
        self.put(path, value.to_string()).await;
    }

    async fn put(&self, path: &str, value: impl Into<Vec<u8>>) {
        let put = self.store.put(iam(path), value.into(), Precondition::None);
        put.await.unwrap();
    }

    /// The times in the store that hold a change back, a minute earlier.
    async fn a_minute_later(&self) {
        self.edit(LAST, |v| v["time"] = json!(ago(60))).await;
        let time = |v: &mut Value| v["status"]["keys_time"] = json!(ago(60));
        self.edit(RECORD, time).await;
    }
}

/// The code, the status and the message of a refusal.
fn refusal((code, _, v): &(u16, String, Value)) -> (u16, String) {
    let text = |k: &str| v["error"][k].as_str().unwrap_or_default().to_owned();
    (*code, format!("{}: {}", text("status"), text("message")))
}

/// A refusal that says how long to wait: at most `most` seconds, in the header and in the text.
fn assert_waits(answer: &(u16, String, Value), most: u64) {
    let (code, text) = refusal(answer);
    assert_eq!(code, 429, "{text}");
    assert!(text.starts_with("RESOURCE_EXHAUSTED"), "{text}");
    let wait: u64 = answer.1.parse().unwrap();
    assert!((1..=most).contains(&wait), "{wait}");
    assert!(text.ends_with(&format!("retry in {wait} s")), "{text}");
}

/// A provider is recorded, read, listed, changed and deleted; where the store keeps it, and what is
/// left of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_is_recorded_read_changed_and_deleted() {
    let e = Env::new().await;
    let made = e.create("acme", "corp", spec("https://idp.example")).await;
    assert_eq!(made["metadata"]["scope"]["org"], "acme");
    assert_eq!(made["metadata"]["generation"], 1);
    assert_eq!(made["spec"]["algorithms"], json!(["ES256"]));
    assert_eq!(made["spec"]["subject_claim"], "sub");
    assert_eq!(made["spec"]["max_token_age_seconds"], 3600);
    assert_eq!(made["status"]["keys_generation"], 1);
    assert_eq!(e.ok("GET", CORP, None).await, made);
    assert_eq!(e.ok("GET", ACME, None).await, json!({"items": [made]}));
    let others = e.ok("GET", "/v1/orgs/other/identityProviders", None).await;
    assert_eq!(others, json!({"items": []}));

    let (s, _, changed) = e.set("max_token_age_seconds", json!(600)).await;
    assert_eq!(s, 200, "{changed}");
    assert_eq!(changed["spec"]["max_token_age_seconds"], 600);
    assert_eq!(changed["metadata"]["uid"], made["metadata"]["uid"]);
    assert_eq!(changed["status"], made["status"]);
    let keys: Vec<String> = e.stored().await.into_iter().map(|(k, _)| k).collect();
    assert_eq!(keys, [format!("iam/{LAST}"), format!("iam/{RECORD}")]);

    e.a_minute_later().await;
    let refused = refusal(&e.call("DELETE", CORP, None).await);
    let why = "FAILED_PRECONDITION: orgs/acme/identityProviders/corp is not disabled: disable it \
               first, then delete it";
    assert_eq!(refused, (400, why.into()));
    let (s, _, v) = e.set("disabled", json!(true)).await;
    assert_eq!(s, 200, "{v}");
    let old = made["metadata"]["etag"]
        .as_str()
        .unwrap()
        .replace('"', "%22");
    let stale = format!("{CORP}?etag={old}");
    assert_eq!(e.call("DELETE", &stale, None).await.0, 409);
    assert_eq!(e.ok("DELETE", CORP, None).await, json!({}));
    for (method, body) in [("GET", None), ("DELETE", None), ("PATCH", Some(json!({})))] {
        assert_eq!(e.call(method, CORP, body).await.0, 404, "{method}");
    }
    assert_eq!(e.ok("GET", ACME, None).await, json!({"items": []}));
    let left = e.stored().await;
    let keys: Vec<&str> = left.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "iam/gone/orgs/acme/providers/corp",
            "iam/orgs/acme/providerchange"
        ]
    );
    assert_eq!(left[0].1["uid"], made["metadata"]["uid"]);
    e.store.shutdown().await.unwrap();
}

/// The issuer and the claim that names people never change: another one would make other people of
/// the ones that access was granted to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_s_issuer_and_subject_claim_are_immutable() {
    let e = Env::with_corp().await;
    let before = e.stored().await;
    for (field, value) in [
        ("issuer", json!("https://idp.example/")),
        ("subject_claim", json!("oid")),
    ] {
        let (code, text) = refusal(&e.set(field, value).await);
        assert_eq!(code, 400);
        assert!(
            text.contains(&format!("the {field} of a provider cannot be changed")),
            "{text}"
        );
    }
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A deleted provider's name is never another one's in its organization, whatever the issuer, also
/// when what is left of it does not decode. In another organization it is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_s_name_is_not_reused() {
    let e = Env::with_corp().await;
    let uid = e.ok("GET", CORP, None).await["metadata"]["uid"].clone();
    e.set("disabled", json!(true)).await;
    e.ok("DELETE", CORP, None).await;
    e.a_minute_later().await;
    let why = "ALREADY_EXISTS: orgs/acme/identityProviders/corp was deleted: its name cannot be \
               used again";
    for issuer in ["https://idp.example", "https://new.example"] {
        let again = e.try_create("acme", "corp", spec(issuer)).await;
        assert_eq!(refusal(&again), (409, why.into()), "{issuer}");
        e.put("gone/orgs/acme/providers/corp", "damaged").await;
    }
    // The same issuer under another name is another provider.
    e.put("gone/orgs/acme/providers/corp", "{}").await;
    let new = e.create("acme", "corp2", spec("https://idp.example")).await;
    assert_ne!(new["metadata"]["uid"], uid);
    e.create("other", "corp", spec("https://idp.example")).await;
    e.store.shutdown().await.unwrap();
}

/// At most 4 providers, no two of one issuer or one name. What waiting does not help against is said
/// before the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_has_four_providers_of_four_issuers() {
    let e = Env::new().await;
    e.create("acme", "corp", spec("https://a.example")).await;
    let refused =
        async |name: &str, issuer: &str| refusal(&e.try_create("acme", name, spec(issuer)).await);
    let exists = "ALREADY_EXISTS: orgs/acme/identityProviders/corp";
    let name = refused("corp", "https://b.example").await;
    assert_eq!(name, (409, format!("{exists} already exists")));
    let issuer = refused("b", "https://a.example").await;
    assert_eq!(issuer, (409, format!("{exists} has this issuer already")));
    for i in 2..=4 {
        e.a_minute_later().await;
        let issuer = format!("https://a.example/{i}");
        e.create("acme", &format!("p{i}"), spec(&issuer)).await;
    }
    let full = refused("p5", "https://a.example/5").await;
    let why = "FAILED_PRECONDITION: an organization has at most 4 identity providers";
    assert_eq!(full, (400, why.into()));
    e.store.shutdown().await.unwrap();
}

/// Creates sent at once make one provider: the others wait, or are told to look again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_recorded_at_once_come_one_after_the_other() {
    let e = Env::new().await;
    let creates = (0..8).map(|i| {
        let app = e.app.clone();
        let body = json!({"spec": spec(&format!("https://a.example/{i}"))});
        let request = Request::builder()
            .method("POST")
            .uri(format!("{ACME}?identity_provider_id=p{i}"))
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        tokio::spawn(async move { app.oneshot(request).await.unwrap().status().as_u16() })
    });
    let creates: Vec<_> = creates.collect();
    let mut made = 0;
    for create in creates {
        match create.await.unwrap() {
            200 => made += 1,
            refused => assert!(matches!(refused, 409 | 429), "{refused}"),
        }
    }
    assert_eq!(made, 1);
    let listed = e.ok("GET", ACME, None).await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    e.store.shutdown().await.unwrap();
}

/// A change of `ca`, each change of `disabled` and another `keys_generation` give the provider's
/// keys a new generation, once for a change of several; no other change does, and no client sets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_throws_the_keys_away_is_a_new_generation() {
    let e = Env::with_corp().await;
    let mut want = 1;
    for (field, value) in [
        ("ca", json!(ca())),
        ("ca", json!(ca())),
        ("ca", json!(null)),
        ("disabled", json!(true)),
        ("disabled", json!(false)),
        ("keys_generation", json!(7)),
        ("keys_generation", json!(3)),
    ] {
        let (s, _, v) = e.set(field, value).await;
        assert_eq!(s, 200, "{field}: {v}");
        want += 1;
        assert_eq!(e.generation().await, want, "{field}");
        e.a_minute_later().await;
    }
    for (field, value) in [
        ("audiences", json!(["torngat", "web"])),
        ("algorithms", json!(["RS256"])),
        ("groups_claim", json!("")),
        ("groups_are_names", json!(true)),
        ("max_token_age_seconds", json!(300)),
        ("tokens_not_before", json!("2026-12-22T10:00:00Z")),
        ("scopes", json!(["profile"])),
        ("disabled", json!(false)),
    ] {
        let (s, _, v) = e.set(field, value).await;
        assert_eq!(s, 200, "{field}: {v}");
    }
    let body = json!({"labels": {"a": "b"}, "status": {"keys_generation": 99}});
    e.ok("PATCH", CORP, Some(body)).await;
    assert_eq!(e.generation().await, want);
    // Several at once.
    let mut spec = e.ok("GET", CORP, None).await["spec"].take();
    spec["ca"] = json!(ca());
    spec["keys_generation"] = json!(9);
    e.ok("PATCH", CORP, Some(json!({"spec": spec}))).await;
    assert_eq!(e.generation().await, want + 1);
    e.store.shutdown().await.unwrap();
}

/// The keys are thrown away at most once a minute, its record's first minute counted, and what else
/// changes does not wait. Disabling never waits; enabling again waits from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_s_keys_are_thrown_away_once_a_minute() {
    let e = Env::new().await;
    e.create("acme", "corp", spec("https://idp.example")).await;
    assert_waits(&e.set("keys_generation", json!(1)).await, 60);
    e.a_minute_later().await;
    assert_eq!(e.set("keys_generation", json!(1)).await.0, 200);
    let before = e.stored().await;
    assert_waits(&e.set("keys_generation", json!(2)).await, 60);
    assert_waits(&e.set("ca", json!(ca())).await, 60);
    assert_eq!(e.stored().await, before);
    assert_eq!(e.set("max_token_age_seconds", json!(300)).await.0, 200);

    // The emergency stop, and what is done to a provider that stays stopped.
    assert_eq!(e.set("disabled", json!(true)).await.0, 200);
    assert_eq!(e.set("ca", json!(ca())).await.0, 200);
    assert_eq!(e.generation().await, 4);
    assert_waits(&e.set("disabled", json!(false)).await, 60);
    // 20 s after it.
    let time = |v: &mut Value| v["status"]["keys_time"] = json!(ago(20));
    e.edit(RECORD, time).await;
    assert_waits(&e.set("disabled", json!(false)).await, 40);
    e.a_minute_later().await;
    assert_eq!(e.set("disabled", json!(false)).await.0, 200);
    assert_eq!(e.generation().await, 5);

    // Written by a controller whose clock is ahead: by half a minute, at most a minute is said; by
    // an hour, nobody waits for an hour.
    for (seconds, waits) in [(30, true), (3600, false)] {
        let ahead = |v: &mut Value| v["status"]["keys_time"] = json!(ago(-seconds));
        e.edit(RECORD, ahead).await;
        let answer = e.set("keys_generation", json!(seconds)).await;
        if waits {
            assert_waits(&answer, 60);
        } else {
            assert_eq!(answer.0, 200);
        }
    }
    // And its time is this controller's again.
    assert_waits(&e.set("keys_generation", json!(1)).await, 60);
    e.store.shutdown().await.unwrap();
}

/// An organization records or deletes a provider at most once a minute, both counted together, by a
/// time in the store: another controller, or this one started again, holds to it too. Another
/// organization does not wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_records_or_deletes_a_provider_once_a_minute() {
    let mut e = Env::new().await;
    e.create("acme", "corp", spec("https://idp.example")).await;
    e.set("disabled", json!(true)).await;
    let before = e.stored().await;
    let dir = TempDir::new().unwrap();
    for _ in 0..2 {
        let second = e.try_create("acme", "second", spec("https://b.example"));
        assert_waits(&second.await, 60);
        assert_waits(&e.call("DELETE", CORP, None).await, 60);
        assert_eq!(e.stored().await, before);
        // Another program on the same store.
        e.app = router(testing::state(&e.store, dir.path()));
    }
    e.create("other", "corp", spec("https://idp.example")).await;

    e.a_minute_later().await;
    e.ok("DELETE", CORP, None).await;
    let second = async || {
        e.try_create("acme", "second", spec("https://b.example"))
            .await
    };
    assert_waits(&second().await, 60);
    e.edit(LAST, |v| v["time"] = json!(ago(-30))).await;
    assert_waits(&second().await, 60);
    // An hour ahead: not an hour's wait.
    e.edit(LAST, |v| v["time"] = json!(ago(-3600))).await;
    assert_eq!(second().await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// Nothing is recorded, changed or deleted in an organization that is not there or is being deleted.
/// One that is gone has no providers, though their records are still stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_needs_its_organization() {
    let e = Env::with_corp().await;
    let calls = |org: &str| {
        let all = format!("/v1/orgs/{org}/identityProviders");
        let body = json!({"spec": spec("https://b.example")});
        [
            ("GET", all.clone(), None),
            ("GET", format!("{all}/corp"), None),
            ("POST", format!("{all}?identity_provider_id=b"), Some(body)),
            ("PATCH", format!("{all}/corp"), Some(json!({"labels": {}}))),
            ("DELETE", format!("{all}/corp"), None),
        ]
    };
    for (method, uri, body) in calls("none") {
        let refused = refusal(&e.call(method, &uri, body).await);
        assert_eq!(
            refused,
            (404, "NOT_FOUND: orgs/none not found".into()),
            "{method}"
        );
    }
    let before = e.stored().await;
    let state_key = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let state = e.store.get(&state_key).await.unwrap().unwrap().value;
    let state: Value = serde_json::from_slice(&state).unwrap();
    let uid = state["uid"].as_str().unwrap().parse().unwrap();
    let now = OffsetDateTime::now_utc();
    for (state, reads, writes) in [
        (State::Deleting(now), 200, 400),
        (State::Gone(now), 404, 404),
    ] {
        let value = StateKey { uid, state }.encode().unwrap();
        let put = e.store.put(state_key.clone(), value, Precondition::None);
        put.await.unwrap();
        for (method, uri, body) in calls("acme") {
            let (code, _, v) = e.call(method, &uri, body).await;
            let want = if method == "GET" { reads } else { writes };
            assert_eq!(code, want, "{state:?} {method} {uri}: {v}");
        }
    }
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// What cannot be read is `503`, never "none": not a free place, a free issuer or a past minute. And
/// a `ca` that is no certificate is refused, by the API's own check too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_provider_record_is_never_none() {
    let e = Env::with_corp().await;
    // DER, and no certificate.
    let not_one = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    let (code, text) = refusal(&e.set("ca", json!(not_one)).await);
    assert_eq!(code, 400);
    assert!(text.contains("ca must be one certificate"), "{text}");
    let mut with_it = spec("https://b.example");
    with_it["ca"] = json!(not_one);
    assert_eq!(e.try_create("acme", "b", with_it).await.0, 400);

    let good = e.store.get(&iam(RECORD)).await.unwrap().unwrap().value;
    e.put(RECORD, r#"{"spec": "Secret"}"#).await;
    let create = async || e.try_create("acme", "b", spec("https://b.example")).await;
    for (method, uri) in [
        ("GET", ACME),
        ("GET", CORP),
        ("PATCH", CORP),
        ("DELETE", CORP),
    ] {
        let body = (method == "PATCH").then(|| json!({"labels": {}}));
        let (code, _, v) = e.call(method, uri, body).await;
        assert_eq!(code, 503, "{method} {uri}: {v}");
    }
    assert_eq!(create().await.0, 503);
    e.put(RECORD, good).await;
    e.put(LAST, r#"{"v":2}"#).await;
    assert_eq!(create().await.0, 503);
    e.edit(LAST, |v| *v = json!({"v": 1, "time": ago(60)}))
        .await;
    assert_eq!(create().await.0, 200);
    e.store.shutdown().await.unwrap();
}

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
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Prefix, Store, StoreError};
use tower::ServiceExt;

const ACME: &str = "/v1/orgs/acme/identityProviders";
const CORP: &str = "/v1/orgs/acme/identityProviders/corp";
/// Where the store keeps `corp`, and when `acme` last recorded or deleted a provider.
const RECORD: &str = "orgs/acme/providers/corp";
const LAST: &str = "orgs/acme/providerchange";

struct Env {
    app: Router,
    store: Store,
    /// The super admin accounts of the organizations and their codes, two records for each.
    accounts: torngat_store::Rows,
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
    /// With the organizations `acme` and `other`, whose super admin accounts open.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        for org in ["acme", "other"] {
            testing::write_project(&store, org, "web").await;
            testing::open_super_admin(&store, org).await;
        }
        // Nothing else is in the keyspace yet.
        let all = Prefix::new("iam", []).unwrap();
        let accounts = store.list(&all, None, 1000).await.unwrap();
        assert_eq!(accounts.len(), 4);
        let app = testing::both_sides(testing::state(&store, dir.path()));
        Self {
            app,
            accounts,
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

    /// Changes `corp`'s spec, all of it as read but `field`; `disabled` by its two actions.
    async fn set(&self, field: &str, value: Value) -> (u16, String, Value) {
        let mut read = self.ok("GET", CORP, None).await;
        if field == "disabled" {
            return if value == json!(true) {
                self.disable(CORP).await
            } else {
                self.enable(&read["metadata"]["etag"]).await
            };
        }
        read["spec"][field] = value;
        let body = json!({"spec": read["spec"], "etag": read["metadata"]["etag"]});
        self.call("PATCH", CORP, Some(body)).await
    }

    /// The emergency stop, as whoever has read nothing sends it.
    async fn disable(&self, provider: &str) -> (u16, String, Value) {
        let uri = format!("{provider}:disable");
        self.call("POST", &uri, Some(json!({}))).await
    }

    /// Enables `corp` as `etag` names it.
    async fn enable(&self, etag: &Value) -> (u16, String, Value) {
        let uri = format!("{CORP}:enable");
        self.call("POST", &uri, Some(json!({"etag": etag}))).await
    }

    /// The generation of `corp`'s keys.
    async fn generation(&self) -> u64 {
        let v = self.ok("GET", CORP, None).await;
        v["status"]["keys_generation"].as_u64().unwrap()
    }

    /// Every key of the keyspace with its value, but the super admin accounts and their codes: those two of
    /// each organization are there, and nothing that is done here changes them.
    async fn stored(&self) -> Vec<(String, Value)> {
        let all = Prefix::new("iam", []).unwrap();
        let rows = self.store.list(&all, None, 1000).await.unwrap();
        let emergency = |k: &str| k.contains("/emergency/");
        let (accounts, others): (Vec<_>, Vec<_>) =
            rows.into_iter().partition(|(k, _)| emergency(k.as_str()));
        assert_eq!(accounts, self.accounts);
        let read = |v: Vec<u8>| serde_json::from_slice(&v).unwrap();
        others
            .into_iter()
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
    assert_eq!(e.call("PATCH", CORP, Some(body)).await.0, 400);
    e.ok("PATCH", CORP, Some(json!({"labels": {"a": "b"}})))
        .await;
    assert_eq!(e.generation().await, want);
    // Several at once.
    let mut read = e.ok("GET", CORP, None).await;
    read["spec"]["ca"] = json!(ca());
    read["spec"]["keys_generation"] = json!(9);
    let body = json!({"spec": read["spec"], "etag": read["metadata"]["etag"]});
    e.ok("PATCH", CORP, Some(body)).await;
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
        e.app = testing::both_sides(testing::state(&e.store, dir.path()));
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

/// A `ca` that is no certificate is refused, by the API's own check too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_s_ca_is_a_certificate() {
    let e = Env::with_corp().await;
    // DER, and no certificate.
    let not_one = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    let (code, text) = refusal(&e.set("ca", json!(not_one)).await);
    assert_eq!(code, 400);
    assert!(text.contains("ca must be one certificate"), "{text}");
    let mut with_it = spec("https://b.example");
    with_it["ca"] = json!(not_one);
    assert_eq!(e.try_create("acme", "b", with_it).await.0, 400);
    e.store.shutdown().await.unwrap();
}

/// A record that cannot be read is never "none": reading or changing it is `503`, a list too, and no
/// other provider is recorded until it is deleted (one with no uid, or with keys that can have no next
/// generation, is such a record). Its delete needs the etag, which the refusal of
/// one without gives, and leaves the name taken. So does a record that is another one's, or whose
/// spec could not be recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_provider_record_is_never_none() {
    let e = Env::with_corp().await;
    let good = e.store.get(&iam(RECORD)).await.unwrap().unwrap().value;
    let good: Value = serde_json::from_slice(&good).unwrap();
    let with = |pointer: &str, value: Value| {
        let mut record = good.clone();
        *record.pointer_mut(pointer).unwrap() = value;
        record
    };
    // It does not say whether the provider is disabled.
    let mut silent = good.clone();
    let stop = silent["spec"].as_object_mut().unwrap().remove("disabled");
    assert_eq!(stop, Some(json!(false)));
    let create = async || e.try_create("acme", "b", spec("https://b.example")).await;
    for bad in [
        json!({"spec": "Secret"}),
        with("/metadata/name", json!("other")),
        with("/metadata/scope/org", json!("other")),
        with("/spec/issuer", json!("https://idp.example:8443")),
        with("/spec/audiences", json!([])),
        with("/metadata/uid", json!(uuid::Uuid::nil())),
        with("/status/keys_generation", json!(u64::MAX)),
        silent,
        json!([good["metadata"], good["spec"], good["status"]]),
    ] {
        e.put(RECORD, bad.to_string()).await;
        for (method, uri) in [("GET", ACME), ("GET", CORP), ("PATCH", CORP)] {
            let body = (method == "PATCH").then(|| json!({"labels": {}}));
            let (code, _, v) = e.call(method, uri, body).await;
            assert_eq!(code, 503, "{bad} {method} {uri}: {v}");
        }
        let (code, text) = refusal(&e.call("DELETE", CORP, None).await);
        assert_eq!(code, 400, "{bad}: {text}");
        assert!(text.contains("cannot be read: to delete it"), "{text}");
        let (code, text) = refusal(&create().await);
        assert_eq!(code, 400, "{bad}: {text}");
        let why = "FAILED_PRECONDITION: the record of orgs/acme/identityProviders/corp cannot be \
                   read: delete it first";
        assert_eq!(text, why);
    }

    let (code, text) = refusal(&e.call("DELETE", CORP, None).await);
    assert_eq!(code, 400, "{text}");
    let etag = text.split_once("etag ").expect("the etag").1.to_owned();
    let delete = |etag: &str| format!("{CORP}?etag={}", etag.replace('"', "%22"));
    e.put(RECORD, "damaged again").await;
    assert_eq!(e.call("DELETE", &delete(&etag), None).await.0, 409);
    let (_, text) = refusal(&e.call("DELETE", CORP, None).await);
    let etag = text.split_once("etag ").expect("the etag").1.to_owned();
    assert_eq!(e.ok("DELETE", &delete(&etag), None).await, json!({}));
    let left = e.stored().await;
    assert_eq!(left[0].0, "iam/gone/orgs/acme/providers/corp");
    assert_eq!(left[0].1.get("uid"), None);
    assert_eq!(e.ok("GET", ACME, None).await, json!({"items": []}));
    e.a_minute_later().await;
    let again = e.try_create("acme", "corp", spec("https://b.example"));
    assert_eq!(again.await.0, 409);
    assert_eq!(create().await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// When an organization last recorded or deleted a provider cannot be read: it counts as now, and is
/// written so, once. So it holds back for a minute, not for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_time_of_the_last_change_is_now() {
    let e = Env::with_corp().await;
    e.put(LAST, r#"{"v":2}"#).await;
    let create = async || e.try_create("acme", "b", spec("https://b.example")).await;
    assert_waits(&create().await, 60);
    let written = e.store.get(&iam(LAST)).await.unwrap().unwrap();
    assert_waits(&create().await, 60);
    let now = e.store.get(&iam(LAST)).await.unwrap().unwrap();
    assert_eq!(now.revision, written.revision);
    e.a_minute_later().await;
    assert_eq!(create().await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// A change of the spec names the version it was made from, or an older copy sent late would take back
/// a sign-out, or put an older certificate or client id on a provider that was stopped since, for the
/// next enable to take. The stop itself needs none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_copy_never_undoes_the_super_admin_stop() {
    let e = Env::with_corp().await;
    let blind = async |spec: &Value| e.call("PATCH", CORP, Some(json!({"spec": spec}))).await;
    let older = e.ok("GET", CORP, None).await["spec"].take();
    let refused = |answer: (u16, String, Value)| {
        let (code, text) = refusal(&answer);
        assert_eq!(code, 400, "{text}");
        assert!(text.starts_with("FAILED_PRECONDITION"), "{text}");
        assert!(text.contains("metadata.etag"), "{text}");
    };
    let time = |h: u32| json!(format!("2026-12-22T{h:02}:00:00Z"));
    let mut stop = older.clone();
    stop["disabled"] = json!(true);
    stop["tokens_not_before"] = time(10);
    assert_eq!(e.disable(CORP).await.0, 200);
    refused(blind(&stop).await);
    assert_eq!(e.set("tokens_not_before", time(10)).await.0, 200);
    e.a_minute_later().await;
    let stopped = e.stored().await;
    refused(blind(&older).await);
    for (field, value) in [
        ("tokens_not_before", json!(null)),
        ("tokens_not_before", time(9)),
        ("tokens_not_before", time(11)),
        ("ca", json!(ca())),
        ("audiences", json!(["older"])),
        ("max_token_age_seconds", json!(600)),
    ] {
        let mut spec = stop.clone();
        spec[field] = value;
        refused(blind(&spec).await);
    }
    assert_eq!(e.stored().await, stopped);
    // The labels alone, and a spec that changes nothing.
    e.ok("PATCH", CORP, Some(json!({"labels": {"a": "b"}})))
        .await;
    assert_eq!(blind(&stop).await.0, 200);
    // With the etag, any change.
    assert_eq!(e.set("tokens_not_before", json!(null)).await.0, 200);
    e.a_minute_later().await;
    assert_eq!(e.set("disabled", json!(false)).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// N11: everybody is signed out up to now, never for a time ahead, which would lock the organization
/// out. A record that has such a time already is read as before, stopped and changed otherwise, and
/// corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_not_before_ahead_of_now_is_refused() {
    let e = Env::with_corp().await;
    let refused = |answer: (u16, String, Value)| {
        let (code, text) = refusal(&answer);
        assert_eq!(code, 400, "{text}");
        assert!(
            text.starts_with("INVALID_ARGUMENT: tokens_not_before"),
            "{text}"
        );
        assert!(text.contains("120 seconds"), "{text}");
    };
    const YEARS: i64 = 100_000_000;
    let before = e.stored().await;
    for ahead in [180, YEARS] {
        let mut new = spec("https://b.example");
        new["tokens_not_before"] = json!(ago(-ahead));
        refused(e.try_create("acme", "b", new).await);
        refused(e.set("tokens_not_before", json!(ago(-ahead))).await);
    }
    assert_eq!(e.stored().await, before);
    // As far ahead as a provider's clock may be.
    assert_eq!(e.set("tokens_not_before", json!(ago(-60))).await.0, 200);
    let mut new = spec("https://b.example");
    new["tokens_not_before"] = json!(ago(-60));
    e.create("acme", "b", new).await;

    let stored = json!(ago(-YEARS));
    let ahead = |v: &mut Value| v["spec"]["tokens_not_before"] = stored.clone();
    // The emergency stop over such a time. Taking the time back needs the etag.
    let b = format!("{ACME}/b");
    e.edit("orgs/acme/providers/b", ahead).await;
    let blind = async |spec: &Value| e.call("PATCH", &b, Some(json!({"spec": spec}))).await;
    let mut stop = e.ok("GET", &b, None).await["spec"].take();
    assert_eq!(stop["tokens_not_before"], stored);
    stop["disabled"] = json!(true);
    let mut both = stop.clone();
    both["tokens_not_before"] = json!(ago(-180));
    refused(blind(&both).await);
    assert_eq!(e.ok("GET", &b, None).await["spec"]["disabled"], false);
    let (code, _, stopped) = e.disable(&b).await;
    assert_eq!((code, &stopped["spec"]), (200, &stop));
    for back in [json!(ago(0)), json!(null)] {
        both["tokens_not_before"] = back;
        let (code, text) = refusal(&blind(&both).await);
        assert_eq!(code, 400, "{text}");
        assert!(text.contains("metadata.etag"), "{text}");
    }

    e.edit(RECORD, ahead).await;
    let read = e.ok("GET", CORP, None).await;
    assert_eq!(read["spec"]["tokens_not_before"], stored);
    assert_eq!(e.set("max_token_age_seconds", json!(300)).await.0, 200);
    assert_eq!(e.set("disabled", json!(true)).await.0, 200);
    refused(e.set("tokens_not_before", json!(ago(1 - YEARS))).await);
    assert_eq!(e.set("tokens_not_before", json!(ago(0))).await.0, 200);
    e.edit(RECORD, ahead).await;
    assert_eq!(e.set("tokens_not_before", json!(null)).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// #557 N11: an enable is of the provider as it was read. One sent before a stop and delivered after
/// it is refused, also when the provider was disabled already at that stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_enable_does_not_undo_a_stop() {
    let e = Env::with_corp().await;
    let etag = async || e.ok("GET", CORP, None).await["metadata"]["etag"].take();
    let running = etag().await;
    assert_eq!(e.disable(CORP).await.0, 200);
    e.a_minute_later().await;
    let stopped = etag().await;
    assert_eq!(e.disable(CORP).await.0, 200);
    let before = e.stored().await;
    for late in [running, stopped] {
        let (code, _, v) = e.enable(&late).await;
        assert_eq!((code, &v["error"]["status"]), (409, &json!("ABORTED")));
    }
    let (code, text) = refusal(&e.enable(&json!(null)).await);
    assert_eq!(code, 400);
    assert!(text.starts_with("FAILED_PRECONDITION"), "{text}");
    assert!(text.contains("metadata.etag"), "{text}");
    assert_eq!(e.stored().await, before);
    let (code, _, v) = e.enable(&etag().await).await;
    assert_eq!((code, &v["spec"]["disabled"]), (200, &json!(false)), "{v}");
    e.store.shutdown().await.unwrap();
}

/// A stop changes `disabled` and nothing else, and is held back by nothing that is not its own
/// record: a neighbour that cannot be read, a time of the last change by another clock or that
/// cannot be read, changes made at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_is_never_held_back() {
    let e = Env::with_corp().await;
    e.edit(RECORD, |v| v["status"]["keys_time"] = json!(ago(-30)))
        .await;
    e.put("orgs/acme/providers/other", "damaged").await;
    e.put(LAST, "damaged").await;
    let mut want = e.ok("GET", CORP, None).await["spec"].take();
    want["disabled"] = json!(true);
    let stop = e.disable(CORP).await;
    assert_eq!((stop.0, &stop.2["spec"]), (200, &want), "{}", stop.2);
    assert_eq!(e.ok("GET", CORP, None).await["spec"], want);
    let known = json!({"acknowledge_lock_out": true});
    e.ok("POST", &format!("{CORP}:disable"), Some(known)).await;
    let etag = json!({"etag": "a"});
    let (code, ..) = e.call("POST", &format!("{CORP}:disable"), Some(etag)).await;
    assert_eq!(code, 400, "a stop names no version");
    e.store.shutdown().await.unwrap();
}

/// A change made between a stop's reading and its write does not refuse it, and is kept; an enable
/// in the same place is refused. Nor does somebody who changes the provider again while the request
/// is decided again: a new try takes both as they are then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_a_stop_does_not_refuse_it() {
    let e = Env::with_corp().await;
    let label = async |n: u32| {
        let body = json!({"labels": {"n": n.to_string()}});
        e.ok("PATCH", CORP, Some(body)).await
    };
    let organization = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let keys = torngat_apiserver::admin_keys::admin_keys_key().unwrap();
    // What a change of the provider writes. Not by a request: its check would wait for the read of
    // the keys that is held.
    let change = async |n: u32| {
        e.edit(RECORD, |v| {
            v["metadata"]["labels"] = json!({"n": n.to_string()})
        })
        .await;
        let state = e.store.get(&organization).await.unwrap().unwrap().value;
        let again = e.store.put(organization.clone(), state, Precondition::None);
        again.await.unwrap();
    };

    // Once, after its reading; then at each read of the keys, with which a new decision begins.
    let made = std::sync::atomic::AtomicU32::new(0);
    let changes = async {
        let (read, go) = e.store.pause_after_next_get(iam(RECORD));
        read.await.unwrap();
        let mut held = go;
        loop {
            change(1 + made.fetch_add(1, std::sync::atomic::Ordering::SeqCst)).await;
            let (decides, go) = e.store.pause_next_get(keys.clone());
            drop(std::mem::replace(&mut held, go));
            decides.await.unwrap();
        }
    };
    let (code, _, stopped) = tokio::select! {
        biased;
        () = changes => unreachable!("they do not end"),
        stop = e.disable(CORP) => stop,
    };
    assert_eq!(code, 200, "{stopped}");
    assert_eq!(stopped["spec"]["disabled"], json!(true));
    let made = made.load(std::sync::atomic::Ordering::SeqCst);
    assert!(made >= 2, "{made}");
    assert_eq!(stopped["metadata"]["labels"]["n"], json!(made.to_string()));
    assert_eq!(
        e.ok("GET", CORP, None).await["metadata"],
        stopped["metadata"]
    );

    e.a_minute_later().await;
    let etag = e.ok("GET", CORP, None).await["metadata"]["etag"].take();
    let (read, go) = e.store.pause_after_next_get(iam(RECORD));
    let (enable, ()) = tokio::join!(e.enable(&etag), async {
        read.await.unwrap();
        label(100).await;
        drop(go);
    });
    assert_eq!(enable.0, 409, "{}", enable.2);
    let now = e.ok("GET", CORP, None).await;
    assert_eq!(now["spec"]["disabled"], json!(true));
    assert_eq!(now["metadata"]["labels"]["n"], json!("100"));
    e.store.shutdown().await.unwrap();
}

/// #556: a stop of a provider that is disabled already writes that provider's record alone, so what was read
/// of the organization is not old by it. Its etag moves all the same (`a_late_enable_does_not_undo_a_stop`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_sent_again_leaves_the_organization_s_state_key() {
    let e = Env::with_corp().await;
    let state = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let state = async || e.store.get(&state).await.unwrap().unwrap().revision;
    let running = state().await;
    let (_, _, mut last) = e.disable(CORP).await;
    let stopped = state().await;
    assert!(stopped > running);
    for _ in 0..3 {
        let (code, _, again) = e.disable(CORP).await;
        assert_eq!((code, &again["spec"]), (200, &last["spec"]), "{again}");
        assert_eq!(again["status"], last["status"]);
        assert_ne!(again["metadata"]["etag"], last["metadata"]["etag"]);
        assert_eq!(state().await, stopped);
        last = again;
    }
    e.store.shutdown().await.unwrap();
}

/// #556: a provider that is enabled between the reading of such a stop and its write is stopped as any
/// other: the stop is decided again, and moves the organization's state key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enable_during_a_stop_sent_again_is_undone_by_it() {
    let e = Env::with_corp().await;
    assert_eq!(e.disable(CORP).await.0, 200);
    e.a_minute_later().await;
    let etag = e.ok("GET", CORP, None).await["metadata"]["etag"].take();
    let state = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let state = async || e.store.get(&state).await.unwrap().unwrap().revision;
    let (read, go) = e.store.pause_after_next_get(iam(RECORD));
    let (stop, enabled) = tokio::join!(e.disable(CORP), async {
        read.await.unwrap();
        let (code, _, v) = e.enable(&etag).await;
        assert_eq!((code, &v["spec"]["disabled"]), (200, &json!(false)), "{v}");
        let enabled = state().await;
        drop(go);
        enabled
    });
    assert_eq!(stop.0, 200, "{}", stop.2);
    let now = e.ok("GET", CORP, None).await;
    assert_eq!(now["spec"]["disabled"], true);
    assert_eq!(now["metadata"], stop.2["metadata"]);
    assert!(state().await > enabled);
    e.store.shutdown().await.unwrap();
}

/// A stop that meets another change at each of its tries is refused, and says that it can be sent
/// again: it is never answered as made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_loses_every_race_says_so() {
    let e = Env::with_corp().await;
    let changes = async {
        let (mut read, mut go) = e.store.pause_after_next_get(iam(RECORD));
        let mut n = 0;
        loop {
            read.await.unwrap();
            let body = json!({"labels": {"n": n.to_string()}});
            e.ok("PATCH", CORP, Some(body)).await;
            let next = e.store.pause_after_next_get(iam(RECORD));
            drop(std::mem::replace(&mut go, next.1));
            read = next.0;
            n += 1;
        }
    };
    let (code, _, told) = tokio::select! {
        biased;
        () = changes => unreachable!("they do not end"),
        stop = e.disable(CORP) => stop,
    };
    assert_eq!((code, &told["error"]["status"]), (409, &json!("ABORTED")));
    let now = e.ok("GET", CORP, None).await;
    assert_eq!(now["spec"]["disabled"], json!(false));
    e.store.shutdown().await.unwrap();
}

/// The body of a stop is bounded as every other (`MAX_BODY`): no more of a larger one is taken than
/// shows that it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_reads_no_more_than_a_body_may_have() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const PART: usize = 16 * 1024;
    let e = Env::with_corp().await;
    let taken = std::sync::Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    let parts = std::iter::repeat_n(vec![b' '; PART], 128).map(move |part| {
        count.fetch_add(PART, Ordering::SeqCst);
        Ok::<_, std::io::Error>(part)
    });
    let stop = Request::post(format!("{CORP}:disable"))
        .header("content-type", "application/json")
        .extension(testing::admin())
        .body(Body::from_stream(futures_util::stream::iter(parts)))
        .unwrap();
    let resp = e.app.clone().oneshot(stop).await.unwrap();
    assert_eq!(resp.status(), 400);
    let taken = taken.load(Ordering::SeqCst);
    let max = torngat_apiserver::MAX_BODY;
    assert!((max..=max + 2 * PART).contains(&taken), "{taken} bytes");
    let now = e.ok("GET", CORP, None).await;
    assert_eq!(now["spec"]["disabled"], json!(false));
    e.store.shutdown().await.unwrap();
}

/// A stop with an empty body is one: with a content type, with none, with another. An enable is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_needs_no_body() {
    let e = Env::with_corp().await;
    let post = async |action: &str, content_type: Option<&str>, body: &'static str| {
        let mut req = Request::post(format!("{CORP}:{action}")).extension(testing::admin());
        if let Some(content_type) = content_type {
            req = req.header("content-type", content_type);
        }
        let resp = e.app.clone().oneshot(req.body(Body::from(body)).unwrap());
        resp.await.unwrap().status().as_u16()
    };
    let disabled = async || e.ok("GET", CORP, None).await["spec"]["disabled"] == true;
    let form = Some("application/x-www-form-urlencoded");
    let as_json = Some("application/json");
    for content_type in [None, as_json, form] {
        assert!(!disabled().await);
        assert_eq!(post("disable", content_type, "").await, 200);
        assert!(disabled().await);
        assert_eq!(post("enable", content_type, "").await, 400);
        e.a_minute_later().await;
        assert_eq!(e.set("disabled", json!(false)).await.0, 200);
    }
    // One that says something is read as any other.
    for (content_type, body) in [(None, "{}"), (form, "{}"), (as_json, "["), (as_json, " ")] {
        assert_eq!(post("disable", content_type, body).await, 400, "{body}");
    }
    assert!(!disabled().await);
    e.store.shutdown().await.unwrap();
}

/// A change of the spec never changes `disabled`, either way, with the etag or without; one that
/// leaves it as it is, is made. No other custom method is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_spec_does_not_change_disabled() {
    let e = Env::with_corp().await;
    for now in [false, true] {
        let read = e.ok("GET", CORP, None).await;
        assert_eq!(read["spec"]["disabled"], now);
        let before = e.stored().await;
        let mut spec = read["spec"].clone();
        spec["disabled"] = json!(!now);
        let etag = &read["metadata"]["etag"];
        let one = json!({"disabled": !now});
        for body in [
            json!({"spec": spec, "etag": etag}),
            json!({"spec": spec}),
            json!({"spec": one, "etag": etag}),
            json!({"spec": one}),
        ] {
            let (code, text) = refusal(&e.call("PATCH", CORP, Some(body.clone())).await);
            assert_eq!(code, 400, "{text}");
            // Without the etag, it is refused for that first.
            let why = match body.get("etag") {
                Some(_) => ":disable or ",
                None => "metadata.etag",
            };
            assert!(text.contains(why), "{text}");
        }
        assert_eq!(e.stored().await, before);
        assert_eq!(
            e.set("max_token_age_seconds", json!(600 + i32::from(now)))
                .await
                .0,
            200
        );
        e.disable(CORP).await;
    }
    for path in [
        CORP.to_owned(),
        format!("{CORP}:stop"),
        format!("{ACME}/none:disable"),
    ] {
        assert_eq!(
            e.call("POST", &path, Some(json!({}))).await.0,
            404,
            "{path}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// Each create, change, disable, enable and delete of a provider moves the organization's state key,
/// what it says unchanged: a write on the condition that it is as read before one of them is refused
/// after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_write_of_a_provider_moves_the_organization_s_state_key() {
    let e = Env::new().await;
    let state = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let new = format!("{ACME}?identity_provider_id=corp");
    for step in ["create", "change", "disable", "enable", "disable", "delete"] {
        let read = e.store.get(&state).await.unwrap().unwrap();
        let done = match step {
            "create" => {
                let body = json!({"spec": spec("https://idp.example")});
                e.call("POST", &new, Some(body)).await
            }
            "change" => e.set("max_token_age_seconds", json!(600)).await,
            "disable" => e.set("disabled", json!(true)).await,
            "enable" => e.set("disabled", json!(false)).await,
            _ => e.call("DELETE", CORP, None).await,
        };
        assert_eq!(done.0, 200, "{step}: {}", done.2);
        // Any write on this condition: the state key's own, as it was.
        let as_read = Precondition::Revision(read.revision);
        let refused = e.store.put(state.clone(), read.value.clone(), as_read);
        let refused = refused.await;
        let failed = matches!(refused, Err(StoreError::PreconditionFailed { .. }));
        assert!(failed, "{step}: {refused:?}");
        let now = e.store.get(&state).await.unwrap().unwrap();
        assert_eq!(now.value, read.value, "{step}");
        e.a_minute_later().await;
    }
    e.store.shutdown().await.unwrap();
}

/// The emergency stop needs no etag and keeps the rest, a sign-out later than now too. What takes a
/// stop or a sign-out back needs the etag, also as the one field sent. The platform's provider is
/// under the same rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_of_one_field_keeps_the_stop_and_the_sign_out() {
    let e = Env::with_corp().await;
    let (code, _, made) = e.try_create_ops("ops", "https://idp.example").await;
    assert_eq!(code, 200, "{made}");
    for (uri, record) in [(CORP, RECORD), (OPS, OPS_RECORD)] {
        keeps_the_stop_and_the_sign_out(&e, uri, record).await;
    }
    e.store.shutdown().await.unwrap();
}

async fn keeps_the_stop_and_the_sign_out(e: &Env, provider: &str, record: &str) {
    let enable = format!("{provider}:enable");
    let later = json!("2099-01-01T00:00:00Z");
    e.edit(record, |v| v["spec"]["tokens_not_before"] = later.clone())
        .await;
    let before = e.ok("GET", provider, None).await["spec"].take();
    let (code, _, stopped) = e.disable(provider).await;
    assert_eq!(code, 200, "{stopped}");
    let mut want = before;
    want["disabled"] = json!(true);
    assert_eq!(stopped["spec"], want);
    e.a_minute_later().await;
    e.a_minute_later_for_ops().await;
    let stored = e.stored().await;
    // The method, the path, the body but for its etag, and what it changes.
    let one_field = json!({"spec": {"tokens_not_before": null}});
    let takes_back = [
        ("POST", &enable[..], json!({}), ("disabled", json!(false))),
        (
            "PATCH",
            provider,
            one_field,
            ("tokens_not_before", Value::Null),
        ),
    ];
    for (method, uri, body, _) in &takes_back {
        let (code, text) = refusal(&e.call(method, uri, Some(body.clone())).await);
        assert_eq!(code, 400, "{text}");
        assert!(text.starts_with("FAILED_PRECONDITION"), "{text}");
        assert!(text.contains("metadata.etag"), "{text}");
    }
    assert_eq!(e.stored().await, stored);
    for (method, uri, mut body, (field, value)) in takes_back {
        body["etag"] = e.ok("GET", provider, None).await["metadata"]["etag"].take();
        let changed = e.ok(method, uri, Some(body)).await;
        want[field] = value;
        assert_eq!(changed["spec"], want);
    }
}

/// A change without an etag that another one comes before is made on what is stored then, or
/// refused: a sign-out moved further meanwhile is not taken back, and a stop keeps it. The platform's
/// provider is under the same rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_is_judged_on_the_provider_as_it_is_written() {
    let e = Env::with_corp().await;
    let (code, _, made) = e.try_create_ops("ops", "https://idp.example").await;
    assert_eq!(code, 200, "{made}");
    for (uri, record) in [(CORP, RECORD), (OPS, OPS_RECORD)] {
        is_judged_as_it_is_written(&e, uri, record).await;
    }
    e.store.shutdown().await.unwrap();
}

async fn is_judged_as_it_is_written(e: &Env, provider: &str, record: &str) {
    let time = |h: u32| json!(format!("2026-12-22T{h:02}:00:00Z"));
    let stop = format!("{provider}:disable");
    let spec = |spec: Value| json!({ "spec": spec });
    for (disabled, method, uri, sent, code) in [
        (
            true,
            "PATCH",
            provider,
            spec(json!({"tokens_not_before": time(10)})),
            400,
        ),
        (
            true,
            "PATCH",
            provider,
            spec(json!({"max_token_age_seconds": 600})),
            400,
        ),
        (true, "PATCH", provider, json!({"labels": {"a": "b"}}), 200),
        (false, "POST", &stop, json!({}), 200),
    ] {
        e.edit(record, |v| {
            v["spec"]["disabled"] = json!(disabled);
            v["spec"]["tokens_not_before"] = time(9);
        })
        .await;
        let (read, go) = e.store.pause_after_next_get(iam(record));
        let change = e.call(method, uri, Some(sent.clone()));
        let (answer, ()) = tokio::join!(change, async {
            let bound = std::time::Duration::from_secs(20);
            let read = tokio::time::timeout(bound, read).await;
            read.expect("nothing was read").unwrap();
            e.edit(record, |v| v["spec"]["tokens_not_before"] = time(12))
                .await;
            go.send(()).unwrap();
        });
        assert_eq!(answer.0, code, "{sent}: {}", answer.2);
        let now = e.ok("GET", provider, None).await["spec"].take();
        assert_eq!(now["tokens_not_before"], time(12), "{sent}");
        assert_eq!(now["disabled"], json!(true), "{sent}");
        e.a_minute_later().await;
        e.a_minute_later_for_ops().await;
    }
}

/// The providers a page at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn providers_are_listed_in_pages() {
    let e = Env::with_corp().await;
    e.create("acme", "second", spec("https://b.example")).await;
    let page = async |rest: &str| {
        e.ok("GET", &format!("{ACME}?page_size=1{rest}"), None)
            .await
    };
    let first = page("").await;
    assert_eq!(first["items"][0]["metadata"]["name"], "corp");
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let token = first["next_page_token"].as_str().unwrap();
    let second = page(&format!("&page_token={token}")).await;
    assert_eq!(second["items"][0]["metadata"]["name"], "second");
    let token = second["next_page_token"].as_str().unwrap();
    let last = page(&format!("&page_token={token}")).await;
    assert_eq!(last, json!({"items": []}));
    e.store.shutdown().await.unwrap();
}

/// The platform's providers, and where the store keeps `ops`, the time of the last one recorded or
/// deleted, and the platform's state key.
const OPERATORS: &str = "/v1/platform/identityProviders";
const OPS: &str = "/v1/platform/identityProviders/ops";
const OPS_RECORD: &str = "platform/providers/ops";
const OPS_LAST: &str = "platform/providerchange";
const STATE: &str = "platform/state";

impl Env {
    async fn try_create_ops(&self, name: &str, issuer: &str) -> (u16, String, Value) {
        let uri = format!("{OPERATORS}?identity_provider_id={name}");
        let body = json!({"spec": spec(issuer)});
        self.call("POST", &uri, Some(body)).await
    }

    /// The times that hold back a change of the platform's providers, a minute earlier.
    async fn a_minute_later_for_ops(&self) {
        self.edit(OPS_LAST, |v| v["time"] = json!(ago(60))).await;
        let time = |v: &mut Value| v["status"]["keys_time"] = json!(ago(60));
        self.edit(OPS_RECORD, time).await;
    }

    /// The platform's state key: its revision and its value.
    async fn state(&self) -> Option<(u64, String)> {
        let v = self.store.get(&iam(STATE)).await.unwrap()?;
        Some((v.revision, String::from_utf8(v.value).unwrap()))
    }
}

/// #557: the platform's providers follow an organization's rules, among themselves alone: at most 4
/// of 4 issuers, a name used once, one recorded or deleted a minute. Those of an organization are
/// others, of the same name and issuer too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_s_providers_follow_the_same_rules_apart() {
    let e = Env::with_corp().await;
    let (s, _, made) = e.try_create_ops("corp", "https://idp.example").await;
    assert_eq!(s, 200, "{made}");
    assert_eq!(made["metadata"]["scope"], json!({"kind": "platform"}));
    let corp = format!("{OPERATORS}/corp");
    assert_eq!(e.ok("GET", &corp, None).await, made);
    let listed = e.ok("GET", OPERATORS, None).await;
    assert_eq!(listed, json!({"items": [made]}));
    assert_ne!(e.ok("GET", CORP, None).await, made);

    // The organization does not wait for the platform, nor the platform for it.
    e.create("acme", "b", spec("https://b.example")).await;
    assert_waits(&e.try_create_ops("p2", "https://a.example/2").await, 60);
    for i in 2..=4 {
        e.a_minute_later_for_ops().await;
        let issuer = format!("https://a.example/{i}");
        let (s, _, v) = e.try_create_ops(&format!("p{i}"), &issuer).await;
        assert_eq!(s, 200, "{v}");
    }
    let same = refusal(&e.try_create_ops("q", "https://idp.example").await);
    let why = "ALREADY_EXISTS: platform/identityProviders/corp has this issuer already";
    assert_eq!(same, (409, why.into()));
    let full = refusal(&e.try_create_ops("p5", "https://a.example/5").await);
    let why = "FAILED_PRECONDITION: the platform has at most 4 identity providers";
    assert_eq!(full, (400, why.into()));

    e.a_minute_later_for_ops().await;
    let (code, text) = refusal(&e.call("DELETE", &corp, None).await);
    assert_eq!(code, 400);
    assert!(text.contains("is not disabled"), "{text}");
    assert_eq!(e.disable(&corp).await.0, 200);
    assert_eq!(e.ok("DELETE", &corp, None).await, json!({}));
    e.a_minute_later_for_ops().await;
    let again = refusal(&e.try_create_ops("corp", "https://new.example").await);
    let why = "ALREADY_EXISTS: platform/identityProviders/corp was deleted: its name cannot be \
               used again";
    assert_eq!(again, (409, why.into()));
    // The organization's is as it was.
    let corp = e.ok("GET", CORP, None).await;
    assert_eq!(corp["spec"]["disabled"], json!(false));
    let keys: Vec<String> = e.stored().await.into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        keys,
        [
            "iam/gone/platform/providers/corp",
            "iam/orgs/acme/providerchange",
            "iam/orgs/acme/providers/b",
            "iam/orgs/acme/providers/corp",
            "iam/platform/providerchange",
            "iam/platform/providers/p2",
            "iam/platform/providers/p3",
            "iam/platform/providers/p4",
            "iam/platform/state",
        ]
    );
    e.store.shutdown().await.unwrap();
}

/// #557: every write of a platform provider puts the platform's state key, which the first one makes
/// (a cluster made before has none, and nothing else to do); what is refused, or read, does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_write_of_a_platform_provider_moves_the_platform_s_state() {
    let e = Env::with_corp().await;
    assert_eq!(e.state().await, None, "an organization's moves its own");
    let etag = async || e.ok("GET", OPS, None).await["metadata"]["etag"].take();
    let quoted = |etag: &Value| etag.as_str().unwrap().replace('"', "%22");
    let mut at = 0;
    for write in [
        "create", "labels", "spec", "disable", "enable", "disable", "delete",
    ] {
        let read = match write {
            "create" => json!(null),
            _ => etag().await,
        };
        let (method, uri, body) = match write {
            "create" => {
                let body = json!({"spec": spec("https://idp.example")});
                let uri = format!("{OPERATORS}?identity_provider_id=ops");
                ("POST", uri, Some(body))
            }
            "labels" => ("PATCH", OPS.into(), Some(json!({"labels": {"a": "b"}}))),
            "spec" => {
                let mut spec = e.ok("GET", OPS, None).await["spec"].take();
                spec["max_token_age_seconds"] = json!(600);
                let body = json!({"spec": spec, "etag": read});
                ("PATCH", OPS.into(), Some(body))
            }
            "delete" => ("DELETE", format!("{OPS}?etag={}", quoted(&read)), None),
            action => {
                let body = (action == "enable").then(|| json!({"etag": read}));
                ("POST", format!("{OPS}:{action}"), body)
            }
        };
        let before = e.state().await;
        assert_eq!(before.as_ref().map_or(0, |(r, _)| *r), at);
        let (code, _, v) = e.call(method, &uri, body).await;
        assert_eq!(code, 200, "{write}: {v}");
        let (now, value) = e.state().await.unwrap();
        assert!(now > at, "{write}");
        assert_eq!(value, r#"{"v":1}"#, "{write}");
        at = now;
        let again = refusal(&e.try_create_ops("ops", "https://idp.example").await);
        assert_eq!(again.0, 409, "{write}: {}", again.1);
        e.ok("GET", OPERATORS, None).await;
        assert_eq!(e.state().await.unwrap().0, now, "{write}: refused");
        e.a_minute_later_for_ops().await;
    }
    e.store.shutdown().await.unwrap();
}

/// A create of `ops` during which the platform's state becomes `state`, between its reading and the
/// write.
async fn create_ops_while(e: &Env, state: &str) -> (u16, String, Value) {
    let (read, go) = e.store.pause_after_next_get(iam(STATE));
    let changed = async {
        read.await.unwrap();
        e.put(STATE, state).await;
        drop(go);
    };
    let create = e.try_create_ops("ops", "https://idp.example");
    let both = async { tokio::join!(create, changed).0 };
    // One refused before it reads the state would never let the other end.
    let most = std::time::Duration::from_secs(20);
    let ended = tokio::time::timeout(most, both).await;
    ended.expect("the create reads the state")
}

/// A write that meets another one of the platform's state is tried again on the state as it is then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_that_meets_another_of_the_platform_s_state_is_tried_again() {
    let e = Env::new().await;
    let (code, _, v) = create_ops_while(&e, r#"{"v":1}"#).await;
    assert_eq!(code, 200, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A state that becomes unreadable between the reading and the write, where there was none and where
/// there was one, refuses the write: neither the record nor the state is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_is_on_the_platform_s_state_as_it_was_read() {
    for before in [None, Some(r#"{"v":1}"#)] {
        let e = Env::new().await;
        if let Some(state) = before {
            e.put(STATE, state).await;
        }
        let (code, _, v) = create_ops_while(&e, r#"{"v":2}"#).await;
        assert_eq!(code, 503, "{before:?}: {v}");
        let stored: Vec<String> = e.stored().await.into_iter().map(|(k, _)| k).collect();
        assert_eq!(stored, ["iam/platform/state"], "{before:?}");
        assert_eq!(e.state().await.unwrap().1, r#"{"v":2}"#, "{before:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// While the platform's state cannot be read, a provider can be stopped, more than once, and no
/// other change of the providers is made; the state stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_that_cannot_be_read_holds_back_all_but_a_stop() {
    for state in [r#"{"v":2}"#, r#""damaged""#] {
        let e = Env::new().await;
        let (code, _, v) = e.try_create_ops("ops", "https://idp.example").await;
        assert_eq!(code, 200, "{v}");
        e.a_minute_later_for_ops().await;
        e.put(STATE, state).await;
        let kept = e.state().await;
        for _ in 0..2 {
            let (code, _, v) = e.disable(OPS).await;
            assert_eq!((code, &v["spec"]["disabled"]), (200, &json!(true)), "{v}");
        }
        e.a_minute_later_for_ops().await;
        let stored = e.stored().await;
        let etag = e.ok("GET", OPS, None).await["metadata"]["etag"].take();
        let create = json!({"spec": spec("https://b.example")});
        for (method, uri, body) in [
            (
                "POST",
                format!("{OPERATORS}?identity_provider_id=b"),
                Some(create),
            ),
            ("PATCH", OPS.into(), Some(json!({"labels": {"a": "b"}}))),
            ("POST", format!("{OPS}:enable"), Some(json!({"etag": etag}))),
            ("DELETE", OPS.into(), None),
        ] {
            let (code, _, v) = e.call(method, &uri, body).await;
            assert_eq!(code, 503, "{method} {uri}: {v}");
        }
        assert_eq!(e.stored().await, stored, "{state}");
        assert_eq!(e.state().await, kept, "{state}");
        e.store.shutdown().await.unwrap();
    }
}

/// #557: the customers' API knows no path of the platform's providers, also while there is one: each
/// request on them is answered as one on a path that does not exist, and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_provider_is_an_unknown_path_for_customers() {
    let mut e = Env::new().await;
    let (s, _, v) = e.try_create_ops("ops", "https://idp.example").await;
    assert_eq!(s, 200, "{v}");
    let before = e.stored().await;
    let dir = TempDir::new().unwrap();
    let side = torngat_apiserver::routes::Side::Tenant;
    e.app = testing::router_of(side, testing::state(&e.store, dir.path()));
    let unknown = e.call("GET", "/v1/platform/nothing", None).await;
    assert_eq!(unknown.0, 404);
    let body = || Some(json!({"spec": spec("https://b.example")}));
    for (method, uri, body) in [
        ("GET", OPERATORS.to_owned(), None),
        (
            "POST",
            format!("{OPERATORS}?identity_provider_id=b"),
            body(),
        ),
        ("GET", OPS.into(), None),
        ("PATCH", OPS.into(), body()),
        ("DELETE", OPS.into(), None),
        ("POST", format!("{OPS}:disable"), None),
        ("POST", format!("{OPS}:enable"), Some(json!({"etag": "a"}))),
    ] {
        assert_eq!(e.call(method, &uri, body).await, unknown, "{method} {uri}");
    }
    // Nor by a name that would lead there.
    let (code, ..) = e
        .call("GET", "/v1/orgs/platform/identityProviders", None)
        .await;
    assert_eq!(code, 404);
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

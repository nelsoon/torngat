//! The client secret of an organization's identity provider (#558): through the customers' API, on the
//! handle that the controller program gives it, against a real single-node store and a provider that
//! runs in the test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::Request;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{ClientKey, Listener, testing};
use torngat_controller::Controller;
use torngat_keys::PlatformKey;
use torngat_oidc::ProviderKeys;
use torngat_oidc::testing::{Answer, DISCOVERY, Double, ISSUER, KEYS};
use torngat_pki::admin::AdminFingerprint;
use torngat_seam::{OpError, Proof, ProviderAt, Seam};
use torngat_store::{Condition, Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

const CORP: &str = "/v1/orgs/acme/identityProviders/corp";
const RECORD: &str = "orgs/acme/providers/corp";
const SECRET: &str = "Zq7~pX2.wL9_vT4-kJ8+mR3/bN6=";

/// The key of the service account of `acme` that has the role `admin` there, whose requests these are.
const APP: AdminFingerprint = AdminFingerprint([1; 32]);

struct Env {
    customers: axum::Router,
    /// The customers' routes for the administrator's key, asked where `by_key`: a test's alone.
    keyed: axum::Router,
    by_key: bool,
    operators: axum::Router,
    /// The customers' program's handle.
    seam: Seam,
    store: Store,
    idp: Double,
    _dir: TempDir,
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn iam(path: &str) -> Key {
    Key::new("iam", path.split('/')).unwrap()
}

fn document(more: Value) -> Answer {
    let mut document = json!({
        "issuer": ISSUER, "jwks_uri": format!("https://keys.test{KEYS}"),
        "id_token_signing_alg_values_supported": ["ES256"],
    });
    for (name, value) in more.as_object().unwrap() {
        document[name] = value.clone();
    }
    Answer::ok(document.to_string())
}

fn certificate() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::default().self_signed(&key);
    certificate.unwrap().pem()
}

/// The handle that the controller itself makes, with a platform key of its own: what it does not give is
/// missing in every test here.
fn controller_s(store: &Store) -> Seam {
    let key = Arc::new(PlatformKey::generate().unwrap());
    Controller::new(store.clone(), key).seam.clone()
}

async fn send(
    app: &axum::Router,
    key: ClientKey,
    method: &str,
    uri: &str,
    body: Value,
) -> (u16, String) {
    let body = match body {
        Value::Null => Body::empty(),
        body => Body::from(body.to_string()),
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .extension(key)
        .extension(Listener::Network)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let answer = app.clone().oneshot(req).await.unwrap();
    let status = answer.status().as_u16();
    let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Makes the account of [`APP`] in `acme` with the administrator's key, which `app` takes, a test's.
async fn has_an_admin(app: &axum::Router) {
    let owner = json!({"kind": "organization", "org": "acme"});
    let principal = json!({"kind": "service_account", "owner": owner, "account": "app"});
    for (uri, body) in [
        ("serviceAccounts?service_account_id=app", json!({})),
        (
            "serviceAccounts/app/keys",
            json!({"name": "ci", "fingerprint": APP.to_string()}),
        ),
        (
            "roleBindings",
            json!({"spec": {"role": "admin", "principal": principal}}),
        ),
    ] {
        let uri = format!("/v1/orgs/acme/{uri}");
        let (status, text) = send(app, testing::admin(), "POST", &uri, body).await;
        assert_eq!(status, 200, "{uri}: {text}");
    }
}

impl Env {
    /// With the provider `corp` of `acme`, which takes a client's secret in the form of a request.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        testing::write_project(&store, "other", "web").await;
        testing::open_super_admin(&store, "acme").await;
        let idp = Double::start().await;
        let takes = json!({
            "token_endpoint": "https://idp.test/token",
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        });
        idp.answer(DISCOVERY, Some(document(takes)));
        let mut state = testing::state(&store, dir.path());
        state.seam = controller_s(&store);
        let operators = testing::router_of(Side::Platform, state.clone());
        state.seam = state.seam.for_customers();
        let seam = state.seam.clone();
        let keyed = testing::router_of(Side::Tenant, state.clone());
        has_an_admin(&keyed).await;
        let keys = ProviderKeys::for_tests(idp.names());
        let e = Self {
            customers: torngat_apiserver::customers_router(state, keys),
            keyed,
            by_key: false,
            operators,
            seam,
            store,
            idp,
            _dir: dir,
        };
        let spec = json!({"issuer": ISSUER, "audiences": ["cli", "web", "web2"],
            "web_client_id": "web", "ca": e.idp.ca()});
        let uri = "/v1/orgs/acme/identityProviders?identity_provider_id=corp";
        e.ok("POST", uri, json!({"spec": spec})).await;
        e.a_minute_later().await;
        e
    }

    async fn call(&self, method: &str, uri: &str, body: Value) -> (u16, String) {
        let operators_s = uri.starts_with("/v1/platform");
        let (app, key) = if operators_s {
            (&self.operators, testing::admin())
        } else if self.by_key {
            (&self.keyed, testing::admin())
        } else {
            (&self.customers, testing::proved(Some(APP)))
        };
        send(app, key, method, uri, body).await
    }

    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, text) = self.call(method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {text}");
        serde_json::from_str(&text).unwrap()
    }

    /// The text of the refusal, which has the status `want`.
    async fn refused(&self, method: &str, uri: &str, body: Value, want: u16) -> String {
        let (status, text) = self.call(method, uri, body).await;
        assert_eq!(status, want, "{method} {uri}: {text}");
        text
    }

    async fn set(&self, secret: &str) -> (u16, String) {
        let uri = format!("{CORP}:setWebClientSecret");
        self.call("POST", &uri, json!({"client_secret": secret}))
            .await
    }

    async fn give(&self, secret: &str) -> Value {
        let (status, text) = self.set(secret).await;
        assert_eq!(status, 200, "{text}");
        serde_json::from_str(&text).unwrap()
    }

    async fn remove(&self) -> (u16, String) {
        let uri = format!("{CORP}:removeWebClientSecret");
        self.call("POST", &uri, Value::Null).await
    }

    /// What `corp` says of its secret.
    async fn says(&self) -> Value {
        let read = self.ok("GET", CORP, Value::Null).await;
        read["status"]["web_client_secret"].clone()
    }

    /// Changes one field of `corp`'s spec, a minute after whatever changed it before.
    async fn change(&self, field: &str, value: Value) -> Value {
        self.a_minute_later().await;
        let etag = self.ok("GET", CORP, Value::Null).await["metadata"]["etag"].clone();
        let mut spec = json!({});
        spec[field] = value;
        let body = json!({"spec": spec, "etag": etag});
        self.ok("PATCH", CORP, body).await
    }

    async fn a_minute_later(&self) {
        let last = iam("orgs/acme/providerchange");
        self.store.delete(last, Precondition::None).await.unwrap();
        self.forge("/status/keys_time", json!("2026-12-01T00:00:00Z"))
            .await;
    }

    async fn at(&self) -> ProviderAt {
        ProviderAt {
            organization: n("acme"),
            provider: n("corp"),
            revision: self
                .store
                .get(&iam(RECORD))
                .await
                .unwrap()
                .unwrap()
                .revision,
        }
    }

    /// The secret as a sign-in gets it.
    async fn open(&self) -> Result<String, OpError> {
        let opened = self.seam.open_provider_secret(self.at().await).await;
        opened.map(|secret| secret.expose().to_owned())
    }

    /// The records of secrets there are.
    async fn records(&self) -> Vec<(Key, Vec<u8>)> {
        let all = Prefix::new("iam", ["orgs", "acme", "providersecrets"]).unwrap();
        let found = self.store.list(&all, None, 100).await.unwrap();
        found
            .into_iter()
            .map(|(k, v)| (k, v.value.to_vec()))
            .collect()
    }

    /// Writes `corp`'s record with `value` at `pointer`, as no request does.
    async fn forge(&self, pointer: &str, value: Value) {
        let stored = self.store.get(&iam(RECORD)).await.unwrap().unwrap();
        let mut record: Value = serde_json::from_slice(&stored.value).unwrap();
        *record.pointer_mut(pointer).unwrap() = value;
        self.put(iam(RECORD), record.to_string().into_bytes()).await;
    }

    async fn put(&self, key: Key, value: Vec<u8>) {
        self.store
            .put(key, value, Precondition::None)
            .await
            .unwrap();
    }
}

fn is_refused(opened: &Result<String, OpError>) -> bool {
    matches!(opened, Err(OpError::Refused(_)))
}

/// The controller's own handle, as the customers' program has it, sets a secret and opens it.
#[tokio::test]
async fn the_controller_gives_the_customers_both_operations() {
    let e = Env::new().await;
    let seam = controller_s(&e.store).for_customers();
    let text = torngat_keys::Text::new(zeroize::Zeroizing::new(SECRET.into())).unwrap();
    let (at, text) = (e.at().await, Arc::new(text));
    let sealed = seam.seal_provider_secret(&at, &text, "a", Proof::new(vec![]));
    sealed.await.unwrap();
    let opened = seam.open_provider_secret(at).await.unwrap();
    assert_eq!(opened.expose(), SECRET);
    e.store.shutdown().await.unwrap();
}

/// A secret sealed under another platform key is refused with that reason, and not as a damaged one;
/// given again, it opens.
#[tokio::test]
async fn a_secret_of_another_platform_key_is_refused_with_its_reason() {
    let e = Env::new().await;
    e.give(SECRET).await;
    let another = controller_s(&e.store).for_customers();
    let opened = another.open_provider_secret(e.at().await).await;
    let Err(OpError::Internal(why)) = opened else {
        panic!("{opened:?}");
    };
    assert!(why.contains("needs another platform key"), "{why}");
    // The API holds no platform key, and cannot tell.
    assert_eq!(e.says().await, "set");
    let (_, record) = e.records().await.remove(0);
    let mut record: Value = serde_json::from_slice(&record).unwrap();
    record["platform_key"] = json!("another");
    let (at, _) = e.records().await.remove(0);
    e.put(at, record.to_string().into_bytes()).await;
    assert!(matches!(e.open().await, Err(OpError::Internal(_))));
    e.give("again").await;
    assert_eq!(e.open().await.unwrap(), "again");
    e.store.shutdown().await.unwrap();
}

/// A stop that was made is answered as made, also when what there is of the secret cannot be read
/// afterwards: an error would say that the provider still signs people in.
#[tokio::test]
async fn a_stop_is_answered_when_the_secret_cannot_be_read_after_it() {
    let e = Env::new().await;
    e.give(SECRET).await;
    let (secret, _) = e.records().await.remove(0);
    let before = e.at().await.revision;
    let (reached, release) = e.store.pause_next_get(secret);
    let uri = format!("{CORP}:disable");
    let stop = e.ok("POST", &uri, json!({}));
    let store_stops = async {
        reached.await.unwrap();
        // The write is there by now.
        assert!(e.at().await.revision > before);
        e.store.shutdown().await.unwrap();
        release.send(()).unwrap();
    };
    let (stopped, ()) = tokio::join!(stop, store_stops);
    assert_eq!(stopped["spec"]["disabled"], true);
    let status = stopped["status"].as_object().unwrap();
    assert!(!status.contains_key("web_client_secret"), "{stopped}");
    assert!(
        !status.contains_key("web_client_secret_set_time"),
        "{stopped}"
    );
}

/// With an etag, a secret is taken only for the provider as it was read with it: nobody changed
/// meanwhile where it is sent.
#[tokio::test]
async fn a_secret_with_an_etag_is_only_for_the_provider_that_was_read() {
    let e = Env::new().await;
    let set = format!("{CORP}:setWebClientSecret");
    let etag = e.ok("GET", CORP, Value::Null).await["metadata"]["etag"].clone();
    e.change("ca", json!(certificate())).await;
    let body = |etag: &Value| json!({"client_secret": SECRET, "etag": etag});
    let text = e.refused("POST", &set, body(&etag), 409).await;
    assert!(text.contains("etag mismatch"), "{text}");
    e.refused("POST", &set, body(&Value::Null), 400).await;
    assert_eq!(e.records().await, []);
    e.change("ca", json!(e.idp.ca())).await;
    let etag = e.ok("GET", CORP, Value::Null).await["metadata"]["etag"].clone();
    e.ok("POST", &set, body(&etag)).await;
    assert_eq!(e.open().await.unwrap(), SECRET);
    e.store.shutdown().await.unwrap();
}

/// A secret is given, replaced and taken away, and `status` says so; a sign-in gets the last one, to
/// the byte. Taken away twice is no error.
#[tokio::test]
async fn a_web_client_s_secret_is_set_replaced_and_removed() {
    let e = Env::new().await;
    assert_eq!(e.says().await, Value::Null);
    assert!(matches!(e.open().await, Err(OpError::NotFound(_))));
    let given = e.give(SECRET).await;
    assert_eq!(given["status"]["web_client_secret"], "set");
    let time = &given["status"]["web_client_secret_set_time"];
    assert!(time.as_str().unwrap().starts_with("20"), "{time}");
    assert_eq!(e.ok("GET", CORP, Value::Null).await, given);
    let listed = e.ok("GET", "/v1/orgs/acme/identityProviders", Value::Null);
    assert_eq!(listed.await["items"], json!([given]));
    assert_eq!(e.open().await.unwrap(), SECRET);
    // Every character that a secret may have (RFC 6749, A.2), and as many as it may have.
    let each: String = (b' '..=b'~').map(char::from).collect();
    let longest = format!("{}{}", each.repeat(2), &each[..65]);
    assert_eq!(longest.len(), 255);
    e.give(&longest).await;
    assert_eq!(e.open().await.unwrap(), longest);
    assert_eq!(e.records().await.len(), 1);
    // What does not change the client or the authority leaves it.
    let changed = e.change("max_token_age_seconds", json!(600)).await;
    assert_eq!(changed["status"]["web_client_secret"], "set");
    assert_eq!(e.open().await.unwrap(), longest);
    for _ in 0..2 {
        let (status, text) = e.remove().await;
        assert_eq!(status, 200, "{text}");
        assert!(!text.contains("\"set\""), "{text}");
        assert_eq!((e.says().await, e.records().await), (Value::Null, vec![]));
    }
    assert!(matches!(e.open().await, Err(OpError::NotFound(_))));
    e.store.shutdown().await.unwrap();
}

/// A secret goes to nobody else than whom it was given for: after a change of `ca` or of the client,
/// each alone, it is not opened, and `status` says to give it again. Changed back, it is as it was.
#[tokio::test]
async fn a_changed_ca_or_web_client_makes_the_secret_unusable() {
    let e = Env::new().await;
    let ca = json!(e.idp.ca());
    let fields = [
        ("ca", json!(certificate()), ca.clone()),
        ("ca", Value::Null, ca),
        ("web_client_id", json!("web2"), json!("web")),
        ("web_client_id", Value::Null, json!("web")),
    ];
    e.give(SECRET).await;
    for (field, other, back) in fields {
        let changed = e.change(field, other).await;
        assert_eq!(changed["status"]["web_client_secret"], "unusable");
        assert!(changed["status"]["web_client_secret_set_time"].is_string());
        assert_eq!(e.says().await, "unusable");
        let opened = e.open().await;
        assert!(is_refused(&opened), "{field}: {opened:?}");
        let again = e.change(field, back).await;
        assert_eq!(again["status"]["web_client_secret"], "set", "{field}");
        assert_eq!(e.open().await.unwrap(), SECRET);
    }
    // Given again for the new client.
    e.change("web_client_id", json!("web2")).await;
    e.give("another").await;
    assert_eq!(e.says().await, "set");
    assert_eq!(e.open().await.unwrap(), "another");
    e.store.shutdown().await.unwrap();
}

/// The binding is of the sealed secret and not only of what its record says: neither a record of the
/// provider with another issuer, client, authority or uid, nor a sealed secret put beside another
/// provider, gives one, whatever the secret's record says it is for.
#[tokio::test]
async fn a_provider_s_update_never_sends_its_secret_elsewhere() {
    let e = Env::new().await;
    e.give(SECRET).await;
    let (_, sealed) = e.records().await.remove(0);
    let stored = e.store.get(&iam(RECORD)).await.unwrap().unwrap().value;
    let uid = Uuid::now_v7();
    for (pointer, value) in [
        ("/spec/issuer", json!("https://evil.example")),
        ("/spec/web_client_id", json!("web2")),
        ("/spec/ca", json!(certificate())),
        ("/metadata/uid", json!(uid)),
    ] {
        e.forge(pointer, value).await;
        let record: Value = serde_json::from_slice(&stored).unwrap();
        let mut said: Value = serde_json::from_slice(&sealed).unwrap();
        let now = e.store.get(&iam(RECORD)).await.unwrap().unwrap().value;
        let now: Value = serde_json::from_slice(&now).unwrap();
        assert_ne!(now, record);
        let spec = serde_json::from_value(now["spec"].clone()).unwrap();
        let binding = torngat_seam::provider_secret::binding(&spec).unwrap();
        said["binding"] = json!(binding.as_str());
        let of = serde_json::from_value(now["metadata"]["uid"].clone()).unwrap();
        let place = torngat_seam::provider_secret::key(&n("acme"), of).unwrap();
        for record in [sealed.clone(), said.to_string().into_bytes()] {
            e.put(place.clone(), record).await;
            assert!(e.open().await.is_err(), "{pointer}");
        }
        e.put(iam(RECORD), stored.to_vec()).await;
        let own = e.records().await;
        e.put(own[0].0.clone(), sealed.clone()).await;
        assert_eq!(e.open().await.unwrap(), SECRET, "{pointer}");
    }
    e.store.shutdown().await.unwrap();
}

/// What cannot be a secret, or cannot be used, is refused with the reason and nothing is kept.
#[tokio::test]
async fn a_secret_of_256_bytes_is_refused_with_its_reason() {
    let e = Env::new().await;
    let why = "client_secret is not 1 to 255 printable ASCII characters";
    let long = "s".repeat(256);
    for bad in [&long, "", "Zq7é", "Zq7\t", "Zq7\n", "\u{7f}Zq7", "Zq7\0"] {
        let (status, text) = e.set(bad).await;
        assert_eq!(status, 400, "{bad:?}");
        assert!(text.contains(why) && !text.contains("Zq7"), "{text}");
    }
    e.change("web_client_id", Value::Null).await;
    let (status, text) = e.set(SECRET).await;
    assert!(status == 400 && text.contains("no web_client_id"), "{text}");
    let uri = "/v1/orgs/acme/identityProviders/none:setWebClientSecret";
    let body = json!({"client_secret": SECRET});
    e.refused("POST", uri, body, 404).await;
    assert_eq!(e.records().await, []);
    e.store.shutdown().await.unwrap();
}

/// A provider that does not say that it takes a secret in the form of a request is told of, and so is
/// one whose document is not there: that one is worth another try.
#[tokio::test]
async fn a_provider_that_takes_no_secret_in_a_form_is_refused() {
    let e = Env::new().await;
    let basic = json!({
        "token_endpoint": "https://idp.test/token",
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    });
    e.idp.answer(DISCOVERY, Some(document(basic)));
    let (status, text) = e.set(SECRET).await;
    assert!(
        status == 400 && text.contains("client_secret_post"),
        "{text}"
    );
    for more in ["keys_generation", "token_endpoint, an https", "port 443"] {
        assert!(text.contains(more), "{text}");
    }
    e.store.shutdown().await.unwrap();

    let e = Env::new().await;
    let nothing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    e.idp.answer(DISCOVERY, Some(Answer::Raw(nothing.to_vec())));
    let (status, text) = e.set(SECRET).await;
    assert!(status == 503 && text.contains("not here yet"), "{text}");
    assert_eq!(e.records().await, []);
    e.store.shutdown().await.unwrap();
}

/// Nothing is asked of a provider that is disabled and none of its secrets is opened; giving and taking
/// away work, so that it can be put right before it is enabled.
#[tokio::test]
async fn a_disabled_provider_opens_no_secret() {
    let e = Env::new().await;
    e.give(SECRET).await;
    let off = e.ok("POST", &format!("{CORP}:disable"), json!({})).await;
    assert_eq!(off["status"]["web_client_secret"], "set");
    assert!(is_refused(&e.open().await));
    e.idp.requests();
    e.give("another").await;
    assert!(is_refused(&e.open().await));
    assert_eq!(e.remove().await.0, 200);
    e.give("a third").await;
    assert_eq!(e.idp.requests(), Vec::<String>::new());
    e.a_minute_later().await;
    let etag = &e.ok("GET", CORP, Value::Null).await["metadata"]["etag"];
    let enable = format!("{CORP}:enable");
    let on = e.ok("POST", &enable, json!({"etag": etag})).await;
    assert_eq!(on["status"]["web_client_secret"], "set");
    assert_eq!(e.open().await.unwrap(), "a third");
    e.store.shutdown().await.unwrap();
}

/// The delete of a provider takes its secret with it, also of one whose record cannot be read.
#[tokio::test]
async fn deleting_a_provider_deletes_its_secret() {
    for damaged in [false, true] {
        let mut e = Env::new().await;
        e.give(SECRET).await;
        e.ok("POST", &format!("{CORP}:disable"), json!({})).await;
        e.a_minute_later().await;
        let etag = e.ok("GET", CORP, Value::Null).await["metadata"]["etag"].clone();
        let mut uri = format!("{CORP}?etag={}", etag.as_str().unwrap().replace('"', "%22"));
        if damaged {
            e.forge("/spec/issuer", json!("not an address")).await;
            // Nobody of the organization passes meanwhile but its super admin, which no
            // provider holds back; here a test's router, which takes the administrator's key.
            let shut = e.refused("DELETE", CORP, Value::Null, 503).await;
            assert!(shut.contains("cannot be checked now"), "{shut}");
            e.by_key = true;
            let text = e.refused("DELETE", CORP, Value::Null, 400).await;
            let etag = text.split("send the etag \\\"").nth(1);
            let etag = etag.and_then(|t| t.split('\\').next());
            let etag = etag.unwrap_or_else(|| panic!("{text}"));
            uri = format!("{CORP}?etag=%22{etag}%22");
        }
        assert_eq!(e.records().await.len(), 1);
        e.ok("DELETE", &uri, Value::Null).await;
        assert_eq!(e.records().await, [], "damaged: {damaged}");
        e.store.shutdown().await.unwrap();
    }
}

/// A suspended organization is given no secret, and can still take one away.
#[tokio::test]
async fn a_suspended_organization_sets_no_secret() {
    let e = Env::new().await;
    e.give(SECRET).await;
    let suspension = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
    e.ok("POST", "/v1/platform/suspensions", suspension).await;
    let (status, text) = e.set("another").await;
    assert!(status == 403 && text.contains("SUSPENDED"), "{text}");
    assert_eq!(e.open().await.unwrap(), SECRET);
    assert_eq!(e.remove().await.0, 200);
    assert_eq!(e.records().await, []);
    e.store.shutdown().await.unwrap();
}

/// The controller program goes by the provider that the caller read, and by what the request was decided
/// from: when either moved, nothing is written or opened.
#[tokio::test]
async fn a_secret_is_sealed_and_opened_only_for_the_provider_that_was_read() {
    let e = Env::new().await;
    let text = || Arc::new(torngat_keys::Text::new(zeroize::Zeroizing::new("s".into())).unwrap());
    let seal = async |at: &ProviderAt, conditions| {
        let proof = Proof::new(conditions);
        e.seam.seal_provider_secret(at, &text(), "a", proof).await
    };
    let at = e.at().await;
    let old = ProviderAt {
        revision: at.revision - 1,
        ..at.clone()
    };
    assert!(matches!(
        seal(&old, vec![]).await,
        Err(OpError::Conflict(_))
    ));
    let opened = e.seam.open_provider_secret(old).await;
    assert!(matches!(opened, Err(OpError::Conflict(_))), "{opened:?}");
    let state = Key::new("tenancy", ["state", "organizations", "acme"]).unwrap();
    let revision = e.store.get(&state).await.unwrap().unwrap().revision;
    let of = |key: Key, revision| Condition::Revision { key, revision };
    for moved in [
        of(state.clone(), revision - 1),
        of(iam(RECORD), at.revision - 1),
        of(iam("orgs/acme/bindings/none"), 1),
    ] {
        let sealed = seal(&at, vec![moved.clone()]).await;
        assert!(matches!(sealed, Err(OpError::ProofMoved)), "{moved:?}");
    }
    assert_eq!(e.records().await, []);
    // The same as it reads itself, as the API's decision has them.
    let same = vec![of(state, revision), of(iam(RECORD), at.revision)];
    seal(&at, same).await.unwrap();
    assert_eq!(e.open().await.unwrap(), "s");
    let nowhere = ProviderAt {
        organization: n("other"),
        ..at
    };
    assert!(matches!(
        seal(&nowhere, vec![]).await,
        Err(OpError::NotFound(_))
    ));
    e.store.shutdown().await.unwrap();
}

/// `text` as somebody might find it: itself, in hex, and in base64 wherever it begins.
fn forms(text: &str) -> Vec<String> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let base64 = |bytes: &[u8]| -> String {
        let groups = bytes.as_chunks::<3>().0.iter().flat_map(|c| {
            let all = u32::from_be_bytes([0, c[0], c[1], c[2]]);
            [18, 12, 6, 0].map(|by| char::from(DIGITS[(all >> by & 63) as usize]))
        });
        groups.collect()
    };
    let bytes = text.as_bytes();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut all = vec![text.to_owned(), hex.to_uppercase(), hex];
    for begins in 0..3 {
        let base64 = base64(&bytes[begins..]);
        all.extend([base64.replace('+', "-").replace('/', "_"), base64]);
    }
    all
}

/// No answer has the secret, in clear, in hex or in base64: of a request that reads a provider, changes
/// it, gives or takes away the secret, or is refused. Nor is it so in the store.
#[tokio::test]
async fn no_route_shows_a_secret() {
    let e = Env::new().await;
    let mut answers = vec![e.set(SECRET).await];
    let set = format!("{CORP}:setWebClientSecret");
    // Refused in every way that has read it.
    for body in [
        json!({"client_secret": SECRET.repeat(12)}),
        json!({"client_secret": format!("{SECRET}é")}),
        json!({"client_secret": SECRET, "etag": 1}),
        json!({"client_secret": SECRET, "more": 1}),
        json!({"client_secret": [SECRET]}),
        json!({ SECRET: "s" }),
        json!(SECRET),
    ] {
        let answer = e.call("POST", &set, body).await;
        assert_eq!(answer.0, 400, "{answer:?}");
        answers.push(answer);
    }
    let stored = e.records().await;
    assert_eq!(stored.len(), 1);
    answers.push((0, String::from_utf8(stored[0].1.clone()).unwrap()));
    let calls = [
        ("GET", CORP.to_owned(), Value::Null),
        ("GET", "/v1/orgs/acme/identityProviders".into(), Value::Null),
        ("GET", "/v1/orgs/acme".into(), Value::Null),
        ("GET", "/v1/platform/organizations/acme".into(), Value::Null),
        ("POST", format!("{CORP}:disable"), json!({})),
        ("POST", format!("{CORP}:enable"), json!({"etag": "\"x\""})),
        (
            "PATCH",
            CORP.into(),
            json!({"spec": {"scopes": ["profile"]}}),
        ),
        ("POST", format!("{CORP}:removeWebClientSecret"), Value::Null),
        ("DELETE", CORP.into(), Value::Null),
    ];
    for (method, uri, body) in calls {
        answers.push(e.call(method, &uri, body).await);
    }
    for (_, answer) in &answers {
        for form in forms(SECRET) {
            assert!(!answer.contains(&form), "{form}: {answer}");
        }
    }
    assert!(answers.iter().filter(|(status, _)| *status == 200).count() >= 6);
    e.store.shutdown().await.unwrap();
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Neither the log at its most talkative nor the `Debug` of what holds a secret shows it; the log says
/// who gave it, that it was given out and to which provider, and why it was not.
#[tokio::test]
async fn the_secret_is_never_in_debug_or_a_log() {
    let logs = Logs::default();
    let writer = logs.clone();
    let all = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone());
    // With one subscriber in the process, `tracing` asks only the thread that first reaches a log
    // line whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _set = tracing::subscriber::set_default(all.finish());
    let e = Env::new().await;
    e.give(SECRET).await;
    let opened = e.seam.open_provider_secret(e.at().await).await.unwrap();
    assert_eq!(opened.expose(), SECRET);
    e.change("ca", Value::Null).await;
    assert!(e.open().await.is_err());
    e.set(&SECRET.repeat(12)).await;
    e.remove().await;
    let body: torngat_api::identity::SetWebClientSecret =
        serde_json::from_value(json!({"client_secret": SECRET})).unwrap();
    let shown = format!("{opened:?} {body:?} {:?}", e.seam);
    let log = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for text in [&shown, &log] {
        for form in forms(SECRET) {
            assert!(!text.contains(&form), "{form}: {text}");
        }
    }
    for said in [
        "a provider's client secret was sealed",
        "a provider's client secret was given org=acme provider=corp",
        "a provider's client secret was refused org=acme provider=corp",
        "given a client secret",
        "relieved of its client secret",
    ] {
        assert!(log.contains(said), "{said}: {log}");
    }
    e.store.shutdown().await.unwrap();
}

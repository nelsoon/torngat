//! A sign-in of the web interface by the code of a provider whose client has a secret
//! (`crate::auth::exchange::code`), with the controller's own opening of it.

use torngat_api::session::SIGN_IN_NOT_FINISHED;
use torngat_controller::provider_secrets::ProviderSecrets;
use torngat_keys::{PlatformKey, Text};
use torngat_oidc::testing::{ISSUER, KEYS};
use torngat_seam::{OpError, OpFuture, Proof, ProviderAt, ProviderSecretOperations};
use zeroize::Zeroizing;

use super::web::{APP, cooked, from, sent_from, web_app, web_exchange};
use super::*;
use crate::auth::MAX_REFUSALS;
use crate::auth::exchange::Exchanges;

const PAGES: &str = "https://login.example";
const WAYS: &str = "/v1/orgs/acme/signIn";
const CLIENT_SECRET: &str = "Zq7~pX2.wL9_vT4";
const CODE: &str = "4/the-code";
const VERIFIER: &str = "a-verifier-of-43-characters-a-verifier-of-4";
const PAGE_NONCE: &str = "torngatw1.the-page-s";
/// What the double says beside a token, and nobody is told.
const CANARY: &str = "canary-of-the-provider";

type Then = Box<dyn FnOnce() -> futures_util::future::BoxFuture<'static, ()> + Send>;

/// The controller's own operations, with something done once right before a secret is opened, or after.
struct Secrets {
    its: ProviderSecrets,
    opened: Mutex<usize>,
    before: Mutex<Option<Then>>,
    /// What the next one fails with.
    fails: Mutex<Option<OpError>>,
    then: Mutex<Option<Then>>,
}

impl ProviderSecretOperations for Secrets {
    fn seal_provider_secret(
        &self,
        at: ProviderAt,
        secret: Arc<Text>,
        by: String,
        proof: Proof,
    ) -> OpFuture<'_, ()> {
        self.its.seal_provider_secret(at, secret, by, proof)
    }

    fn open_provider_secret(&self, at: ProviderAt) -> OpFuture<'_, Text> {
        Box::pin(async move {
            *self.opened.lock().unwrap() += 1;
            let before = self.before.lock().unwrap().take();
            if let Some(before) = before {
                before().await;
            }
            if let Some(e) = self.fails.lock().unwrap().take() {
                return Err(e);
            }
            let opened = self.its.open_provider_secret(at).await;
            let then = self.then.lock().unwrap().take();
            if let Some(then) = then {
                then().await;
            }
            opened
        })
    }
}

struct WithCodes {
    s: SignedIn,
    secrets: Arc<Secrets>,
    /// The forms that the provider got at its token endpoint.
    forms: Arc<Mutex<Vec<String>>>,
}

/// The description of a provider that takes a client's secret in this `way`.
fn document(way: &str) -> Option<Sends> {
    let document = json!({
        "issuer": ISSUER, "jwks_uri": format!("https://keys.test{KEYS}"),
        "token_endpoint": "https://idp.test/token", "token_endpoint_auth_methods_supported": [way],
    });
    Some(Sends::ok(document.to_string()))
}

fn raw(head: &str, body: &str) -> Sends {
    let length = body.len();
    let answer = format!("HTTP/1.1 {head}\r\nContent-Length: {length}\r\n\r\n{body}");
    Sends::Raw(answer.into_bytes())
}

/// The provider's answer with `token` in it.
fn gives(token: &str) -> Sends {
    let given = json!({"id_token": token, "access_token": CANARY, "refresh_token": CANARY});
    Sends::ok(given.to_string())
}

/// The body of a page that came back with a code of the provider `provider`.
fn sent(provider: &str) -> Value {
    json!({"grant": "provider_code", "client": "web", "provider": provider, "code": CODE,
        "code_verifier": VERIFIER, "nonce": PAGE_NONCE})
}

fn with_code(org: &str, body: Value) -> Request<Body> {
    let uri = SESSIONS.replace("acme", org);
    let mut req = from(Some(PAGES), request("POST", &uri, "", body));
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

impl WithCodes {
    /// One whose provider asks the client of the web interface for a secret, which is recorded. Its keys
    /// are not held yet.
    async fn new() -> Self {
        let mut s = SignedIn::without_keys().await;
        s.idp.answer(DISCOVERY, document("client_secret_post"));
        let key = Arc::new(PlatformKey::generate().unwrap());
        let secrets = Arc::new(Secrets {
            its: ProviderSecrets::new(s.e.store.clone(), key),
            opened: Mutex::default(),
            before: Mutex::default(),
            fails: Mutex::default(),
            then: Mutex::default(),
        });
        let seam = s.e.st.seam.clone();
        s.e.st.seam = seam.with_provider_secret_operations(secrets.clone());
        s.opens_to_browsers().await;
        let forms = Arc::default();
        let w = Self { s, secrets, forms };
        w.give(CLIENT_SECRET).await;
        w.gives_with(json!({"nonce": PAGE_NONCE}));
        w
    }

    /// Records `secret` for the provider as it is.
    async fn give(&self, secret: &str) {
        let stored = self.s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap();
        let at = ProviderAt {
            organization: acme(),
            provider: Name::new("idp").unwrap(),
            revision: stored.revision,
        };
        let secret = Arc::new(Text::new(Zeroizing::new(secret.into())).unwrap());
        let its = &self.secrets.its;
        let given = its.seal_provider_secret(at, secret, "a".into(), Proof::new(vec![]));
        given.await.unwrap();
    }

    fn secret_key() -> String {
        format!("iam/orgs/acme/providersecrets/{IDP}")
    }

    async fn take_away(&self) {
        self.s.e.delete(&Self::secret_key()).await;
    }

    async fn damage(&self) {
        self.s.e.put(&Self::secret_key(), json!({"v": 9})).await;
    }

    /// From now on the provider answers so at its token endpoint.
    fn answers(&self, answer: impl Fn() -> Sends + Send + Sync + 'static) {
        let forms = self.forms.clone();
        self.s.idp.answers_by(move |_, path, body| {
            (path == "/token").then(|| {
                forms.lock().unwrap().push(body.to_owned());
                answer()
            })
        });
    }

    /// From now on it gives a token of `ann` with `claims` in place of the usual ones.
    fn gives_with(&self, claims: Value) {
        let token = self.s.web_token("ann", claims);
        self.answers(move || gives(&token));
    }

    async fn code(&self) -> Answered {
        self.s.send(with_code("acme", sent("idp"))).await
    }

    fn asked(&self) -> usize {
        self.forms.lock().unwrap().len()
    }

    fn opened(&self) -> usize {
        *self.secrets.opened.lock().unwrap()
    }

    /// What the pages are told of the provider.
    async fn listed(&self) -> Value {
        let mut req = from(Some(PAGES), request("GET", WAYS, "", json!(null)));
        req.headers_mut().remove(header::AUTHORIZATION);
        self.s.send(req).await.2["providers"][0].clone()
    }
}

/// What changes the provider's record so, when it is run.
fn changes(store: Store, change: impl FnOnce(&mut Value) + Send + 'static) -> Then {
    Box::new(move || {
        Box::pin(async move {
            let stored = store.get(&at(IDP_KEY)).await.unwrap().unwrap();
            let mut record: Value = serde_json::from_slice(&stored.value).unwrap();
            change(&mut record);
            let value = record.to_string().into_bytes();
            let put = store.put(at(IDP_KEY), value, Precondition::None);
            put.await.unwrap();
        })
    })
}

/// Long enough for the providers to be read again.
async fn later() {
    tokio::time::sleep(crate::tokens::KEPT).await;
}

fn is_not_finished((status, head, v): &Answered) -> bool {
    *status == 503 && !head.contains_key("retry-after") && *reason(v) == SIGN_IN_NOT_FINISHED
}

/// The first sign-in after the program was started, too: the keys and the endpoint are waited for. What
/// the provider is sent is ours but for the code and its verifier, whatever the request says elsewhere;
/// and the session is one of the web interface.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_signs_in_with_a_code_and_the_client_s_secret() {
    let w = WithCodes::new().await;
    assert_eq!(w.listed().await["server_finishes"], json!(true));
    let mut req = with_code("acme", sent("idp"));
    for name in [header::HOST, header::REFERER, header::FORWARDED] {
        req.headers_mut()
            .insert(name, HeaderValue::from_static("evil.example"));
    }
    let (status, head, v) = w.s.send(req).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["session"]["client"], "web");
    assert_eq!(v.get("token"), None);
    let form = "grant_type=authorization_code&code=4%2Fthe-code&\
                redirect_uri=https%3A%2F%2Flogin.example%2Fsso%2Facme%2Fidp&client_id=torngat&\
                client_secret=Zq7~pX2.wL9_vT4&\
                code_verifier=a-verifier-of-43-characters-a-verifier-of-4";
    assert_eq!(*w.forms.lock().unwrap(), [form]);
    let cookie = head[header::SET_COOKIE].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let who = w.s.send(cooked("GET", WHOAMI, cookie, json!(null))).await;
    assert_eq!((who.0.as_u16(), &who.2["subject"]), (200, &json!("ann")));
    for secret in [CANARY, CLIENT_SECRET] {
        assert!(!format!("{head:?} {v}").contains(secret));
    }
    w.s.end().await;
}

/// How long the session lasts counts from when the provider issued the token, as for any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_by_a_code_counts_from_its_token() {
    let w = WithCodes::new().await;
    let issued = now().unix_timestamp() - 600;
    w.gives_with(json!({"nonce": PAGE_NONCE, "iat": issued}));
    let (status, _, v) = w.code().await;
    assert_eq!(status, 201, "{v}");
    let left = v["session"]["expires_in"].as_u64().unwrap();
    assert!((2970..=3000).contains(&left), "{left}");
    w.s.end().await;
}

/// The API compares the whole `nonce`: a token of another sign-in, of the same person at the same client
/// too, gives no session, nor does one that would not do if it were handed in. What no page of ours sends
/// is refused before the provider is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nonce_must_be_the_page_s() {
    let w = WithCodes::new().await;
    for (claims, want) in [
        (json!({"nonce": "torngatw1.of-another"}), 401),
        (json!({"nonce": "torngatw1.the-page-"}), 401),
        (json!({"nonce": null}), 401),
        (json!({"nonce": PAGE_NONCE, "aud": "another"}), 401),
        (
            json!({"nonce": PAGE_NONCE, "iss": "https://b.example"}),
            401,
        ),
        (json!({"nonce": PAGE_NONCE, "exp": 1_000_000_000}), 401),
        (json!({"nonce": PAGE_NONCE}), 201),
    ] {
        w.gives_with(claims.clone());
        let (status, head, v) = w.code().await;
        assert_eq!(status, want, "{claims}: {v}");
        assert_eq!(head.contains_key(header::SET_COOKIE), want == 201);
    }
    // Signed by somebody else.
    let good = w.s.web_token("ann", json!({"nonce": PAGE_NONCE}));
    let theirs = Double::start().await.token(&json!({}));
    let (signed, _) = good.rsplit_once('.').unwrap();
    let forged = format!("{signed}.{}", theirs.rsplit_once('.').unwrap().1);
    w.answers(move || gives(&forged));
    assert_eq!(w.code().await.0, 401);

    let before = (w.asked(), w.opened());
    for (field, value) in [
        ("nonce", "torngatc1.the-page-s"),
        ("nonce", ""),
        ("client", "cli"),
        ("code", ""),
        ("code", "a\nb"),
        ("code_verifier", &VERIFIER[1..]),
        ("code_verifier", &format!("{}&", &VERIFIER[1..])),
        ("code_verifier", &"a".repeat(129)),
        // Where the provider sent the browser, and where it is asked, is not for a request to say.
        ("redirect_uri", "https://login.example/sso/acme/idp"),
        ("token_endpoint", "https://idp.test/token"),
        ("code", &"a".repeat(4 << 10)),
    ] {
        let mut body = sent("idp");
        body[field] = json!(value);
        let (status, _, v) = w.s.send(with_code("acme", body)).await;
        assert_eq!(status, 400, "{field}={value}: {v}");
    }
    assert_eq!((w.asked(), w.opened()), before);
    w.s.end().await;
}

/// Whatever ends it once the code was sent, it was sent once, and the answer says neither to send it
/// again nor what the provider said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_provider_does_wrong_is_one_answer() {
    let w = WithCodes::new().await;
    let refusal = |why: &str| json!({"error": why, "error_description": CANARY}).to_string();
    let address = an_address();
    let by_code = || {
        w.s.send(sent_from(&address, with_code("acme", sent("idp"))))
    };
    let mut texts = Vec::new();
    for answer in [
        raw("400 Bad Request", &refusal("invalid_client")),
        raw("401 Unauthorized", &refusal(CANARY)),
        raw("403 Forbidden", CANARY),
        raw("500 Internal Server Error", CANARY),
        raw("302 Found\r\nLocation: https://keys.test/token", ""),
        Sends::ok(CANARY),
        Sends::ok(json!({"access_token": CANARY}).to_string()),
        Sends::ok(CANARY.repeat(4 << 10)),
        Sends::Raw(Vec::new()),
    ] {
        let before = w.asked();
        w.answers(move || answer.clone());
        for _ in 0..2 {
            let told = by_code().await;
            assert!(is_not_finished(&told), "{told:?}");
            assert!(!format!("{told:?}").contains(CANARY));
            texts.push(told.2);
        }
        assert_eq!(w.asked(), before + 2);
    }
    // More than an address may be refused: none of these counted.
    assert!(texts.len() > MAX_REFUSALS as usize);
    texts.dedup();
    assert_eq!(texts.len(), 1);

    // A code that the provider does not know is a guess, or was used before.
    let used = raw("400 Bad Request", &refusal("invalid_grant"));
    w.answers(move || used.clone());
    for _ in 0..MAX_REFUSALS {
        let told = by_code().await;
        assert_eq!(told.0, 401, "{told:?}");
        assert!(!format!("{told:?}").contains(CANARY));
    }
    assert_eq!(by_code().await.0, 429);
    w.s.end().await;
}

/// Where there is no such sign-in the answer is one, and neither the secret nor the provider is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_such_provider_is_one_answer_and_costs_no_request() {
    let w = WithCodes::new().await;
    let nobody = super::session::nothing(&w.s).await;
    let refused = async |org: &str, provider: &str| {
        later().await;
        let (status, _, v) = w.s.send(with_code(org, sent(provider))).await;
        assert_eq!((status.as_u16(), &v), (401, &nobody), "{org} {provider}");
    };
    let set = async |field: &str, value: Value| w.s.change(|r| r["spec"][field] = value).await;
    refused("none", "idp").await;
    refused("acme", "none").await;
    refused("system", "idp").await;
    set("disabled", json!(true)).await;
    refused("acme", "idp").await;
    set("disabled", json!(false)).await;
    set("web_client_id", json!(null)).await;
    refused("acme", "idp").await;
    set("web_client_id", json!("torngat")).await;
    w.take_away().await;
    refused("acme", "idp").await;
    assert_eq!(w.listed().await.get("server_finishes"), None);
    assert_eq!((w.asked(), w.opened()), (0, 0));

    w.give(CLIENT_SECRET).await;
    later().await;
    assert_eq!(w.code().await.0, 201);
    // Taken away once it was known to be there: the controller has it no more.
    let store = w.s.e.store.clone();
    *w.secrets.before.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            let key = at(&WithCodes::secret_key());
            store.delete(key, Precondition::None).await.unwrap();
        })
    }));
    assert_eq!(w.code().await.0, 401);
    assert_eq!((w.asked(), w.opened()), (1, 2));
    w.s.end().await;
}

/// A secret that opens for nothing, and one for a provider that takes none any more, is for an
/// administrator to mend, and the provider is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_that_is_of_no_use_is_sent_nowhere() {
    let w = WithCodes::new().await;
    let refused = async |opened: usize| {
        later().await;
        let told = w.code().await;
        assert!(is_not_finished(&told), "{told:?}");
        assert_eq!((w.asked(), w.opened()), (0, opened));
    };
    let client = async |name: &str| {
        let change = |r: &mut Value| {
            r["spec"]["audiences"] = json!(["torngat", "torngat-web"]);
            r["spec"]["web_client_id"] = json!(name);
        };
        w.s.change(change).await;
    };
    client("torngat-web").await;
    refused(1).await;
    client("torngat").await;
    w.damage().await;
    refused(2).await;

    w.give(CLIENT_SECRET).await;
    w.s.idp.answer(DISCOVERY, document("client_secret_basic"));
    w.s.change(|r| r["status"]["keys_generation"] = json!(9))
        .await;
    refused(2).await;
    w.s.end().await;
}

/// A provider that does not tell its keys is not waited for again and again: once, then the person reads
/// what is wrong, and the log says why. No secret is opened for it, and the code is not sent.
// On one thread: the log is read of this thread alone.
#[tokio::test]
async fn a_provider_without_its_keys_ends_the_sign_in() {
    let w = WithCodes::new().await;
    let broken = raw("500 Internal Server Error", "");
    w.s.idp.answer(DISCOVERY, Some(broken));
    let (_set, lines) = crate::places::tests::logged("a sign-in with a provider's code was not");
    let told = w.code().await;
    assert!(is_not_finished(&told), "{told:?}");
    assert_eq!((w.asked(), w.opened()), (0, 0));
    let lines = lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("its keys did not come in time"),
        "{lines:?}"
    );
    w.s.end().await;
}

/// What keeps the secret from being opened for a moment says that nothing was done: the same request
/// again signs the person in. So does an opening that does not end, which gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_that_is_not_opened_now_costs_no_code() {
    let w = WithCodes::new().await;
    for e in [
        OpError::Unavailable("no".into()),
        OpError::Exhausted("no".into()),
        OpError::Store(StoreError::Unavailable),
    ] {
        *w.secrets.fails.lock().unwrap() = Some(e);
        let (status, head, v) = w.code().await;
        assert_eq!(status, 503, "{v}");
        assert!(head.contains_key("retry-after"), "{v}");
    }
    for e in [
        OpError::Refused("no".into()),
        OpError::Internal("no".into()),
    ] {
        *w.secrets.fails.lock().unwrap() = Some(e);
        let told = w.code().await;
        assert!(is_not_finished(&told), "{told:?}");
    }
    for _ in 0..3 {
        *w.secrets.before.lock().unwrap() = Some(Box::new(|| Box::pin(std::future::pending())));
        let told = tokio::time::timeout(Duration::from_secs(20), w.code()).await;
        let (status, head, v) = told.unwrap();
        assert_eq!(status, 503, "{v}");
        assert!(head.contains_key("retry-after"), "{v}");
    }
    assert_eq!(w.asked(), 0);
    assert_eq!(w.code().await.0, 201);
    w.s.end().await;
}

/// Made-up codes count against their address also when nobody waits for the answers: so no address keeps
/// an organization's places for longer than its share of refusals.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_code_counts_when_its_sender_left() {
    let w = Arc::new(WithCodes::new().await);
    assert_eq!(w.code().await.0, 201);
    let used = raw(
        "400 Bad Request",
        &json!({"error": "invalid_grant"}).to_string(),
    );
    w.answers(move || used.clone());
    let address = an_address();
    let mut before = w.asked();
    let until = before + MAX_REFUSALS as usize;
    while w.asked() < until {
        let (page, from) = (w.clone(), address.clone());
        let sent = tokio::spawn(async move {
            let req = sent_from(&from, with_code("acme", sent("idp")));
            page.s.send(req).await
        });
        // Gone once the provider has the code, or was told that both places are taken.
        while w.asked() == before && !sent.is_finished() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        before = w.asked();
        sent.abort();
    }
    // The gate's own count, of the answers that somebody waited for, begins anew here.
    let now = Limited {
        limit: Default::default(),
        ..address
    };
    let mut told = Vec::new();
    // The last ones may still be on their way.
    while told.len() < 3 && !told.contains(&429) {
        let req = sent_from(&now, with_code("acme", sent("idp")));
        told.push(w.s.send(req).await.0.as_u16());
    }
    assert!(told.contains(&429), "{told:?}");
    // Another address goes on.
    w.gives_with(json!({"nonce": PAGE_NONCE}));
    let mut other = an_address();
    other.source = Source::of([192, 0, 2, 2].into());
    let req = sent_from(&other, with_code("acme", sent("idp")));
    assert_eq!(w.s.send(req).await.0, 201);
    w.s.e.store.shutdown().await.unwrap();
}

/// The provider's record is read once: what is changed after the secret was opened, by who may change it
/// and does not know the secret, sends it nowhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_secret_goes_by_the_record_that_it_was_opened_for() {
    let w = WithCodes::new().await;
    assert_eq!(w.code().await.0, 201);
    let other = Double::start().await;
    let (store, ca) = (w.s.e.store.clone(), other.ca().to_owned());
    *w.secrets.then.lock().unwrap() = Some(changes(store, move |record| {
        record["spec"]["ca"] = json!(ca);
        record["spec"]["audiences"] = json!(["torngat", "torngat-web"]);
        record["spec"]["web_client_id"] = json!("torngat-web");
        record["status"]["keys_generation"] = json!(9);
    }));
    // The provider of then is asked, as the client of then, and gives a token. The session rests on the
    // record of now, whose keys nobody has.
    let told = w.code().await;
    assert!(is_not_finished(&told), "{told:?}");
    assert_eq!(w.asked(), 2);
    assert!(w.forms.lock().unwrap()[1].contains("client_id=torngat&client_secret=Zq7"));

    // Changed before the secret is opened, it is read again: nothing was sent yet.
    let ca = w.s.idp.ca().to_owned();
    w.s.change(|r| {
        r["spec"]["ca"] = json!(ca);
        r["spec"]["web_client_id"] = json!("torngat");
        r["status"]["keys_generation"] = json!(10);
    })
    .await;
    w.give("another-one").await;
    later().await;
    assert_eq!(w.code().await.0, 201);
    let scopes = |r: &mut Value| r["spec"]["scopes"] = json!(["profile"]);
    *w.secrets.before.lock().unwrap() = Some(changes(w.s.e.store.clone(), scopes));
    let before = (w.asked(), w.opened());
    assert_eq!(w.code().await.0, 201);
    assert_eq!((w.asked(), w.opened()), (before.0 + 1, before.1 + 2));
    assert!(
        w.forms
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("another-one")
    );
    w.s.end().await;
}

/// A token that a page has does not do where the client has a secret (Q830 a), and does again without
/// one. The command line, which has another client or none of it, is not asked for a code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_with_a_secret_takes_no_token_from_a_page() {
    let w = WithCodes::new().await;
    assert_eq!(w.code().await.0, 201);
    let token = w.s.web_token("ann", json!({}));
    let hand_in = async || w.s.send(web_exchange(&token, Some(PAGES))).await;
    let (status, head, v) = hand_in().await;
    assert_eq!(status, 400, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert!(!head.contains_key(header::SET_COOKIE));
    assert_eq!(w.s.exchange(&w.s.token("ann")).await.0, 201);
    // One that opens for nothing says all the same how its client signs people in.
    w.damage().await;
    assert_eq!(hand_in().await.0, 400);
    w.take_away().await;
    assert_eq!(hand_in().await.0, 201);
    w.s.end().await;
}

/// Records a secret of the provider, once, right after it was read that there is none.
struct ThenSecret(Store, Mutex<bool>);

impl ReadIndexed for ThenSecret {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            let read = self.0.read_set(&set).await?;
            let key = at(&WithCodes::secret_key());
            if set.keys().contains(&key) && !std::mem::replace(&mut *self.1.lock().unwrap(), true) {
                let put = self.0.put(key, b"{}".to_vec(), Precondition::None);
                put.await.unwrap();
            }
            Ok(read)
        })
    }
}

/// That there is no secret holds when the session is written, not only when it was read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_set_during_the_exchange_of_a_token_refuses_it() {
    let mut w = WithCodes::new().await;
    assert_eq!(w.code().await.0, 201);
    w.take_away().await;
    let before = w.s.exact().await;
    let source = Arc::new(ThenSecret(w.s.e.store.clone(), Mutex::default()));
    w.s.e.st.seam = w.s.e.st.seam.clone().with_read_index(source.clone());
    w.s.app = web_app(&w.s.e.st, &w.s.keys);
    let token = w.s.web_token("ann", json!({}));
    let (status, _, v) = w.s.send(web_exchange(&token, Some(PAGES))).await;
    assert_eq!(status, 400, "{v}");
    assert!(*source.1.lock().unwrap());
    assert_eq!(w.s.exact().await, before);
    w.s.end().await;
}

/// Two of an organization and eight in all wait for their provider, and no other sign-in waits for them.
/// One whose browser left goes on, keeps its place to its end, and makes its session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_sign_ins_have_places_of_their_own() {
    let w = Arc::new(WithCodes::new().await);
    assert_eq!(w.code().await.0, 201);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let good = w.s.web_token("eve", json!({"nonce": PAGE_NONCE}));
    w.answers(move || {
        // What else this thread has to do goes to another one.
        let _ = tokio::task::block_in_place(|| wait.lock().unwrap().recv());
        gives(&good)
    });
    let before = w.s.exact().await;
    let mut left = Vec::new();
    for n in 1..=2 {
        let page = w.clone();
        left.push(tokio::spawn(async move { page.code().await }));
        while w.asked() < 1 + n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    for page in left {
        page.abort();
        assert!(page.await.unwrap_err().is_cancelled());
    }
    let (status, head, _) = w.code().await;
    assert_eq!(status, 503);
    assert!(head.contains_key("retry-after"), "nothing was sent");
    assert_eq!(w.s.exchange(&w.s.token("bob")).await.0, 201);
    assert_eq!(w.asked(), 3);
    drop(go);
    let all_made = async {
        while w.s.rows().await.len() < before + 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The places are free again.
        while w.code().await.0 != 201 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let made = tokio::time::timeout(Duration::from_secs(20), all_made);
    made.await.unwrap();
    assert_eq!(w.s.exact().await, before + 4);
    w.s.e.store.shutdown().await.unwrap();

    let places = Exchanges::default().codes;
    let org = |n: usize| Name::new(format!("org-{n}")).unwrap();
    let held: Vec<_> = (0..8).map(|n| places.take(&org(n / 2)).unwrap()).collect();
    assert!(places.take(&org(9)).is_err());
    drop(held);
    assert!(places.take(&org(9)).is_ok());
}

/// The provider signs with a key that nobody has yet: it is fetched, as the code cannot be sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_key_of_the_provider_costs_no_code() {
    let w = WithCodes::new().await;
    assert_eq!(w.code().await.0, 201);
    w.s.idp.rotate("k2");
    w.gives_with(json!({"nonce": PAGE_NONCE}));
    let (status, _, v) = w.code().await;
    assert_eq!(status, 201, "{v}");
    w.s.end().await;
}

/// A provider answers with a good token of another one of the organization, for this very sign-in: the
/// person is of the one that they were sent to, or nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_of_another_provider_is_refused() {
    let w = WithCodes::new().await;
    let issuer = format!("{ISSUER}/two");
    let mut other = w.s.record(&org(), Uuid::from_u128(77));
    other["metadata"]["name"] = json!("two");
    other["spec"]["issuer"] = json!(issuer);
    other["spec"]["web_client_id"] = json!("torngat");
    w.s.e.put("iam/orgs/acme/providers/two", other).await;
    let described = json!({"issuer": issuer, "jwks_uri": format!("https://keys.test{KEYS}")});
    let place = format!("/two{DISCOVERY}");
    let described = Sends::ok(described.to_string());
    w.s.idp.answer(&place, Some(described));
    later().await;
    w.gives_with(json!({"nonce": PAGE_NONCE, "iss": issuer}));
    let (status, _, v) = w.code().await;
    assert_eq!(status, 401, "{v}");
    let token = w.s.web_token("ann", json!({"iss": issuer}));
    let handed_in = w.s.send(web_exchange(&token, Some(PAGES))).await;
    assert_eq!(handed_in.0, 201, "{}", handed_in.2);
    w.s.end().await;
}

/// The pages of the sign-in alone hand a code over, on the listener for browsers and with no token; and
/// without a token nothing else is done there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sign_in_s_pages_alone_hand_a_code_over() {
    let w = WithCodes::new().await;
    for origin in [None, Some(APP), Some("https://blog.example")] {
        let (status, _, v) = w.s.send(from(origin, with_code("acme", sent("idp")))).await;
        assert_eq!(status, 401, "{origin:?}: {v}");
    }
    for elsewhere in [None, Some(Listener::Loopback), Some(Listener::Network)] {
        let mut req = with_code("acme", sent("idp"));
        req.extensions_mut().remove::<Listener>();
        elsewhere.map(|l| req.extensions_mut().insert(l));
        assert_eq!(w.s.send(req).await.0, 401, "{elsewhere:?}");
    }
    for (body, want) in [
        (json!({"grant": "provider_token", "client": "web"}), 401),
        (json!({"grant": "renewal", "session": "x"}), 401),
        (json!({"grant": "none"}), 400),
    ] {
        assert_eq!(w.s.send(with_code("acme", body)).await.0, want);
    }
    assert_eq!((w.asked(), w.opened()), (0, 0));
    assert_eq!(w.code().await.0, 201);
    // Beside a token, of a browser or of a program, a code is nothing.
    let web = w.s.web_token("ann", json!({}));
    let by_page = from(Some(PAGES), request("POST", SESSIONS, &web, sent("idp")));
    let by_program = request("POST", SESSIONS, &w.s.token("ann"), sent("idp"));
    for req in [by_page, by_program] {
        let (status, _, v) = w.s.send(req).await;
        assert_eq!(status, 400, "{v}");
        assert!(!v.to_string().contains(CODE));
    }
    assert_eq!(w.asked(), 1);
    // A suspended customer's people still sign in.
    w.s.e.suspension_to(&org(), LEVELS[0]).await;
    assert_eq!(w.code().await.0, 201);
    w.s.end().await;
}

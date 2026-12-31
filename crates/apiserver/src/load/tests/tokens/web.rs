//! The web interface's sessions, in their cookie, and its two origins (`crate::web`).

use tokio::sync::Semaphore;
use torngat_api::session::{PERSON_SESSIONS_FULL, SESSION_ENDED};
use torngat_iam::{PersonOwner, StoredSession, Subject};
use torngat_members::leader::{Current, Leader};
use torngat_pki::SessionToken;

use super::super::grants::WEB;
use super::account::by;
use super::exchange::{Applied, COUNT_KEY, Sees};
use super::renewal::time_of;
use super::session::{key_of, nothing};
use super::*;
use crate::SignIns;
use crate::auth::MAX_REFUSALS;
use crate::web::WebInterface;

/// The API's own, of which no page is.
pub(super) const API: &str = "https://api.example:8446";
pub(super) const APP: &str = "https://console.example";
pub(super) const SIGN_IN: &str = "https://login.example";
/// Another host of the same domain, whose requests carry the cookie too.
pub(super) const SIBLING: &str = "https://blog.example";
pub(super) const NAME: &str = "__Host-torngat-session-acme";
/// What a request from anywhere else is told.
pub(super) const OTHER: &str = "this can be asked by the web interface's own pages alone";

pub(super) fn web_app(st: &AppState, keys: &ProviderKeys) -> axum::Router {
    web_app_at(st, keys, SIGN_IN)
}

/// The same, with the pages of its sign-in at `sign_in`.
pub(super) fn web_app_at(st: &AppState, keys: &ProviderKeys, sign_in: &str) -> axum::Router {
    let state = testing::given_to(crate::routes::Side::Tenant, st.clone());
    let web = WebInterface::new(
        APP.parse().unwrap(),
        sign_in.parse().unwrap(),
        API.parse().unwrap(),
    );
    let with = SignIns {
        keys: keys.clone(),
        web: Some(web.unwrap()),
    };
    crate::customers_router(state, with)
}

/// `req` as a browser sends it, with this `Origin` alone, or none.
pub(super) fn from(origin: Option<&str>, mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut().insert(Listener::Browsers);
    req.headers_mut().remove(header::ORIGIN);
    let origin = origin.map(|o| (header::ORIGIN, HeaderValue::from_str(o).unwrap()));
    req.headers_mut().extend(origin);
    req
}

/// A request of a page of the application, with the cookies `cookie` and no `Authorization`.
pub(super) fn cooked(method: &str, uri: &str, cookie: &str, body: Value) -> Request<Body> {
    let mut req = from(Some(APP), request(method, uri, "", body));
    req.headers_mut().remove(header::AUTHORIZATION);
    let cookie = HeaderValue::from_str(cookie).unwrap();
    req.headers_mut().insert(header::COOKIE, cookie);
    req
}

pub(super) fn get(uri: &str, cookie: &str) -> Request<Body> {
    cooked("GET", uri, cookie, json!(null))
}

/// The request of a page at `origin` that hands `token` in for a session of the web interface.
pub(super) fn web_exchange(token: &str, origin: Option<&str>) -> Request<Body> {
    let asked = json!({"grant": "provider_token", "client": "web"});
    from(origin, request("POST", SESSIONS, token, asked))
}

pub(super) fn sent_from(from: &Limited, mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut().insert(from.clone());
    req
}

fn seconds_left(v: &Value) -> u64 {
    v["session"]["expires_in"].as_u64().unwrap()
}

/// The same session's cookie with another secret.
pub(super) fn guess(cookie: &str, n: u32) -> String {
    format!("{}{n:064x}", &cookie[..cookie.len() - 64])
}

impl SignedIn {
    pub(super) async fn with_web() -> Self {
        let mut s = Self::new().await;
        s.opens_to_browsers().await;
        s
    }

    /// From now on with a web interface, and a client of the provider for it.
    pub(super) async fn opens_to_browsers(&mut self) {
        // Of its first generation still: what is stored for a test says so.
        let mut record = self.record(&org(), IDP);
        record["spec"]["web_client_id"] = json!("torngat");
        self.e.put(IDP_KEY, record).await;
        self.app = web_app(&self.e.st, &self.keys);
    }

    /// The token of a sign-in of the web interface, with `claims` in place of the usual ones.
    pub(super) fn web_token(&self, subject: &str, claims: Value) -> String {
        let mut all = json!({"sub": subject, "nonce": "torngatw1.abc"});
        for (name, value) in claims.as_object().unwrap() {
            all[name] = value.clone();
        }
        self.token_with(all)
    }

    /// The answer that made a session of `subject` for the web interface, and its cookie.
    pub(super) async fn web_made(&self, subject: &str) -> (Answered, String) {
        let token = self.web_token(subject, json!({}));
        let told = self.send(web_exchange(&token, Some(SIGN_IN))).await;
        assert_eq!(told.0, 201, "{}", told.2);
        let set = told.1[header::SET_COOKIE].to_str().unwrap();
        let cookie = set.split(';').next().unwrap().to_owned();
        (told, cookie)
    }

    /// The cookie of a new session of `subject`.
    pub(super) async fn cookie(&self, subject: &str) -> String {
        self.web_made(subject).await.1
    }

    /// Stores a session of the web interface, of `ann`, made so many minutes `ago` for 15, with a token
    /// that was good for 10: its cookie.
    pub(super) async fn web_stored(&self, ago: u64) -> String {
        let minutes = |n: u64| Duration::from_secs(60 * n);
        let made = now() - minutes(ago);
        let person = torngat_iam::Person {
            owner: PersonOwner::Organization {
                name: acme(),
                uid: self.e.acme,
            },
            provider: Name::new("idp").unwrap(),
            provider_uid: IDP,
            subject: Subject::new("ann").unwrap(),
            groups: torngat_api::identity::Groups::NotStated,
            groups_are_names: true,
            until: made + minutes(10),
            super_admin: false,
        };
        let sign_in = torngat_iam::SignIn {
            person: &person,
            token_iat: made,
            provider_generation: 1,
            lasts: Some(minutes(15).try_into().unwrap()),
            renewable: false,
        };
        let web = Name::new("web").unwrap();
        let (token, session) = StoredSession::make(&sign_in, web, made).unwrap();
        let text = token.encode();
        let value = session.encode().unwrap().unwrap();
        self.e.put_raw(&key_of(&text), value).await;
        format!("{NAME}={}", *text)
    }

    /// Sets how long the organization lets such a session last.
    async fn web_lasts(&self, seconds: Value) -> (StatusCode, Value) {
        let change = json!({"spec": {"web_session_seconds": seconds}});
        self.e.by_key("PATCH", "/v1/orgs/acme", change).await
    }

    /// Asserts that a cookie from `origin` reads and writes nothing, that a page there signs nobody in,
    /// and that this holds nobody back.
    async fn refused_from(&self, origin: Option<&str>) {
        self.e.grant(&web(), "editor", "ann").await;
        let cookie = self.cookie("ann").await;
        let address = an_address();
        for _ in 0..=MAX_REFUSALS {
            for req in [
                get(WHOAMI, &cookie),
                cooked("POST", NEW_NETWORK, &cookie, network()),
                cooked("DELETE", CURRENT, &cookie, json!({})),
            ] {
                let (status, head, v) = self.send(sent_from(&address, from(origin, req))).await;
                assert_eq!(
                    (status.as_u16(), &v["error"]["message"]),
                    (403, &json!(OTHER))
                );
                assert_eq!(head["connection"], "close");
            }
        }
        let good = sent_from(&address, get(WHOAMI, &cookie));
        assert_eq!(self.send(good).await.0, 200);
        assert!(self.e.store.get(&at(NETWORK_KEY)).await.unwrap().is_none());
        let token = self.web_token("ann", json!({}));
        let (status, head, v) = self.send(web_exchange(&token, origin)).await;
        assert_eq!(
            (status.as_u16(), &v["error"]["message"]),
            (403, &json!(OTHER))
        );
        assert!(!head.contains_key(header::SET_COOKIE));
    }
}

/// The text of a session is in the cookie alone, and the cookie lasts as long as the session, which is
/// let in by it, to read and to write what is granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_web_exchange_answers_no_token_text() {
    let s = SignedIn::with_web().await;
    let ((_, head, v), cookie) = s.web_made("ann").await;
    let (_, text) = cookie.split_once('=').unwrap();
    assert!(SessionToken::parse(text).is_ok());
    assert!(!v.as_object().unwrap().contains_key("token"), "{v}");
    assert!(!v.to_string().contains(text.rsplit('.').next().unwrap()));
    assert_eq!(v["session"]["client"], "web");
    assert_eq!(v["who"]["until"], v["session"]["expire_time"]);
    let left = seconds_left(&v);
    assert!((3590..=3600).contains(&left), "{left}");
    let set = format!("{NAME}={text}; Max-Age={left}; Path=/; Secure; HttpOnly; SameSite=Strict");
    assert_eq!(head[header::SET_COOKIE], set);
    assert_eq!(head[header::CACHE_CONTROL], "no-store");

    let (status, _, who) = s.send(get(WHOAMI, &cookie)).await;
    assert_eq!((status.as_u16(), &who["subject"]), (200, &json!("ann")));
    assert_eq!(s.send(get(NETWORKS, &cookie)).await.0, 403);
    s.e.grant(&web(), "editor", "ann").await;
    let new = cooked("POST", NEW_NETWORK, &cookie, network());
    let (status, head, v) = s.send(new).await;
    assert_eq!(status, 200, "{v}");
    assert!(!head.contains_key(header::SET_COOKIE));
    s.end().await;
}

/// What is copied out of a browser opens nothing by hand, and the session of the command line opens
/// nothing in a cookie. Each is the answer to no credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_session_is_no_bearer() {
    let s = SignedIn::with_web().await;
    let nobody = nothing(&s).await;
    let cookie = s.cookie("ann").await;
    let (_, text) = cookie.split_once('=').unwrap();
    let cli = s.signed("ann").await;
    for uri in [WHOAMI, NETWORKS, CURRENT] {
        let (status, _, v) = s.get(uri, text).await;
        assert_eq!((status.as_u16(), &v), (401, &nobody), "{uri}");
        let (status, _, v) = s.send(get(uri, &format!("{NAME}={cli}"))).await;
        assert_eq!((status.as_u16(), &v), (401, &nobody), "{uri}");
    }
    assert_eq!(s.send(get(WHOAMI, &cookie)).await.0, 200);
    assert_eq!(s.get(WHOAMI, &cli).await.0, 200);
    s.end().await;
}

/// The cookie is looked at last: beside a key or an `Authorization`, good or not, it is nothing. It is
/// no credential at the exchange, on another listener than that for browsers, nor where there is no web
/// interface; and nothing but a session is one in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_is_no_other_kind_s_credential() {
    let mut s = SignedIn::with_app().await;
    let without = s.app.clone();
    s.opens_to_browsers().await;
    let cookie = s.cookie("ann").await;
    let add = |mut req: Request<Body>| {
        let cookie = HeaderValue::from_str(&cookie).unwrap();
        req.headers_mut().insert(header::COOKIE, cookie);
        let mut req = from(Some(APP), req);
        req.extensions_mut().insert(Listener::Network);
        req
    };
    let at_browsers = |mut req: Request<Body>| {
        req.extensions_mut().insert(Listener::Browsers);
        req
    };
    let (status, _, v) = s.send(add(by(1, "GET", WHOAMI, json!(null)))).await;
    assert_eq!(
        (status.as_u16(), &v["kind"]),
        (200, &json!("service_account"))
    );
    assert_eq!(s.send(add(by(9, "GET", WHOAMI, json!(null)))).await.0, 401);
    let bob = s.signed("bob").await;
    let (_, _, v) = s.send(add(request("GET", WHOAMI, &bob, json!(null)))).await;
    assert_eq!(v["subject"], "bob");
    // Where the cookie is a credential it does not stand in for another one beside it either.
    for req in [
        by(1, "GET", WHOAMI, json!(null)),
        by(9, "GET", WHOAMI, json!(null)),
        request("GET", WHOAMI, &bob, json!(null)),
    ] {
        assert_eq!(s.send(at_browsers(add(req))).await.0, 401);
    }
    for sent in ["", "Bearer ", "Bearer x.y.z", "Basic YTpi"] {
        let mut req = get(WHOAMI, &cookie);
        let sent = HeaderValue::from_str(sent).unwrap();
        req.headers_mut().insert(header::AUTHORIZATION, sent);
        assert_eq!(s.send(req).await.0, 401);
    }

    let asked = json!({"grant": "provider_token", "client": "web"});
    let exchange = cooked("POST", SESSIONS, &cookie, asked);
    assert_eq!(s.send(from(Some(SIGN_IN), exchange)).await.0, 401);
    for elsewhere in [Listener::Loopback, Listener::Network] {
        let mut req = get(WHOAMI, &cookie);
        req.extensions_mut().insert(elsewhere);
        let (status, head, _) = s.send(req).await;
        assert_eq!(status, 401, "{elsewhere:?}");
        assert!(!head.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
    let told = without.oneshot(get(WHOAMI, &cookie)).await.unwrap();
    assert_eq!(told.status(), 401);
    for value in ["", "x", &s.token("ann"), &s.web_token("ann", json!({}))] {
        let told = s.send(get(WHOAMI, &format!("{NAME}={value}"))).await;
        assert_eq!(told.0, 401, "{value}");
    }
    assert_eq!(s.send(get(WHOAMI, &cookie)).await.0, 200);
    s.end().await;
}

/// The gate takes every `Cookie` header off, before anything is judged, and nothing else of the API reads
/// one.
#[test]
fn the_cookie_header_is_taken_off_every_request() {
    let mut headers = HeaderMap::new();
    for one in ["a=1", "b=2; c=3"] {
        headers.append(header::COOKIE, HeaderValue::from_static(one));
    }
    let _taken = crate::web::take_cookies(&mut headers);
    assert!(headers.is_empty());

    let gate = include_str!("../../../auth.rs");
    let (_, takes) = gate.split_once("\nfn credential(").unwrap();
    let taking = "let cookies = take_cookies(req.headers_mut());";
    let (before, _) = takes.split_once(taking).unwrap();
    assert!(
        !before.contains("return") && !before.contains(" if "),
        "{before}"
    );
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut dirs, mut named) = (vec![src.clone()], Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let at = path.strip_prefix(&src).unwrap().to_str().unwrap();
            if path.is_dir() {
                dirs.push(path);
            } else if !at.starts_with("load/tests") {
                let text = std::fs::read_to_string(&path).unwrap();
                let reads = text.contains("header::COOKIE") || text.contains("\"cookie\"");
                named.extend(reads.then(|| at.to_owned()));
            }
        }
    }
    assert_eq!(named, ["web.rs"]);
}

/// Two of the same name: which one is the browser's own is not to be told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_name_twice_is_refused() {
    let s = SignedIn::with_web().await;
    let nobody = nothing(&s).await;
    let (ann, eve) = (s.cookie("ann").await, s.cookie("eve").await);
    for both in [
        format!("{ann}; {eve}"),
        format!("{eve};{ann}"),
        format!("{ann}; {ann}"),
        format!("{NAME}=x; {ann}"),
    ] {
        let (status, _, v) = s.send(get(WHOAMI, &both)).await;
        assert_eq!((status.as_u16(), &v), (401, &nobody));
    }
    // In two headers, as HTTP/2 may send them.
    let mut two = get(WHOAMI, &ann);
    let eve = HeaderValue::from_str(&eve).unwrap();
    two.headers_mut().append(header::COOKIE, eve);
    assert_eq!(s.send(two).await.0, 401);
    // Beside others, it is the one.
    let more = format!("a=b; {ann}; {NAME}2=x; __Host-torngat-session-beta=y");
    assert_eq!(s.send(get(WHOAMI, &more)).await.0, 200);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_counts_only_under_its_organization_s_path() {
    let s = SignedIn::with_web().await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let nobody = nothing(&s).await;
    let ann = s.cookie("ann").await;
    let (_, text) = ann.split_once('=').unwrap();
    let of_beta = format!("__Host-torngat-session-beta={text}");
    for (uri, cookie) in [
        ("/v1/orgs/beta/whoami", &ann),
        ("/v1/orgs/beta/whoami", &of_beta),
        (WHOAMI, &of_beta),
        ("/v1/roles", &ann),
    ] {
        let (status, _, v) = s.send(get(uri, cookie)).await;
        assert_eq!((status.as_u16(), &v), (401, &nobody), "{uri}");
    }
    assert_eq!(s.send(get(WHOAMI, &ann)).await.0, 200);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_origin_is_refused() {
    let s = SignedIn::with_web().await;
    s.refused_from(None).await;
    s.end().await;
}

/// A page under the same domain has the browser send the cookie: its origin says that it is another.
/// So does the sign-in's own, at anything but the exchange, and the application's at the exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_origin_is_refused() {
    let s = SignedIn::with_web().await;
    for other in [SIBLING, "https://console.example:8443"] {
        s.refused_from(Some(other)).await;
    }
    let cookie = s.cookie("ann").await;
    let of_sign_in = from(Some(SIGN_IN), get(WHOAMI, &cookie));
    assert_eq!(s.send(of_sign_in).await.0, 403);
    let mut two = get(WHOAMI, &cookie);
    let other = HeaderValue::from_static(SIBLING);
    two.headers_mut().append(header::ORIGIN, other);
    assert_eq!(s.send(two).await.0, 403);
    let token = s.web_token("ann", json!({}));
    assert_eq!(s.send(web_exchange(&token, Some(APP))).await.0, 403);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_null_origin_is_refused() {
    let s = SignedIn::with_web().await;
    s.refused_from(Some("null")).await;
    s.end().await;
}

/// Whoever is refused, for where they ask from or for their cookie, has none of their body read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_cookie_caller_s_body_is_not_read() {
    let s = SignedIn::with_web().await;
    let cookie = s.cookie("ann").await;
    let gone = guess(&cookie, 0);
    for (origin, cookie, want) in [(SIBLING, &cookie, 403), (APP, &gone, 401)] {
        let read = Arc::new(Semaphore::new(0));
        let begun = read.clone();
        let mut req = cooked("POST", NEW_NETWORK, cookie, json!(null));
        *req.body_mut() = Body::from_stream(futures_util::stream::once(async move {
            begun.add_permits(1);
            std::future::pending::<Result<axum::body::Bytes, std::io::Error>>().await
        }));
        assert_eq!(s.send(from(Some(origin), req)).await.0, want);
        assert_eq!(read.available_permits(), 0, "{want}");
    }
    s.end().await;
}

/// A token stolen from the web interface's sign-in makes no session whose text can be carried away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_token_is_refused_for_the_cli() {
    let s = SignedIn::with_web().await;
    let token = s.web_token("ann", json!({}));
    for asked in [exchange(&token), from(Some(SIGN_IN), exchange(&token))] {
        let (status, _, v) = s.send(asked).await;
        assert_eq!(status, 400, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains("another kind of client"), "{said}");
    }
    assert!(s.e.store.get(&at(COUNT_KEY)).await.unwrap().is_none());
    assert_eq!(s.exchange(&s.token("ann")).await.0, 201);
    s.end().await;
}

/// A token of another program's sign-in makes none of the web interface, also from its own page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_without_the_web_nonce_makes_no_web_session() {
    let s = SignedIn::with_web().await;
    for nonce in [
        json!(null),
        json!("abc"),
        json!("torngatw2.abc"),
        json!(["torngatw1."]),
    ] {
        let token = s.token_with(json!({"nonce": nonce}));
        let (status, head, v) = s.send(web_exchange(&token, Some(SIGN_IN))).await;
        assert_eq!(status, 400, "{nonce}: {v}");
        assert!(!head.contains_key(header::SET_COOKIE));
    }
    assert!(s.e.store.get(&at(COUNT_KEY)).await.unwrap().is_none());
    s.end().await;
}

/// It lasts as long as its organization says from the token's issue, whatever the token's own end, so that
/// the same token again makes none that ends later; then it is over, in its cookie too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_session_ends_after_its_organization_s_length() {
    let s = SignedIn::with_web().await;
    for (says, lasts) in [
        (json!(900), 900),
        (json!(86_400), 86_400),
        (json!(null), 3600),
    ] {
        let (status, v) = s.web_lasts(says.clone()).await;
        assert_eq!(status, 200, "{v}");
        let ((_, _, v), _) = s.web_made("ann").await;
        let left = seconds_left(&v);
        assert!((lasts - 10..=lasts).contains(&left), "{says}: {left}");
    }
    for bad in [899, 86_401] {
        assert_eq!(s.web_lasts(json!(bad)).await.0, 400, "{bad}");
    }
    assert_eq!(s.web_lasts(json!(86_400)).await.0, 200);
    let iat = now().unix_timestamp() - 3000;
    let token = s.web_token("ann", json!({"iat": iat}));
    let (_, _, v) = s.send(web_exchange(&token, Some(SIGN_IN))).await;
    let left = seconds_left(&v);
    assert!((83_390..=83_400).contains(&left), "{left}");
    // A minute more than the token's age: time for a slow machine.
    assert_eq!(s.web_lasts(json!(3060)).await.0, 200);
    let (_, _, v) = s.send(web_exchange(&token, Some(SIGN_IN))).await;
    assert_eq!(v["session"]["expire_time"], time_of(iat + 3060), "{v}");
    assert_eq!(s.web_lasts(json!(900)).await.0, 200);
    let (status, _, v) = s.send(web_exchange(&token, Some(SIGN_IN))).await;
    assert_eq!(
        (status.as_u16(), reason(&v)),
        (401, &json!("TOKEN_EXPIRED"))
    );

    let (status, _, v) = s.send(get(WHOAMI, &s.web_stored(16).await)).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    let going = s.web_stored(14).await;
    assert_eq!(s.send(get(WHOAMI, &going)).await.0, 200, "its token ended");
    s.end().await;
}

/// Neither later nor sooner: a new length is for the sign-ins after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_length_moves_no_session_s_end() {
    let s = SignedIn::with_web().await;
    let ((_, _, made), cookie) = s.web_made("ann").await;
    for says in [900, 86_400] {
        assert_eq!(s.web_lasts(json!(says)).await.0, 200);
        let (status, _, v) = s.send(get(CURRENT, &cookie)).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["expire_time"], made["session"]["expire_time"], "{says}");
    }
    s.end().await;
}

/// A website can have a browser sign in again without asking: that ends sessions of a browser, never
/// those of the command line. Who has eight of these is told so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_sign_in_ends_no_other_kind_s_session() {
    let s = SignedIn::with_web().await;
    let mut cli = Vec::new();
    for _ in 0..7 {
        cli.push(s.signed("ann").await);
    }
    let first = s.cookie("ann").await;
    let second = s.cookie("ann").await;
    assert_eq!(s.send(get(WHOAMI, &first)).await.0, 401);
    assert_eq!(s.send(get(WHOAMI, &second)).await.0, 200);
    for text in &cli {
        assert_eq!(s.get(WHOAMI, text).await.0, 200);
    }
    // One of the command line ends the oldest of any kind, as before.
    for _ in 0..8 {
        cli.push(s.signed("ann").await);
    }
    assert_eq!(s.send(get(WHOAMI, &second)).await.0, 401);
    let token = s.web_token("ann", json!({}));
    let (status, head, v) = s.send(web_exchange(&token, Some(SIGN_IN))).await;
    assert_eq!(
        (status.as_u16(), reason(&v)),
        (429, &json!(PERSON_SESSIONS_FULL))
    );
    assert!(!head.contains_key("retry-after") && !head.contains_key(header::SET_COOKIE));
    for text in &cli[7..] {
        assert_eq!(s.get(WHOAMI, text).await.0, 200);
    }
    // One signed out of makes a place.
    let out = request("DELETE", CURRENT, &cli[14], json!({}));
    assert_eq!(s.send(out).await.0, 200);
    s.cookie("ann").await;
    s.end().await;
}

/// A page that is left open goes on asking after its session's end: nobody behind its address pays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_session_costs_its_address_nothing() {
    let s = SignedIn::with_web().await;
    let over = s.web_stored(16).await;
    let address = an_address();
    for n in 0..2 * MAX_REFUSALS {
        let (status, _, v) = s.send(sent_from(&address, get(WHOAMI, &over))).await;
        let told = (status.as_u16(), reason(&v));
        assert_eq!(told, (401, &json!(SESSION_ENDED)), "{n}");
    }
    let good = get(WHOAMI, &s.cookie("ann").await);
    assert_eq!(s.send(sent_from(&address, good)).await.0, 200);
    s.end().await;
}

/// One that was signed out elsewhere, or removed, is nobody's: a page that goes on sending it counts
/// once. Each other guess counts too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gone_session_is_counted_once() {
    let s = SignedIn::with_web().await;
    let (gone, good) = (s.cookie("ann").await, s.cookie("ann").await);
    let (status, _, v) = s.send(cooked("DELETE", CURRENT, &gone, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    let address = an_address();
    let ask = async |cookie: &str| s.send(sent_from(&address, get(WHOAMI, cookie))).await.0;
    for n in 0..3 * MAX_REFUSALS {
        assert_eq!(ask(&gone).await, 401, "{n}");
    }
    assert_eq!(ask(&good).await, 200);
    for n in 1..MAX_REFUSALS {
        assert_eq!(ask(&guess(&good, n)).await, 401, "{n}");
    }
    assert_eq!(ask(&good).await, 429);
    s.end().await;
}

/// A browser drops its cookie as the session ends, and a page left open asks on with nothing: nobody
/// behind its address pays, on any path. A wrong credential counts as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_sends_no_credential_holds_nobody_back() {
    let s = SignedIn::with_web().await;
    let nobody = nothing(&s).await;
    let (cookie, cli) = (s.cookie("ann").await, s.signed("ann").await);
    let address = an_address();
    let ask = async |from: &Limited, req| s.send(sent_from(from, req)).await;
    // The cookies of others are none of this organization.
    let bare = |uri: &str| get(uri, "a=b; __Host-torngat-session-beta=x");
    for n in 0..2 * MAX_REFUSALS {
        for uri in [WHOAMI, NETWORKS, "/v1/platform/organizations", "/no"] {
            let mut without = bare(uri);
            without.headers_mut().remove(header::COOKIE);
            for req in [bare(uri), without] {
                let (status, _, v) = ask(&address, req).await;
                assert_eq!((status.as_u16(), &v), (401, &nobody), "{n} {uri}");
            }
        }
    }
    // Nor does a session's cookie where none is looked at.
    let console = "/v1/orgs/acme/projects/web/instances/vm-1/console";
    let without_web = customers(&s.e.st, &s.keys);
    for n in 0..2 * MAX_REFUSALS {
        let exchange = cooked("POST", SESSIONS, &cookie, json!({}));
        let unknown = "/v1/orgs/acme/no";
        for req in [exchange, get(console, &cookie), get(unknown, &cookie)] {
            assert_eq!(ask(&address, req).await.0, 401, "{n}");
        }
        let req = sent_from(&address, get(WHOAMI, &cookie));
        let told = without_web.clone().oneshot(req).await.unwrap();
        assert_eq!(told.status(), 401, "{n}");
    }
    assert_eq!(ask(&address, get(WHOAMI, &cookie)).await.0, 200);
    let by_hand = request("GET", WHOAMI, &cli, json!(null));
    assert_eq!(ask(&address, by_hand).await.0, 200);

    // What is sent as a credential, and is none.
    for in_cookie in [true, false] {
        let address = an_address();
        for n in 0..MAX_REFUSALS {
            let wrong = match in_cookie {
                true => get(WHOAMI, &format!("{NAME}=x")),
                false => request("GET", WHOAMI, "x.y.z", json!(null)),
            };
            assert_eq!(ask(&address, wrong).await.0, 401, "{n}");
        }
        for held_back in [get(WHOAMI, &cookie), bare(WHOAMI)] {
            assert_eq!(ask(&address, held_back).await.0, 429);
        }
    }
    s.end().await;
}

/// A late answer to an old request must not take away the cookie of a newer sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookies_are_cleared_at_sign_out_alone() {
    let s = SignedIn::with_web().await;
    let cookie = s.cookie("ann").await;
    let cli = s.signed("ann").await;
    let (status, head, v) = s.send(request("DELETE", CURRENT, &cli, json!({}))).await;
    assert_eq!((status.as_u16(), v), (200, json!({})));
    assert!(!head.contains_key(header::SET_COOKIE), "it has no cookie");
    let (status, head, v) = s.send(cooked("DELETE", CURRENT, &cookie, json!({}))).await;
    assert_eq!((status.as_u16(), v), (200, json!({})));
    let clear = format!("{NAME}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict");
    assert_eq!(head[header::SET_COOKIE], clear);
    let over = s.web_stored(16).await;
    for (method, cookie) in [("GET", &cookie), ("DELETE", &cookie), ("GET", &over)] {
        let (status, head, _) = s.send(cooked(method, CURRENT, cookie, json!({}))).await;
        assert_eq!(status, 401);
        assert!(!head.contains_key(header::SET_COOKIE));
    }
    s.end().await;
}

/// The pages read every answer to them, also one that the gate gives, and no other page reads any.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_answer_to_the_application_carries_its_origin() {
    let mut s = SignedIn::with_web().await;
    let cookie = s.cookie("ann").await;
    let read_by = |head: &HeaderMap, origin: &str| {
        assert_eq!(head[header::ACCESS_CONTROL_ALLOW_ORIGIN], origin);
        assert_eq!(head[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(head[header::ACCESS_CONTROL_EXPOSE_HEADERS], "retry-after");
        assert_eq!(head[header::VARY], "origin");
        assert_eq!(head[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
    };
    let address = an_address();
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..2 * MAX_REFUSALS {
        let guess = get(WHOAMI, &guess(&cookie, n));
        let (status, head, _) = s.send(sent_from(&address, guess)).await;
        read_by(&head, APP);
        seen.insert(status.as_u16());
    }
    let odd = "/v1/orgs/acme/projects/Not%20A/networks";
    for uri in [WHOAMI, NETWORKS, odd, "/no"] {
        let (status, head, _) = s.send(get(uri, &cookie)).await;
        read_by(&head, APP);
        seen.insert(status.as_u16());
    }
    let ((_, head, _), _) = s.web_made("ann").await;
    read_by(&head, SIGN_IN);

    for origin in [Some(SIBLING), Some("null"), None] {
        let (_, head, _) = s.send(from(origin, get(WHOAMI, &cookie))).await;
        assert!(!head.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(!head.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
        assert_eq!(head[header::VARY], "origin");
    }

    // Off the leader the cookie cannot be judged.
    let peer = Name::new("other").unwrap();
    let peer = (peer, "192.0.2.7:7000".parse().unwrap());
    s.e.st.leader = Leader::new(Sees(Some(2)), Arc::new(move |_| Some(peer.clone())));
    s.e.st.current = Current::new(Sees(Some(2)));
    assert!(s.e.st.current.read_from(Arc::new(Applied)));
    s.app = web_app(&s.e.st, &s.keys);
    let (status, head, _) = s.send(get(NETWORKS, &cookie)).await;
    read_by(&head, APP);
    assert_eq!(head["retry-after"], "1");
    seen.insert(status.as_u16());
    let seen: Vec<_> = seen.into_iter().collect();
    assert_eq!(seen, [200, 400, 401, 403, 429, 503]);
    s.end().await;
}

/// A browser's question is answered to anybody, before who asks is known: the same for what is there
/// and what is not, and without a word of what a path takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_preflight_names_nothing() {
    let s = SignedIn::with_web().await;
    let ask = async |uri: &str, origin: &str| {
        let mut req = from(Some(origin), request("OPTIONS", uri, "", json!(null)));
        req.headers_mut().remove(header::AUTHORIZATION);
        let wants = HeaderValue::from_static("DELETE");
        req.headers_mut()
            .insert(header::ACCESS_CONTROL_REQUEST_METHOD, wants);
        let (status, mut head, v) = s.send(req).await;
        // Of a `204` it is not sent.
        head.remove(header::CONTENT_LENGTH);
        (status, head, v)
    };
    let known = ask(WHOAMI, APP).await;
    assert_eq!((known.0.as_u16(), &known.2), (204, &json!(null)));
    let want = [
        ("access-control-allow-credentials", "true"),
        (
            "access-control-allow-headers",
            "authorization, content-type",
        ),
        (
            "access-control-allow-methods",
            "GET, POST, PUT, PATCH, DELETE",
        ),
        ("access-control-allow-origin", APP),
        ("access-control-max-age", "600"),
        ("allow", "GET, POST, PUT, PATCH, DELETE"),
        ("strict-transport-security", "max-age=31536000"),
        ("vary", "origin"),
    ];
    assert_eq!(known.1.len(), want.len(), "{:?}", known.1);
    for (name, value) in want {
        assert_eq!(known.1[name], value);
    }
    let none = "/v1/orgs/none/whoami";
    for uri in [NETWORKS, none, "/v1/platform/organizations", "/no"] {
        assert_eq!(ask(uri, APP).await, known, "{uri}");
    }
    let other = ask(WHOAMI, SIBLING).await;
    assert_eq!(ask("/no", SIBLING).await, other);
    let (status, head, _) = other;
    assert_eq!((status.as_u16(), head.len()), (204, 3), "{head:?}");
    // An OPTIONS that is no such question is a request as any other.
    let plain = from(Some(APP), request("OPTIONS", WHOAMI, "", json!(null)));
    assert_eq!(s.send(plain).await.0, 401);
    s.end().await;
}

/// A change of its provider's settings ends a session of the web interface as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_session_ends_with_its_provider_s_settings() {
    let s = SignedIn::with_web().await;
    let cookie = s.cookie("ann").await;
    assert_eq!(s.send(get(WHOAMI, &cookie)).await.0, 200);
    s.change(|r| r["spec"]["max_token_age_seconds"] = json!(7200))
        .await;
    let (status, _, v) = s.send(get(WHOAMI, &cookie)).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    s.end().await;
}

/// A console has no way for a browser yet: the cookie is none there. The rest of the project is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_takes_no_cookie() {
    let s = SignedIn::with_web().await;
    s.e.grant(&web(), "admin", "ann").await;
    let cookie = s.cookie("ann").await;
    let console = "/v1/orgs/acme/projects/web/instances/vm-1/console";
    let (status, _, v) = s.send(get(console, &cookie)).await;
    assert_eq!((status.as_u16(), v), (401, nothing(&s).await));
    assert_eq!(s.send(get(WEB, &cookie)).await.0, 200);
    s.end().await;
}

/// One door for each credential. For browsers a session's cookie, and at the exchange a provider's token
/// from the page of the sign-in; everything else is there what no credential is, a good one too, and
/// makes no session. On the network listener a page is told nothing that it could read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_credential_has_one_door() {
    let mut s = SignedIn::with_app().await;
    s.opens_to_browsers().await;
    let nobody = nothing(&s).await;
    let (cookie, cli) = (s.cookie("ann").await, s.signed("ann").await);
    let at_browsers = |mut req: Request<Body>| {
        req.extensions_mut().insert(Listener::Browsers);
        req
    };
    let bearer = || request("GET", WHOAMI, &cli, json!(null));
    let account = || by(1, "GET", WHOAMI, json!(null));
    let administrator = || {
        let mut req = request("GET", WHOAMI, "", json!(null));
        req.headers_mut().remove(header::AUTHORIZATION);
        let key = testing::proved(Some(testing::admin_key().1));
        req.extensions_mut().insert(key);
        req
    };
    // An administrator's key has none here: it is known on the network listener, and refused.
    for (credential, req, there) in [
        ("a session", &bearer as &dyn Fn() -> Request<Body>, 200),
        ("a service account's key", &account, 200),
        ("an administrator's key", &administrator, 403),
    ] {
        assert_eq!(s.send(req()).await.0, there, "{credential}");
        for req in [at_browsers(req()), from(Some(APP), req())] {
            let (status, _, v) = s.send(req).await;
            assert_eq!((status.as_u16(), &v), (401, &nobody), "{credential}");
        }
    }
    assert_eq!(s.send(get(WHOAMI, &cookie)).await.0, 200);

    // The exchange: of the command line's token there none, from no page and from ours neither.
    for origin in [None, Some(APP), Some(SIGN_IN)] {
        let told = s.send(from(origin, exchange(&s.token("bob")))).await;
        let want = if origin == Some(SIGN_IN) { 400 } else { 403 };
        assert_eq!(told.0, want, "{origin:?}: {}", told.2);
    }
    // And of a page's none on the network listener.
    let mut page = web_exchange(&s.web_token("bob", json!({})), Some(SIGN_IN));
    page.extensions_mut().insert(Listener::Network);
    let (status, head, _) = s.send(page).await;
    assert_eq!(status, 403);
    assert!(!head.contains_key(header::SET_COOKIE));

    let mut asks = from(Some(APP), request("OPTIONS", WHOAMI, "", json!(null)));
    asks.headers_mut().remove(header::AUTHORIZATION);
    let wants = HeaderValue::from_static("GET");
    asks.headers_mut()
        .insert(header::ACCESS_CONTROL_REQUEST_METHOD, wants);
    asks.extensions_mut().insert(Listener::Network);
    let (status, head, _) = s.send(asks).await;
    assert_eq!(status, 401);
    for told in [
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::STRICT_TRANSPORT_SECURITY,
        header::VARY,
    ] {
        assert!(!head.contains_key(&told), "{told}");
    }
    s.end().await;
}

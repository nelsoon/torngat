//! Sessions: the real binary with a session file, against a double of the API and one of a person's
//! identity provider, both over TLS on loopback.

use std::collections::HashMap;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::response::IntoResponse as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_oidc::testing::Double;

use super::*;

#[path = "login.rs"]
mod login;

const PROJECTS: &str = "/v1/orgs/acme/projects";
const WHOAMI: &str = "/v1/orgs/acme/whoami";
/// What the API answers to anything but `whoami`.
const OBJECT: &str = r#"{"metadata": {"etag": "1"}, "spec": {}}"#;
/// A command of two requests: it reads the object, then changes it on the etag read.
const READ_THEN_CHANGE: [&str; 3] = ["provider", "enable", "acme/web"];
const REFRESH: &str = "refresh-secret+1/=";

#[derive(Default)]
struct State {
    /// The tokens the API takes, and until when.
    takes: HashMap<String, OffsetDateTime>,
    /// After how many requests it takes none of them any more; 0: never.
    ends_after: usize,
    /// What the API got: the method and path, the token, and whether a certificate was proved.
    api: Vec<(String, String, bool)>,
    /// The API holds its answers, but `whoami`'s.
    holds: bool,
    /// What the provider answers, after a wait and once it does not hold (renewals); and to the
    /// next ones.
    renewal: (u16, Value),
    next: Option<Value>,
    wait: Duration,
    hold: bool,
    /// The documents the provider serves.
    documents: HashMap<String, Value>,
    /// The forms the provider got.
    forms: Vec<String>,
}

struct Signed {
    e: Env,
    api: String,
    idp: Double,
    endpoint: String,
    state: Arc<Mutex<State>>,
}

fn ahead(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::seconds(seconds)
}

impl Signed {
    /// The two doubles, a session `acme` whose token the API takes for `seconds` more, and no key
    /// file at the default place.
    async fn new(seconds: i64) -> Self {
        let e = Env::new().await;
        let state = Arc::new(Mutex::new(State::default()));
        let api = serve_double(&e, api_double(state.clone())).await;
        // The provider's certificate, of a CA of its own that `SSL_CERT_FILE` makes the system's.
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap().pem();
        std::fs::write(e.dir.path().join("idp-ca.pem"), ca).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        let leaf = leaf.signed_by(&key, &issuer).unwrap().pem();
        let (seen, key) = (state.clone(), key.serialize_pem());
        let served = state.clone();
        let documents = move |req: Request| async move {
            let s = served.lock().unwrap();
            let document = s.documents.get(req.uri().path()).cloned();
            document.map(axum::Json).ok_or(StatusCode::NOT_FOUND)
        };
        let app = axum::Router::new().fallback(documents).route(
            "/token",
            axum::routing::post(move |form: String| async move {
                let (status, answer, wait, hold) = {
                    let mut s = seen.lock().unwrap();
                    let hold = form.starts_with("grant_type=refresh_token");
                    s.forms.push(form);
                    let answer = (s.renewal.0, s.renewal.1.clone(), s.wait, hold);
                    if let Some(next) = s.next.take() {
                        s.renewal.1 = next;
                    }
                    answer
                };
                tokio::time::sleep(wait).await;
                while hold && seen.lock().unwrap().hold {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                (StatusCode::from_u16(status).unwrap(), axum::Json(answer))
            }),
        );
        let idp = serve_app(app, Listener::Loopback, leaf.as_bytes(), key.as_bytes()).await;
        let s = Self {
            e,
            api,
            idp: Double::start().await,
            endpoint: format!("{idp}/token"),
            state,
        };
        let token = s.token("1", "https://idp.test");
        s.state().takes.insert(token.clone(), ahead(seconds));
        std::fs::create_dir_all(s.path("")).unwrap();
        std::fs::set_permissions(s.path(""), Permissions::from_mode(0o700)).unwrap();
        s.keep(&s.session(&token, Some(ahead(seconds))));
        s
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// A token of `issuer` that ends in 12 hours, whatever the API says.
    fn token(&self, id: &str, issuer: &str) -> String {
        self.token_of("ada", id, issuer)
    }

    fn token_of(&self, subject: &str, id: &str, issuer: &str) -> String {
        self.idp.token(
            &json!({"iss": issuer, "aud": "torngat-cli", "sub": subject, "jti": id,
            "iat": ahead(0).unix_timestamp(), "exp": ahead(43_200).unix_timestamp()}),
        )
    }

    /// The provider answers the next renewals with `answer`.
    fn renews_with(&self, status: u16, answer: Value) {
        self.state().renewal = (status, answer);
    }

    /// The API takes a new token for an hour, which the provider gives with a new refresh token.
    fn renews(&self) -> String {
        let token = self.token("2", "https://idp.test");
        self.state().takes.insert(token.clone(), ahead(3600));
        self.renews_with(
            200,
            json!({"id_token": token, "refresh_token": "refresh-secret-2",
                "access_token": "access-secret", "token_type": "Bearer"}),
        );
        token
    }

    fn session(&self, token: &str, until: Option<OffsetDateTime>) -> Value {
        json!({"version": 1, "ca": kept_ca(&self.e.ca), "apis": [self.api], "organization": "acme", "issuer": "https://idp.test",
            "client_id": "torngat-cli", "token": token,
            "until": until.map(|u| u.format(&Rfc3339).unwrap()),
            "refresh": {"token": REFRESH, "token_endpoint": self.endpoint,
                "scopes": ["profile"]}})
    }

    fn path(&self, file: &str) -> PathBuf {
        let sessions = self.e.dir.path().join("home/.config/torngat/sessions");
        sessions.join(file)
    }

    fn keep(&self, session: &Value) {
        write_private(&self.path("acme.json"), session.to_string().as_bytes());
    }

    fn kept(&self) -> Value {
        let mode = std::fs::metadata(self.path("acme.json")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        serde_json::from_slice(&std::fs::read(self.path("acme.json")).unwrap()).unwrap()
    }

    /// Runs the binary with the session, no key file, and the provider's CA as the system's.
    async fn run(&self, args: &[&str]) -> Out {
        self.run_at(&self.api, args).await
    }

    async fn run_at(&self, api: &str, args: &[&str]) -> Out {
        checked_output(output(self.command(api, args)).await)
    }

    fn command(&self, api: &str, args: &[&str]) -> Command {
        let ca = self.e.dir.path().join(CA);
        let mut cmd = command(self.e.dir.path(), args, "", [api, api], Some(&ca));
        cmd.env_remove("TORNGAT_KEY_FILE")
            .env_remove("SSL_CERT_DIR")
            .env("SSL_CERT_FILE", self.e.dir.path().join("idp-ca.pem"));
        cmd
    }

    /// The tokens the API got since the last call.
    fn sent(&self) -> Vec<(String, String, bool)> {
        std::mem::take(&mut self.state().api)
    }
}

/// The certificate of `ca` as a session holds it.
fn kept_ca(ca: &torngat_pki::Ca) -> String {
    let ca = torngat_pki::pem_certs(ca.cert_pem().as_bytes()).unwrap();
    torngat_pki::cert_pem(&ca[0])
}

/// `o`, whose output holds no token: a JWT's header begins `eyJ`.
fn checked_output(o: Out) -> Out {
    for text in [&o.stdout, &o.stderr] {
        assert!(!text.contains("eyJ") && !text.contains("secret"), "{text}");
    }
    o
}

async fn serve_double(e: &Env, app: axum::Router) -> String {
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    serve_app(app, Listener::Loopback, chain, key).await
}

/// The API: `401` for a token it does not take, until when it takes one at `whoami`, else [`OBJECT`].
fn api_double(state: Arc<Mutex<State>>) -> axum::Router {
    let answer = |state: &Mutex<State>, req: &Request| {
        let mut s = state.lock().unwrap();
        let header = req.headers().get(AUTHORIZATION);
        let token = header.map_or("", |h| h.to_str().unwrap());
        let token = token.strip_prefix("Bearer ").unwrap_or("").to_owned();
        let key = req.extensions().get::<torngat_apiserver::ClientKey>();
        let proved = key.is_some_and(|k| k.0.is_some());
        let asked = format!("{} {}", req.method(), req.uri());
        s.api.push((asked, token.clone(), proved));
        if s.ends_after != 0 && s.api.len() > s.ends_after {
            s.takes.clear();
        }
        match s.takes.get(&token) {
            None => (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": {"code": 401, "message": "too old"}})),
            )
                .into_response(),
            Some(until) if req.uri().path() == WHOAMI => axum::Json(json!({"kind": "user",
                "subject": "ada", "until": until.format(&Rfc3339).unwrap()}))
            .into_response(),
            Some(_) => ([(CONTENT_TYPE, "application/json")], OBJECT).into_response(),
        }
    };
    axum::Router::new().fallback(move |req: Request| async move {
        let answer = answer(&state, &req);
        while req.uri().path() != WHOAMI && state.lock().unwrap().holds {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        answer
    })
}

/// Whether the program `pid` has the lock's file open: it holds the lock or waits for it.
fn has_lock(pid: u32) -> bool {
    let files = std::fs::read_dir(format!("/proc/{pid}/fd"));
    let mut files = files.into_iter().flatten().flatten();
    files.any(|f| std::fs::read_link(f.path()).is_ok_and(|to| to.ends_with("acme.lock")))
}

/// Waits until `done`.
async fn until(done: impl Fn() -> bool) {
    while !done() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_sends_its_token_without_a_certificate_and_to_its_organization_only() {
    let s = Signed::new(3600).await;
    let token = s.kept()["token"].as_str().unwrap().to_owned();
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["subject"], "ada");
    let whoami = ("GET /v1/orgs/acme/whoami".to_owned(), token.clone(), false);
    assert_eq!(s.sent(), std::slice::from_ref(&whoami));

    // The platform, another organization, one whose name begins the same: nothing is sent.
    for path in ["/v1/platform/nodes", "/v1/orgs", "/v1/orgs/acme2/projects"] {
        let o = s.run(&["api", "GET", path]).await;
        assert_eq!(o.code, 1);
        assert!(
            o.stderr.contains("of the organization acme"),
            "{}",
            o.stderr
        );
    }
    assert_eq!(s.sent(), []);

    // A key file at the default place is preferred, and the session if it is named: then no
    // certificate is proved.
    let key = s.path("../admin.pem");
    write_private(&key, testing::admin_key().0.as_bytes());
    s.run(&["whoami", "--organization", "acme"]).await;
    let by_key = ("GET /v1/orgs/acme/whoami".to_owned(), String::new(), true);
    assert_eq!(s.sent(), [by_key]);
    let o = s.run(&["--session", "acme", "whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(s.sent(), [whoami]);

    // Of several sessions, one is to be named.
    std::fs::remove_file(key).unwrap();
    std::fs::copy(s.path("acme.json"), s.path("work.json")).unwrap();
    let o = s.run(&["whoami"]).await;
    assert!(o.stderr.contains("(acme, work)"), "{}", o.stderr);
    assert_eq!(s.sent(), []);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_goes_only_to_the_verified_api_and_never_on_after_a_redirect() {
    let s = Signed::new(3600).await;
    let got = counter();
    let ca = torngat_pki::Ca::generate().unwrap();
    let other = ca.issue_server(torngat_pki::ServerRole::Api).unwrap();
    let key = other.key_pem.clone().unwrap();
    let other = counting(other.chain_pem.as_bytes(), key.as_bytes(), got.clone()).await;
    let o = s.run_at(&other, &["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);

    let asked = counter();
    let api = s.api.clone();
    let to: To = Arc::new(move |path| format!("{api}{path}"));
    let follower = redirector(&s.e, to, asked.clone()).await;
    let o = s.run_at(&follower, &["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("never sent on"), "{}", o.stderr);
    assert_eq!((count(&got), count(&asked), s.sent().len()), (0, 1, 0));
}

/// A controller that does not lead refuses a token before it reads the request: the client may see
/// its `503`, or only the end of the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_with_a_token_goes_on_after_a_reset_and_a_change_does_not() {
    let s = Signed::new(3600).await;
    let got = counter();
    let reset = unanswering(&s.e, got.clone()).await;
    let both = format!("{reset},{}", s.api);
    let o = s.run_at(&both, &["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!((count(&got), s.sent().len()), (1, 1));
    let o = s.run_at(&both, &["api", "DELETE", PROJECTS]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("may have been made"), "{}", o.stderr);
    assert_eq!((count(&got), s.sent().len()), (2, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_file_is_private_and_of_a_known_format() {
    let s = Signed::new(3600).await;
    let mode =
        |file: &str, mode| std::fs::set_permissions(s.path(file), Permissions::from_mode(mode));
    for (file, wide, right) in [("acme.json", 0o640, 0o600), ("", 0o755, 0o700)] {
        mode(file, wide).unwrap();
        let o = s.run(&["whoami"]).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains("open to other users"), "{}", o.stderr);
        mode(file, right).unwrap();
    }
    let good = s.kept();
    let changed = |field: &str, value: Value| {
        let mut session = good.clone();
        session[field] = value;
        session
    };
    let two = kept_ca(&s.e.ca) + &kept_ca(&torngat_pki::Ca::generate().unwrap());
    for (bad, why) in [
        (changed("version", json!(2)), "has format 2"),
        (changed("later", json!("secret")), "not a session file"),
        (changed("until", json!("secret")), "not a session file"),
        (json!("secret"), "not a session file"),
        (changed("ca", json!("secret")), "not a session file"),
        (changed("ca", json!("")), "not a session file"),
        (changed("ca", json!(two)), "not a session file"),
    ] {
        s.keep(&bad);
        let o = s.run(&["whoami"]).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(why), "{}", o.stderr);
    }
    assert_eq!(s.sent(), []);
    // One that cannot be used can still be removed.
    let o = s.run(&["logout"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!s.path("acme.json").exists());
    let o = s.run(&["--session", "acme", "logout"]).await;
    assert!(o.stderr.contains("there is no session"), "{}", o.stderr);
    // What a command cut short left is a session's too.
    write_private(&s.path("acme.new"), b"{}");
    let o = s.run(&["--session", "acme", "logout"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!s.path("acme.new").exists());
}

/// The token itself ends in 12 hours; the API takes it for 30 seconds more.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_renews_by_the_api_s_bound_not_the_token_s_end() {
    let s = Signed::new(30).await;
    let new = s.renews();
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let sent: Vec<_> = s
        .sent()
        .into_iter()
        .map(|(asked, t, _)| (asked, t))
        .collect();
    let asked = [WHOAMI, PROJECTS].map(|path| (format!("GET {path}"), new.clone()));
    assert_eq!(sent, asked);
    assert_eq!(
        s.state().forms,
        [
            "grant_type=refresh_token&refresh_token=refresh-secret%2B1%2F%3D\
             &client_id=torngat-cli&scope=profile%20openid"
        ]
    );
    let kept = s.kept();
    assert_eq!(kept["token"], new);
    assert_eq!(kept["refresh"]["token"], "refresh-secret-2");
    // The next command uses it as it is.
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_commands_at_once_renew_a_session_once() {
    let s = Signed::new(-5).await;
    s.renews();
    s.state().wait = Duration::from_millis(500);
    let get = ["api", "GET", PROJECTS];
    let (a, b, c) = tokio::join!(s.run(&get), s.run(&get), s.run(&get));
    for o in [a, b, c] {
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    assert_eq!(s.state().forms.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_does_not_bring_back_a_removed_session() {
    let s = Signed::new(-5).await;
    s.renews();
    s.state().hold = true;
    let logout = async {
        until(|| !s.state().forms.is_empty()).await;
        // The provider answers once the other command waits for the lock, or did not wait and ended.
        let mut other = s.command(&s.api, &["logout"]).spawn().unwrap();
        while !has_lock(other.id()) && other.try_wait().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        s.state().hold = false;
        tokio::task::spawn_blocking(move || other.wait().unwrap())
            .await
            .unwrap()
    };
    let (_, ended) = tokio::join!(s.run(&["api", "GET", PROJECTS]), logout);
    assert!(ended.success());
    assert!(!s.path("acme.json").exists() && !s.path("acme.new").exists());
}

/// A provider may take each refresh token once: the new one is kept though the API does not answer,
/// and the next command does not ask the provider again.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_refresh_token_is_kept_before_the_api_is_asked() {
    let s = Signed::new(-5).await;
    let new = s.renews();
    let o = s.run_at(&nowhere().await, &["whoami"]).await;
    assert_eq!(o.code, 1);
    let kept = s.kept();
    assert_eq!(kept["token"], new);
    assert_eq!(kept["refresh"]["token"], "refresh-secret-2");
    assert_eq!(kept["until"], Value::Null);
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_ne!(s.kept()["until"], Value::Null);
    assert_eq!(s.state().forms.len(), 1);
}

/// The old token is used while the API takes it, then the person is told to sign in: no loop.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_without_a_new_token_ends_in_sign_in_again_not_a_loop() {
    let s = Signed::new(30).await;
    let old = s.kept();
    // No sign-in token, or one of another issuer or person, which is not sent to the API.
    let foreign = s.token("3", "https://other.test");
    let bob = s.token_of("bob", "4", "https://idp.test");
    for answer in [
        json!({}),
        json!({"id_token": foreign}),
        json!({"id_token": bob}),
    ] {
        s.renews_with(200, answer);
        let o = s.run(&["api", "GET", PROJECTS]).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(s.kept(), old);
    }
    let token = old["token"].as_str().unwrap();
    assert!(s.sent().iter().all(|(_, sent, _)| sent == token));

    let ended = s.session(token, Some(ahead(-1)));
    s.keep(&ended);
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 4));

    // A failure of the provider's may pass; its refusal is final, and it is not asked again.
    for (status, error, asked) in [
        (503, "invalid_grant_secret", 5),
        (400, "invalid_grant", 6),
        (400, "invalid_grant", 6),
    ] {
        s.renews_with(status, json!({"error": error}));
        let o = s.run(&["api", "GET", PROJECTS]).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
        assert_eq!(s.state().forms.len(), asked, "{status} {error}");
    }
    assert_eq!(s.kept()["refresh"], Value::Null);
}

/// `refresh: null`: used until it ends, then only the person can go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_without_a_refresh_token_ends_with_its_token() {
    let s = Signed::new(30).await;
    let mut session = s.kept();
    session["refresh"] = Value::Null;
    s.keep(&session);
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    session["until"] = json!(ahead(-1).format(&Rfc3339).unwrap());
    s.keep(&session);
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("by this machine's clock"), "{}", o.stderr);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (1, 0));
}

/// The API takes tokens until times that this machine's clock has passed, as it does when that
/// clock is ahead: the command says so and works, each of its requests with one renewal in all.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_the_api_just_took_is_sent_whatever_the_clock_says() {
    let s = Signed::new(-7200).await;
    let new = s.renews();
    s.state().takes.insert(new.clone(), ahead(-3600));
    let o = s.run(&READ_THEN_CHANGE).await;
    assert!(o.stderr.contains("clock seems to be ahead"), "{}", o.stderr);
    let sent = s.sent();
    assert_eq!((o.code, sent.len()), (0, 3), "{}", o.stderr);
    assert!(sent.iter().all(|(_, token, _)| *token == new));
    assert_eq!(s.state().forms.len(), 1);
}

/// Each of two commands finds the other's token in the file, ended by the clock: it asks the API,
/// not the provider, before its next request.
#[tokio::test(flavor = "multi_thread")]
async fn two_commands_with_a_wrong_clock_do_not_renew_each_other_s_token() {
    let s = Signed::new(-7200).await;
    s.renews();
    let other = s.token("3", "https://idp.test");
    {
        let mut state = s.state();
        let first = state.renewal.1["id_token"].as_str().unwrap().to_owned();
        for token in [first, other.clone()] {
            state.takes.insert(token, ahead(-3600));
        }
        state.next = Some(json!({"id_token": other, "refresh_token": "refresh-secret-3"}));
        state.holds = true;
    }
    let reads = |n| {
        let api = &s.state().api;
        api.iter()
            .filter(|(asked, ..)| asked.ends_with("/web"))
            .count()
            == n
    };
    let second = async {
        until(|| reads(1)).await;
        let run = s.run(&READ_THEN_CHANGE);
        let go_on = async {
            until(|| reads(2)).await;
            s.state().holds = false;
        };
        tokio::join!(run, go_on).0
    };
    let (a, b) = tokio::join!(s.run(&READ_THEN_CHANGE), second);
    for o in [a, b] {
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stderr.matches("clock seems").count(), 1, "{}", o.stderr);
    }
    assert_eq!(s.state().forms.len(), 2);
}

/// Another cluster's operator gets neither the token nor, by refusing it, a fresh one.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_of_one_cluster() {
    let s = Signed::new(-5).await;
    s.renews();
    let other = Env::new().await;
    let api = serve_double(&other, api_double(s.state.clone())).await;
    let ca = other.dir.path().join(CA);
    let ca = ca.to_str().unwrap();
    for args in [["whoami"].as_slice(), &["api", "GET", PROJECTS]] {
        let args = [&["--ca-file", ca], args].concat();
        let o = s.run_at(&api, &args).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains("of another cluster"), "{}", o.stderr);
        assert!(o.stderr.contains("unset TORNGAT_CA_FILE"), "{}", o.stderr);
    }
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 0));
}

/// The server at the session's address is of another cluster than the certificate it holds: with a
/// token that lasts, and with one that would be renewed first.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_certificate_is_not_the_server_s_sends_no_token() {
    let s = Signed::new(3600).await;
    let other = torngat_pki::Ca::generate().unwrap();
    let mut session = s.kept();
    session["ca"] = json!(kept_ca(&other));
    // The one kept for the whole computer is right, and is not used.
    std::fs::write(s.path("../ca.pem"), s.e.ca.cert_pem()).unwrap();
    s.renews();
    for until in [3600, -5] {
        session["until"] = json!(ahead(until).format(&Rfc3339).unwrap());
        s.keep(&session);
        let mut cmd = s.command("", &["whoami"]);
        for own in ["TORNGAT_API", "TORNGAT_PLATFORM_API", "TORNGAT_CA_FILE"] {
            cmd.env_remove(own);
        }
        let o = checked_output(output(cmd).await);
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains("TLS with"), "{}", o.stderr);
        assert!(o.stderr.contains("ask your operator"), "{}", o.stderr);
        assert_eq!(s.sent(), []);
    }
}

/// Of a key file and a session, the option goes before the variable.
#[tokio::test(flavor = "multi_thread")]
async fn an_option_goes_before_a_variable() {
    let s = Signed::new(3600).await;
    let key = s.path("../key.pem");
    write_private(&key, testing::admin_key().0.as_bytes());
    let key = key.to_str().unwrap();
    let who = ["whoami", "--organization", "acme"];
    let run = async |options: &[&str], variable: Option<(&str, &str)>| {
        let mut cmd = s.command(&s.api, &[who.as_slice(), options].concat());
        cmd.envs(variable);
        checked_output(output(cmd).await)
    };
    let session = Some(("TORNGAT_SESSION", "acme"));
    let o = run(&["--key-file", key], session).await;
    assert_eq!(o.code, 1, "the double takes no key: {}", o.stdout);
    assert!(
        s.sent()
            .iter()
            .all(|(_, token, key)| token.is_empty() && *key)
    );
    let o = run(&["--session", "acme"], Some(("TORNGAT_KEY_FILE", key))).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        s.sent()
            .iter()
            .all(|(_, token, key)| !token.is_empty() && !key)
    );

    let o = run(&["--session", "acme", "--key-file", key], None).await;
    assert!(o.stderr.contains("not both"), "{}", o.stderr);
    let mut cmd = s.command(&s.api, &who);
    cmd.env("TORNGAT_SESSION", "acme")
        .env("TORNGAT_KEY_FILE", key);
    let o = checked_output(output(cmd).await);
    assert!(
        o.stderr.contains("TORNGAT_SESSION and TORNGAT_KEY_FILE"),
        "{}",
        o.stderr
    );
    assert_eq!((o.code, s.sent().len()), (1, 0));
}

/// The new refresh token could not be kept: the provider is not asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_provider_is_not_asked_when_the_session_cannot_be_written() {
    let s = Signed::new(-5).await;
    s.renews();
    // Not the folder's mode, which does not stop root: a folder is where the new file goes.
    std::fs::create_dir(s.path("acme.new")).unwrap();
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("acme.new"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 0));
}

/// A `503` whose text is cut short, as of a controller that closes after its refusal.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_goes_on_after_a_refusal_that_is_cut() {
    let s = Signed::new(3600).await;
    let begun = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 100\r\n\r\n{";
    let cut = closing(&s.e, counter(), begun).await;
    let o = s
        .run_at(&format!("{cut},{}", s.api), &["api", "GET", PROJECTS])
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = s.run_at(&cut, &["api", "GET", PROJECTS]).await;
    assert!(o.stderr.contains("503"), "{}", o.stderr);
}

/// The API refuses the token before the time it gave (the provider's sign-outs, a clock): one
/// renewal and one more try, for a change too, as a `401` means that nothing was done.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_is_renewed_once() {
    let s = Signed::new(3600).await;
    s.state().takes.clear();
    let new = s.renews();
    let o = s.run(&["api", "POST", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let sent = s.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].0, format!("POST {PROJECTS}"));
    assert_eq!(sent[2].1, new);

    // The new one is refused as well.
    s.state().takes.clear();
    let o = s.run(&["api", "POST", PROJECTS]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("too old"), "{}", o.stderr);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (2, 2));
}

/// An API that refuses every token does not get a fresh one for each request of a command.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_renews_a_refused_token_once_in_all() {
    let s = Signed::new(3600).await;
    s.state().takes.clear();
    let new = s.renews();
    // The old token refused, then the new one taken for `whoami` and the read, not for the change.
    s.state().ends_after = 3;
    let o = s.run(&READ_THEN_CHANGE).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    let sent = s.sent();
    assert_eq!((sent.len(), s.state().forms.len()), (4, 1));
    assert!(sent[1..].iter().all(|(_, token, _)| *token == new));
}

/// The provider's certificate must be one the system trusts, and its address `https`.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_token_goes_only_to_a_trusted_server() {
    let s = Signed::new(-5).await;
    s.renews();
    let trusted = s.e.dir.path().join("idp-ca.pem");
    let right = std::fs::read(&trusted).unwrap();
    std::fs::write(&trusted, s.e.ca.cert_pem()).unwrap();
    let o = s.run(&["whoami"]).await;
    assert!(o.stderr.contains("no trusted connection"), "{}", o.stderr);
    std::fs::write(&trusted, right).unwrap();
    let mut plain = s.kept();
    plain["refresh"]["token_endpoint"] = json!(s.endpoint.replace("https", "http"));
    s.keep(&plain);
    let o = s.run(&["whoami"]).await;
    assert!(o.stderr.contains("not an https://"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 0));
}

//! Sessions: the real binary with a session file, against a double of the API and one of a person's
//! identity provider, both over TLS on loopback.

use std::collections::{HashMap, VecDeque};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use axum::response::IntoResponse as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_oidc::testing::Double;
use torngat_pki::admin::AdminFingerprint;

use super::*;

#[path = "login.rs"]
mod login;
#[path = "switch.rs"]
mod switch;

const PROJECTS: &str = "/v1/orgs/acme/projects";
const WHOAMI: &str = "/v1/orgs/acme/whoami";
/// Where a provider's token is handed in for a session, and where a session is ended.
const EXCHANGE: &str = "POST /v1/orgs/acme/sessions";
const END: &str = "DELETE /v1/orgs/acme/sessions/current";
/// Where that session is handed in for one at `partner`, and where that one is ended.
const SWITCH: &str = "POST /v1/orgs/acme/sessions:switch";
const LEAVE: &str = "DELETE /v1/orgs/partner/sessions/current";
const THERE: &str = "/v1/orgs/partner/projects";
/// The reference that `acme` has for `partner`, and a service account's switch there.
const REFERENCE: &str = "00112233445566778899aabbccddeeff";
const BY_KEY: [&str; 9] = [
    "--key-file",
    "deploy.pem",
    "service-account",
    "impersonate",
    "partner/backups",
    "--from",
    "acme",
    "--external-id",
    REFERENCE,
];
/// Where a service account's session at another organization is asked for.
const IMPERSONATE: &str = "POST /v1/orgs/acme/sessions:impersonate";
/// Where a code for a passkey of the super admin is handed in for a session.
const REDEEM: &str = "POST /v1/orgs/acme/passkeys:redeem";
/// The same for a passkey of a local user.
const REDEEM_USER: &str = "POST /v1/orgs/acme/passkeys:redeem?account=user";
/// What the API answers to anything but `whoami`.
const OBJECT: &str = r#"{"metadata": {"etag": "1"}, "spec": {}}"#;
/// A command of two requests: it reads the object, then changes it on the etag read.
const READ_THEN_CHANGE: [&str; 3] = ["provider", "enable", "acme/web"];
/// The status of an answer that is never sent.
const HELD: StatusCode = StatusCode::IM_A_TEAPOT;
/// The organization has as many sessions as it can: with that reason and no `Retry-After`.
const FULL: (u16, Option<&str>) = (429, Some("full"));
/// The session is over, with that reason.
const OVER: (u16, Option<&str>) = (401, Some("over"));
const REFRESH: &str = "refresh-secret+1/=";

#[derive(Default)]
struct State {
    /// The provider's tokens that the API takes for a session, and until when.
    takes: HashMap<String, OffsetDateTime>,
    /// The sessions that the API takes, by their token, and until when.
    sessions: HashMap<String, OffsetDateTime>,
    /// Those that it renews, and until when: also one that it does not take until then.
    renewable: HashMap<String, OffsetDateTime>,
    /// The switches, by their token, with that of the session each was made of, and the key that made it.
    switches: HashMap<String, (String, Option<AdminFingerprint>)>,
    /// The organization that each is at, by its token.
    at: HashMap<String, String>,
    /// The key of the service account that may make one.
    service: Option<AdminFingerprint>,
    /// An administrator's key: judged alone, whatever token is beside it, and good for all but a switch.
    administrator: Option<AdminFingerprint>,
    /// What the API answers to the next sign-ins handed in, before it makes a session of one: a
    /// status, with a `Retry-After` or, for [`FULL`] and [`OVER`], a reason; 0 for no answer, 201 for one that is cut, and
    /// 200 for a `201` that cannot be read.
    not_yet: VecDeque<(u16, Option<&'static str>)>,
    /// The API does not end a session: it fails.
    ends_none: bool,
    /// How many sessions the API made or renewed.
    made: usize,
    /// The secrets of the sign-ins that it got.
    secrets: Vec<String>,
    /// The codes for a passkey of the super admin that it takes once, each with the hash of the secret
    /// that it is good with.
    codes: HashMap<String, String>,
    /// The local user whose passkey a code is for; none: `marie`.
    user: &'static str,
    /// It does not say which user.
    names_no_user: bool,
    /// What it answers where one is handed in: to no code, if not `400`, and to any code.
    to_no_code: Option<u16>,
    to_a_code: Option<u16>,
    /// How long the API says that a session lasts, if not until its time.
    lasts: Option<i64>,
    /// After how many requests it takes none of them any more; 0: never.
    ends_after: usize,
    /// What the API got: the method and path, the token, and whether a certificate was proved.
    api: Vec<(String, String, bool)>,
    /// Whoever asks for the projects lacks the permission.
    refuses: bool,
    /// The API holds its answers about projects.
    holds: bool,
    /// What the provider answers, after a wait and once it does not hold (renewals); with the status
    /// 0, an answer that is cut.
    renewal: (u16, Value),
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

/// For how long the API renews a session from its sign-in.
const LENGTH: i64 = 8 * 3600;

fn hash_of(secret: &str) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::Digest as _;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(secret))
}

/// Whether `token` is of a sign-in with `secret`: its `nonce` has the hash.
fn is_of_sign_in(token: &str, secret: &str) -> bool {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1).unwrap());
    let claims: Value = serde_json::from_slice(&claims.unwrap()).unwrap();
    claims["nonce"] == format!("torngatc1.{}", hash_of(secret))
}

impl Signed {
    /// The two doubles, a session `acme` that the API takes for `seconds` more and renews for [`LENGTH`],
    /// and no key file at the default place.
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
                    (s.renewal.0, s.renewal.1.clone(), s.wait, hold)
                };
                tokio::time::sleep(wait).await;
                while hold && seen.lock().unwrap().hold {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                if status == 0 {
                    return ([(CONTENT_LENGTH, "9")], "{").into_response();
                }
                let status = StatusCode::from_u16(status).unwrap();
                (status, axum::Json(answer)).into_response()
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
        let token = session_token(0);
        s.state().sessions.insert(token.clone(), ahead(seconds));
        s.state().renewable.insert(token.clone(), ahead(LENGTH));
        std::fs::create_dir_all(s.path("")).unwrap();
        std::fs::set_permissions(s.path(""), Permissions::from_mode(0o700)).unwrap();
        s.keep(&s.session(&token, ahead(seconds)));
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

    /// The provider gives a new token, with a new refresh token, and the API a session of an hour for
    /// it.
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

    fn session(&self, token: &str, until: OffsetDateTime) -> Value {
        json!({"version": 3, "ca": kept_ca(&self.e.ca), "apis": [self.api], "organization": "acme",
            "whose": {"kind": "provider", "issuer": "https://idp.test", "client_id": "torngat-cli",
                "subject": "ada"},
            "token": token, "until": until.format(&Rfc3339).unwrap(),
            "ends": ahead(LENGTH).format(&Rfc3339).unwrap(),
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
        self.kept_as("acme")
    }

    /// The session kept as `partner`.
    fn switch_kept(&self) -> Value {
        self.kept_as("partner")
    }

    fn kept_as(&self, name: &str) -> Value {
        let file = self.path(&format!("{name}.json"));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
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

    /// The API takes the key of a request without a token, a service account's in `deploy.pem`, for
    /// `seconds` more.
    fn takes_the_key(&self, seconds: i64) {
        self.state().service = Some(self.puts_a_key());
        self.state().sessions.insert(String::new(), ahead(seconds));
    }

    /// Puts another key in `deploy.pem`: its fingerprint.
    fn puts_a_key(&self) -> AdminFingerprint {
        let (file, key) = torngat_pki::admin::new_admin_key("test").unwrap();
        write_private(&self.e.dir.path().join("deploy.pem"), file.as_bytes());
        key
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

/// The token of the API double's session `n`: 0 is the one that [`Signed::new`] keeps.
fn session_token(n: usize) -> String {
    format!("torngatu1.{0:064x}.{0:032x}.{0:064x}", n)
}

/// The token of its switch `n`.
fn switch_token(n: usize) -> String {
    format!("torngatv1.acme.{0:064x}.{0:032x}.{0:064x}", n)
}

/// `o`, whose output holds no token: a JWT's header begins `eyJ`.
fn checked_output(o: Out) -> Out {
    for text in [&o.stdout, &o.stderr] {
        assert!(!text.contains("eyJ") && !text.contains("secret"), "{text}");
        assert!(!text.contains("torngatu1"), "{text}");
        assert!(!text.contains("torngatv1"), "{text}");
    }
    o
}

async fn serve_double(e: &Env, app: axum::Router) -> String {
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    serve_app(app, Listener::Loopback, chain, key).await
}

/// The API: `401` for a token it does not take, which a provider's is but where it is handed in, and a
/// session's there; else a session for it, new or the one it has, its end, who it is of at `whoami`, or
/// [`OBJECT`].
fn api_double(state: Arc<Mutex<State>>) -> axum::Router {
    let answer = |state: &Mutex<State>, req: &axum::http::request::Parts, body: &[u8]| {
        let mut s = state.lock().unwrap();
        let header = req.headers.get(AUTHORIZATION);
        let token = header.map_or("", |h| h.to_str().unwrap());
        let token = token.strip_prefix("Bearer ").unwrap_or("").to_owned();
        let key = req.extensions.get::<torngat_apiserver::ClientKey>();
        let key = key.and_then(|k| k.0);
        let proved = key.is_some();
        let asked = format!("{} {}", req.method, req.uri);
        s.api.push((asked.clone(), token.clone(), proved));
        if s.ends_after != 0 && s.api.len() > s.ends_after {
            s.takes.clear();
            s.sessions.clear();
        }
        if proved && key == s.administrator {
            let status = match asked == SWITCH || asked == IMPERSONATE {
                true => StatusCode::BAD_REQUEST,
                false => StatusCode::OK,
            };
            let answer = json!({"error": {"code": 400, "message": "a key has no session"}});
            return (status, axum::Json(answer)).into_response();
        }
        if token.is_empty() && proved && key != s.service {
            s.sessions.remove("");
        }
        // A switch is of the other organization alone, and over when the session it was made of is. One that
        // a key made (`""`, see `takes_the_key`) is used beside that key alone, another one nowhere beside one.
        if token.starts_with("torngatv1") {
            let made = s.switches.get(&token);
            let holds = made.is_some_and(|(home, by)| s.sessions.contains_key(home) && *by == key);
            let at = s.at.get(&token).cloned().unwrap_or_default();
            if !holds || !req.uri.path().starts_with(&format!("/v1/orgs/{at}/")) {
                s.sessions.remove(&token);
            }
        }
        if [EXCHANGE, SWITCH, IMPERSONATE].contains(&asked.as_str())
            && let Some((status, after)) = s.not_yet.pop_front()
        {
            let code = StatusCode::from_u16(status).unwrap_or_default();
            let mut error = json!({"error": {"code": status, "message": "not this one"}});
            let reason = match after {
                Some("full") => Some("ORGANIZATION_SESSIONS_FULL"),
                Some("over") => Some("SESSION_ENDED"),
                _ => None,
            };
            if let Some(reason) = reason {
                error["error"]["details"] = json!([{"reason": reason}]);
            }
            let after = after
                .filter(|_| reason.is_none())
                .map(|after| [(RETRY_AFTER, after)]);
            return match status {
                0 => (HELD, "").into_response(),
                200 => (StatusCode::CREATED, "{").into_response(),
                201 => (code, [(CONTENT_LENGTH, "9")], "{").into_response(),
                _ => (code, after, axum::Json(error)).into_response(),
            };
        }
        if asked == END && s.ends_none {
            let error = json!({"error": {"code": 500, "message": "\u{1b}[2J\nsigned out"}});
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(error)).into_response();
        }
        if asked == END && s.renewable.remove(&token).is_some() {
            s.sessions.remove(&token);
            return StatusCode::NO_CONTENT.into_response();
        }
        let taken = if asked == EXCHANGE {
            &s.takes
        } else {
            &s.sessions
        };
        let refused = || {
            let refused = json!({"error": {"code": 401, "message": "too old"}});
            (StatusCode::UNAUTHORIZED, axum::Json(refused)).into_response()
        };
        let at = |t: OffsetDateTime| t.format(&Rfc3339).unwrap();
        if [REDEEM, REDEEM_USER].contains(&asked.as_str()) {
            assert_eq!(header, None);
            let body: Value = serde_json::from_slice(body).unwrap();
            let status = match body == json!({}) {
                true => Some(s.to_no_code.unwrap_or(400)),
                false => s.to_a_code,
            };
            if let Some(code) = status {
                let status = StatusCode::from_u16(code).unwrap();
                let error = json!({"error": {"code": code, "message": "not so"}});
                return (status, axum::Json(error)).into_response();
            }
            let (code, secret) = (body["code"].as_str().unwrap(), &body["secret"]);
            assert_eq!(body, json!({"code": code, "secret": secret}));
            let hash = s.codes.get(code).cloned();
            if hash.is_none_or(|hash| hash != hash_of(secret.as_str().unwrap())) {
                return refused();
            }
            s.codes.remove(code);
            s.made += 1;
            let (made, until) = (session_token(s.made), ahead(3600));
            s.sessions.insert(made.clone(), until);
            // What END looks for.
            s.renewable.insert(made.clone(), until);
            let mut who = json!({"kind": "user", "subject": "emergency", "until": at(until)});
            if asked == REDEEM_USER {
                let user = if s.user.is_empty() { "marie" } else { s.user };
                who["subject"] = json!(format!("uid-of-{user}"));
                who["user_name"] = json!(user);
                if s.names_no_user {
                    who.as_object_mut().unwrap().remove("subject");
                }
            }
            let answer = json!({"token": made, "session": {"id": "1", "client": "cli",
                "create_time": at(ahead(0)), "expire_time": at(until), "expires_in": 3600},
                "who": who});
            return (StatusCode::CREATED, axum::Json(answer)).into_response();
        }
        let Some(until) = taken.get(&token).copied() else {
            return refused();
        };
        let who = json!({"kind": "user", "subject": "ada", "until": at(until)});
        if [EXCHANGE, SWITCH, IMPERSONATE].contains(&asked.as_str()) {
            let body: Value = serde_json::from_slice(body).unwrap();
            let renewal = body["grant"] == "renewal";
            let (made, ends) = if asked == SWITCH || asked == IMPERSONATE {
                let asked = if asked == IMPERSONATE {
                    assert!(token.is_empty() && proved);
                    json!({"organization": "partner", "service_account": "backups",
                        "external_id": REFERENCE})
                } else {
                    assert!(!token.is_empty());
                    let to = match body["organization"] == "third" {
                        true => "third",
                        false => "partner",
                    };
                    json!({"organization": to})
                };
                assert_eq!(body, asked);
                let made = switch_token(s.made + 1);
                let to = body["organization"].as_str().unwrap().to_owned();
                s.at.insert(made.clone(), to);
                s.switches.insert(made.clone(), (token, key));
                (made, None)
            } else if renewal {
                let session = body["session"].as_str().unwrap().to_owned();
                assert_eq!(body, json!({"grant": "renewal", "session": session}));
                let Some(ends) = s.renewable.get(&session).copied() else {
                    return refused();
                };
                (session, Some(ends))
            } else {
                let secret = body["secret"].as_str().unwrap().to_owned();
                let sign_in = json!({"grant": "provider_token", "client": "cli", "secret": secret});
                assert_eq!(body, sign_in);
                assert!(is_of_sign_in(&token, &secret), "{token}");
                s.secrets.push(secret);
                (session_token(s.made + 1), Some(ahead(LENGTH)))
            };
            s.made += 1;
            let until = ends.map_or(until, |ends| until.min(ends));
            s.sessions.insert(made.clone(), until);
            let now = ahead(0);
            let left = |t: OffsetDateTime| (t - now).whole_seconds().max(0);
            let mut session = json!({"id": "1", "client": "cli", "create_time": at(now),
                "expire_time": at(until), "expires_in": s.lasts.unwrap_or_else(|| left(until))});
            if let Some(ends) = ends {
                session["renewable_until"] = json!(at(ends));
                session["renewable_for"] = json!(left(ends));
                s.renewable.insert(made.clone(), ends);
            }
            let mut answer = json!({"session": session, "who": who});
            if !renewal {
                answer["token"] = json!(made);
            }
            return (StatusCode::CREATED, axum::Json(answer)).into_response();
        }
        if asked == END || asked == LEAVE {
            s.sessions.remove(&token);
            return StatusCode::NO_CONTENT.into_response();
        }
        if req.uri.path() == WHOAMI {
            return axum::Json(who).into_response();
        }
        if s.refuses && req.uri.path().ends_with("/projects") {
            let on = req.uri.path().trim_start_matches("/v1/");
            let on = on.trim_end_matches("/projects");
            let details = json!([{"permission": "tenancy.projects.list", "resource": on}]);
            let refused = json!({"error": {"code": 403, "status": "PERMISSION_DENIED",
                "message": "not granted", "details": details}});
            return (StatusCode::FORBIDDEN, axum::Json(refused)).into_response();
        }
        // An operation is done once the API made or renewed a session: a wait sees that with a renewed one only.
        if req.uri.path().contains("/operations/") {
            let op = json!({"id": "1", "target": "vm", "done": s.made > 0});
            return axum::Json(op).into_response();
        }
        ([(CONTENT_TYPE, "application/json")], OBJECT).into_response()
    };
    axum::Router::new().fallback(move |req: Request| async move {
        let (req, body) = req.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let answer = answer(&state, &req, &body);
        if answer.status() == HELD {
            std::future::pending::<()>().await;
        }
        while req.uri.path().starts_with(PROJECTS) && state.lock().unwrap().holds {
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

    // An administrator's key at the default place is proved to the operators' API alone: the customers' is
    // asked with the session, named or not, and no certificate is proved there.
    let key = s.path("../admin.pem");
    write_private(&key, testing::admin_key().0.as_bytes());
    let nodes = ["api", "GET", "/v1/platform/nodes"];
    let by_key = ("GET /v1/platform/nodes".to_owned(), String::new(), true);
    s.run(&nodes).await;
    assert_eq!(s.sent(), std::slice::from_ref(&by_key));
    for args in [
        &["whoami"][..],
        &["whoami", "--organization", "acme"],
        &["--session", "acme", "whoami"],
    ] {
        let o = s.run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        assert_eq!(s.sent(), std::slice::from_ref(&whoami), "{args:?}");
    }

    // Beside it too one of several is to be named, and with none a customer's organization is not asked:
    // what is the operators' goes on.
    std::fs::copy(s.path("acme.json"), s.path("work.json")).unwrap();
    let o = s.run(&["whoami"]).await;
    assert!(o.stderr.contains("(acme, work)"), "{}", o.stderr);
    let kept = [s.path("acme.json"), s.path("work.json")].map(|f| (std::fs::read(&f).unwrap(), f));
    for (_, file) in &kept {
        std::fs::remove_file(file).unwrap();
    }
    const NO_KEY: &str = "does nothing in a customer's organization";
    for (args, why) in [
        (&["whoami"][..], NO_KEY),
        (&["api", "GET", "/v1/orgs/acme/projects"], NO_KEY),
        // It takes no key at all.
        (
            &["org", "switch", "partner"],
            "there is no session: sign in first",
        ),
    ] {
        let o = s.run(args).await;
        assert_eq!(o.code, 1, "{args:?}");
        for says in [why, "torngat login"] {
            assert!(o.stderr.contains(says), "{args:?}: {}", o.stderr);
        }
    }
    assert_eq!(s.sent(), []);
    s.run(&nodes).await;
    assert_eq!(s.sent(), [by_key]);
    write_private(&s.path("acme.json"), &kept[0].0);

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
        (changed("version", json!(4)), "has format 4"),
        (changed("version", json!(2)), "has format 2"),
        (changed("subject", json!(null)), "not a session file"),
        (
            changed(
                "whose",
                json!({"kind": "provider", "issuer": "https://idp.test", "client_id": "torngat-cli"}),
            ),
            "not a session file",
        ),
        (
            changed("whose", json!({"kind": "emergency", "subject": "ada"})),
            "not a session file",
        ),
        (changed("whose", json!({})), "not a session file"),
        // Of a later client: refused like another format, whatever else it says.
        (
            changed("whose", json!({"kind": "local", "person": "ada"})),
            "a kind of sign-in that this torngat does not know: sign in again",
        ),
        (changed("ends", json!("secret")), "not a session file"),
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
    // One that cannot be used can still be removed: what it held is not ended, which is an error.
    let o = s.run(&["logout"]).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("nothing was ended"), "{}", o.stderr);
    assert!(!s.path("acme.json").exists());
    let o = s.run(&["--session", "acme", "logout"]).await;
    assert!(o.stderr.contains("there is no session"), "{}", o.stderr);
    // What a command cut short left is a session's too.
    write_private(&s.path("acme.new"), b"{}");
    let o = s.run(&["--session", "acme", "logout"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!s.path("acme.new").exists());
}

/// A file of the format before sessions, which held the provider's token.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_of_format_1_is_refused() {
    let s = Signed::new(3600).await;
    let mut old = s.session(&s.token("1", "https://idp.test"), ahead(3600));
    old["version"] = json!(1);
    let fields = old.as_object_mut().unwrap();
    fields.remove("whose");
    fields.remove("ends");
    s.renews();
    s.keep(&old);
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("has format 1"), "{}", o.stderr);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert_eq!(s.kept(), old);
    let o = s.run(&["logout"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(!s.path("acme.json").exists());
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 0));
}

/// The provider's token itself ends in 12 hours; the API takes the session for 30 seconds more. It is the
/// same session then, until the same end.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_renews_by_the_api_s_bound_not_the_token_s_end() {
    let s = Signed::new(30).await;
    let old = s.kept();
    let id = s.renews();
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.stderr, "");
    let asked = |asked: &str, token: &str| (asked.to_owned(), token.to_owned(), false);
    let get = format!("GET {PROJECTS}");
    assert_eq!(
        s.sent(),
        [asked(EXCHANGE, &id), asked(&get, &session_token(0)),]
    );
    assert_eq!(
        s.state().forms,
        [
            "grant_type=refresh_token&refresh_token=refresh-secret%2B1%2F%3D\
             &client_id=torngat-cli&scope=profile%20openid"
        ]
    );
    let kept = s.kept();
    assert_eq!(kept["token"], session_token(0));
    let time = |session: &Value, name: &str| {
        OffsetDateTime::parse(session[name].as_str().unwrap(), &Rfc3339).unwrap()
    };
    let hour = time(&kept, "until") - ahead(3600);
    assert!(hour.whole_seconds().abs() < 60, "{hour}");
    let moved = time(&kept, "ends") - time(&old, "ends");
    assert!(moved.whole_seconds().abs() < 60, "{moved}");
    assert_eq!(kept["refresh"]["token"], "refresh-secret-2");
    // The next command uses it as it is.
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (1, 1));
}

/// Nor does the API get it but to make a session.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_file_holds_no_provider_token() {
    let s = Signed::new(-5).await;
    s.renews();
    // The API makes no session, then it does: what is written on the way is looked at too.
    let takes = std::mem::take(&mut s.state().takes);
    for (code, takes) in [(1, HashMap::new()), (0, takes)] {
        s.state().takes = takes;
        let o = s.run(&["api", "GET", PROJECTS]).await;
        assert_eq!(o.code, code, "{}", o.stderr);
        let file = std::fs::read_to_string(s.path("acme.json")).unwrap();
        assert!(!file.contains("eyJ"));
    }
    for (asked, token, _) in s.sent() {
        assert_eq!(asked == EXCHANGE, token.starts_with("eyJ"), "{asked}");
    }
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
    // What was removed is the renewed session.
    let state = s.state();
    assert!(state.made == 1 && state.sessions.is_empty() && state.renewable.is_empty());
}

/// A provider may take each refresh token once: the new one is kept though the API does not answer,
/// and the next command renews with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_is_stored_before_the_exchange() {
    let s = Signed::new(-5).await;
    let old = s.kept();
    s.renews();
    let o = s.run_at(&nowhere().await, &["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(!o.stderr.contains("sign in again"), "{}", o.stderr);
    let kept = s.kept();
    assert_eq!(
        (&kept["token"], &kept["until"]),
        (&old["token"], &old["until"])
    );
    assert_eq!(kept["refresh"]["token"], "refresh-secret-2");
    assert_eq!(kept["refresh"]["sent"], Value::Null);
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_ne!(s.kept()["until"], old["until"]);
    let forms = &s.state().forms;
    assert_eq!(forms.len(), 2);
    assert!(forms[1].contains("&refresh_token=refresh-secret-2&"));
}

/// A provider may end the whole sign-in at the second use of a refresh token: one whose answer was
/// lost, or that a command cut short may have sent, is not sent again. The session is used to its end.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_token_that_may_be_used_up_is_not_sent_again() {
    let s = Signed::new(30).await;
    let old = s.kept();
    let get = ["api", "GET", PROJECTS];
    let ends_unasked = async || {
        assert_eq!(s.kept()["refresh"], Value::Null);
        assert!(
            s.sent()
                .iter()
                .all(|(_, token, _)| *token == session_token(0))
        );
        let mut ended = s.kept();
        ended["until"] = json!(ahead(-1).format(&Rfc3339).unwrap());
        s.keep(&ended);
        let o = s.run(&get).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
        assert_eq!(s.sent(), []);
    };
    // An answer that is cut, one that says nothing, one of a gateway, and a command cut short.
    let mut stopped = old.clone();
    stopped["refresh"]["sent"] = json!(true);
    for (session, status, forms) in [
        (&old, 0, 1),
        (&old, 200, 2),
        (&old, 502, 3),
        (&stopped, 200, 3),
    ] {
        s.keep(session);
        s.renews_with(status, json!("nothing"));
        let o = s.run(&get).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        ends_unasked().await;
        assert_eq!(s.state().forms.len(), forms, "{status}");
    }
}

/// While the provider is asked, the file says so: a command that is stopped there leaves that.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_token_is_marked_before_it_is_sent() {
    let s = Signed::new(-5).await;
    s.renews();
    s.state().hold = true;
    let mut cmd = s.command(&s.api, &["whoami"]);
    let mut child = cmd.stderr(std::process::Stdio::null()).spawn().unwrap();
    until(|| !s.state().forms.is_empty()).await;
    assert_eq!(s.kept()["refresh"]["sent"], true);
    child.kill().unwrap();
    child.wait().unwrap();
    s.state().hold = false;
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("cut short"), "{}", o.stderr);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 1));
}

/// A controller that does not lead may close before its refusal is read: handing the same token in at
/// the next address does no harm.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_is_handed_in_at_the_next_address_after_a_reset() {
    let s = Signed::new(-5).await;
    s.renews();
    let got = counter();
    let both = format!("{},{}", unanswering(&s.e, got.clone()).await, s.api);
    let o = s.run_at(&both, &["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let state = s.state();
    assert_eq!((count(&got), state.made, state.forms.len()), (2, 1, 1));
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

    let ended = s.session(token, ahead(-1));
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
    // A wait for an operation ends with it, and not at its limit.
    let id = "0192f0a0-0000-7000-8000-000000000001";
    let wait = ["operation", "wait", id, "--project", "acme/web"];
    let o = s.run(&[&wait[..], &["--timeout", "2s"]].concat()).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    assert!(!o.stderr.contains("asking again"), "{}", o.stderr);
}

/// The end that the API set at the sign-in: nobody is asked for more than that, and what would is not kept.
/// Up to then the session is used.
#[tokio::test(flavor = "multi_thread")]
async fn past_its_end_the_provider_is_not_asked() {
    let get = ["api", "GET", PROJECTS];
    let s = Signed::new(-5).await;
    // The last renewal: the API's answer ends with the session.
    let id = s.renews();
    s.state().renewable.insert(session_token(0), ahead(40));
    let o = s.run(&get).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let kept = s.kept();
    assert_eq!(kept["until"], kept["ends"]);
    assert_eq!(kept["refresh"], Value::Null);
    let sent = s.sent();
    assert_eq!((sent.len(), sent[0].1 == id), (2, true));
    let o = s.run(&get).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((s.sent().len(), s.state().forms.len()), (1, 1));

    // Nobody used it between its last renewal and its end.
    let mut over = s.session(&session_token(0), ahead(-3600));
    over["ends"] = json!(ahead(-1).format(&Rfc3339).unwrap());
    s.keep(&over);
    for _ in 0..2 {
        let o = s.run(&get).await;
        assert_eq!(o.code, 1);
        assert!(
            o.stderr.contains("the session acme has ended"),
            "{}",
            o.stderr
        );
        assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
        assert_eq!(s.kept()["refresh"], Value::Null);
    }
    assert_eq!((s.sent().len(), s.state().forms.len()), (0, 1));
}

/// A renewal leaves the token as it is: that another command renewed the session is seen by the time in
/// the file, and the provider is not asked again.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_session_that_another_command_renewed_is_used() {
    let s = Signed::new(3600).await;
    s.renews();
    s.state().sessions.clear();
    s.state().holds = true;
    let other = async {
        until(|| !s.state().api.is_empty()).await;
        s.keep(&s.session(&session_token(0), ahead(3000)));
        let mut state = s.state();
        state.sessions.insert(session_token(0), ahead(3000));
        state.holds = false;
    };
    let get = ["api", "GET", PROJECTS];
    let (o, ()) = tokio::join!(s.run(&get), other);
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((s.sent().len(), s.state().forms.len()), (2, 0));
}

const WAIT: [&str; 7] = [
    "operation",
    "wait",
    "0192f0a0-0000-7000-8000-000000000001",
    "--project",
    "acme/web",
    "--timeout",
    "1m",
];

/// The API is away when a session has ended, or has just refused it, and comes back: a wait goes on,
/// and the provider is asked once.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_goes_on_when_the_api_comes_back_after_the_session_ended() {
    for left in [-5, 3600] {
        let s = Signed::new(left).await;
        s.renews();
        if left > 0 {
            s.state().sessions.clear();
        }
        s.state().not_yet = [(201, None), (201, None)].into();
        let o = s.run(&WAIT).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stderr.matches("asking again").count(), 1, "{}", o.stderr);
        let state = s.state();
        assert_eq!((state.made, state.forms.len()), (1, 1));
    }
}

/// The provider's token that the API could not take ends before the API is back: the provider is asked
/// for another, once. So it is when the API says that another command renewed with a newer one (`400`).
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_token_that_has_ended_is_replaced_once() {
    for (good, older) in [(true, false), (false, false), (true, true)] {
        let s = Signed::new(-5).await;
        s.renews();
        s.state().not_yet = [(201, None)].into();
        let later = async {
            until(|| s.state().not_yet.is_empty()).await;
            let token = s.token("3", "https://idp.test");
            let mut state = s.state();
            if older {
                state.not_yet = [(400, None)].into();
            }
            state.takes.clear();
            if good {
                state.takes.insert(token.clone(), ahead(3600));
            }
            state.renewal = (200, json!({"id_token": token}));
        };
        let (o, ()) = tokio::join!(s.run(&WAIT), later);
        assert_eq!(o.code, i32::from(!good), "{}", o.stderr);
        assert_eq!(o.stderr.contains("sign in again"), !good, "{}", o.stderr);
        let state = s.state();
        let handed_in = state.api.iter().filter(|(a, ..)| a == EXCHANGE).count();
        assert_eq!((handed_in, state.forms.len()), (3, 2));
    }
}

/// The session is over, or ends while the command waits: neither the provider nor the API is asked for more,
/// and the refresh token is gone where it is said to be over.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_whose_session_ends_meanwhile_ends() {
    for by_the_api in [true, false] {
        let s = Signed::new(-5).await;
        s.renews();
        s.state().not_yet = [(201, None), if by_the_api { OVER } else { (201, None) }].into();
        let ends = async {
            // The answer to the last one is still to be read, after which nothing is written.
            until(|| s.state().not_yet.is_empty()).await;
            if !by_the_api {
                let mut over = s.kept();
                over["ends"] = json!(ahead(-1).format(&Rfc3339).unwrap());
                s.keep(&over);
            }
        };
        let (o, ()) = tokio::join!(s.run(&WAIT), ends);
        assert_eq!(o.code, 1, "{}", o.stderr);
        assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
        assert_eq!(s.kept()["refresh"], Value::Null);
        assert_eq!((s.sent().len(), s.state().forms.len()), (2, 1));
    }
}

/// Another command lost the refresh token meanwhile: the provider's token that is kept still renews.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_token_renews_without_the_refresh_token() {
    let s = Signed::new(-5).await;
    s.renews();
    s.state().not_yet = [(201, None)].into();
    let lost = async {
        until(|| s.state().not_yet.is_empty()).await;
        let mut kept = s.kept();
        kept["refresh"] = Value::Null;
        s.keep(&kept);
    };
    let (o, ()) = tokio::join!(s.run(&WAIT), lost);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let state = s.state();
    assert_eq!((state.made, state.forms.len()), (1, 1));
}

/// Each answer that is lost counts. At home the same session is renewed again; of a switch each made another,
/// and a person has a few: one more ends the oldest.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_ends_after_three_sessions_whose_answers_are_lost() {
    let s = Signed::new(-5).await;
    s.renews();
    s.state().not_yet = [(200, None); 9].into();
    let o = s.run(&WAIT).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("try again later"), "{}", o.stderr);
    let state = s.state();
    assert_eq!((state.not_yet.len(), state.forms.len()), (6, 1));
}

/// A provider that is away when the session is about to end, and still when it has, does not end a
/// wait. It is asked once while the session lasts, then again after a pause.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_goes_on_when_the_provider_comes_back() {
    let s = Signed::new(2).await;
    s.renews_with(503, json!({}));
    let back = async {
        let asked_again = until(|| s.state().forms.len() == 2);
        let within = Duration::from_secs(30);
        let asked_again = tokio::time::timeout(within, asked_again).await;
        asked_again.expect("the provider was not asked again");
        s.renews();
    };
    let (o, ()) = tokio::join!(s.run(&WAIT), back);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.stderr.matches("asking again").count(), 1, "{}", o.stderr);
    assert_eq!(s.state().made, 1);
    assert_eq!(s.state().forms.len(), 3);

    // One that says no has ended the session.
    let ended = s.session(&session_token(0), ahead(-1));
    s.keep(&ended);
    s.renews_with(400, json!({"error": "invalid_grant"}));
    let o = s.run(&WAIT).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(!o.stderr.contains("asking again"), "{}", o.stderr);
    assert_eq!(s.state().forms.len(), 4);
}

/// The API says for how long the session lasts: that this machine's clock is ahead, so that the time
/// it ends at has passed here, makes no difference.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_lasts_as_long_as_the_api_said_whatever_the_clock_says() {
    let s = Signed::new(-7200).await;
    let id = s.renews();
    s.state().takes.insert(id, ahead(-3600));
    s.state().lasts = Some(3600);
    for requests in [3, 2] {
        let o = s.run(&READ_THEN_CHANGE).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        let sent = s.sent();
        assert_eq!(sent.len(), requests);
        let own = session_token(0);
        assert!(
            sent[requests - 2..]
                .iter()
                .all(|(_, token, _)| *token == own)
        );
    }
    assert_eq!(s.state().forms.len(), 1);
}

/// Each of two commands with such a clock uses the session in the file, whoever renewed it.
#[tokio::test(flavor = "multi_thread")]
async fn two_commands_with_a_wrong_clock_do_not_renew_each_other_s_token() {
    let s = Signed::new(-7200).await;
    let id = s.renews();
    {
        let mut state = s.state();
        state.takes.insert(id, ahead(-3600));
        state.lasts = Some(3600);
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
    }
    let state = s.state();
    assert_eq!((state.forms.len(), state.made), (1, 1));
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
    s.state().sessions.clear();
    s.renews();
    let o = s.run(&["api", "POST", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let sent = s.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[1].0, EXCHANGE);
    assert_eq!(sent[2].0, format!("POST {PROJECTS}"));
    assert_eq!(sent[2].1, session_token(0));

    // The next one is refused as well.
    s.state().takes.clear();
    s.state().sessions.clear();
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
    s.state().sessions.clear();
    s.renews();
    // The session refused, then renewed and taken for the read, not for the change.
    s.state().ends_after = 3;
    let o = s.run(&READ_THEN_CHANGE).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("sign in again"), "{}", o.stderr);
    let sent = s.sent();
    assert_eq!((sent.len(), s.state().forms.len()), (4, 1));
    assert_eq!(sent[1].0, EXCHANGE);
    let own = session_token(0);
    assert!(sent[2..].iter().all(|(_, token, _)| *token == own));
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

/// Also from a file that others could open: somebody may have read it.
#[tokio::test(flavor = "multi_thread")]
async fn logout_ends_the_session_at_the_api() {
    let s = Signed::new(3600).await;
    let session = s.kept();
    for mode in [0o600, 0o644] {
        s.state().sessions.insert(session_token(0), ahead(3600));
        s.keep(&session);
        std::fs::set_permissions(s.path("acme.json"), Permissions::from_mode(mode)).unwrap();
        let o = s.run(&["logout"]).await;
        assert_eq!((o.code, o.stderr.as_str()), (0, ""));
        assert!(!s.path("acme.json").exists());
        assert!(s.state().sessions.is_empty());
        assert_eq!(s.sent(), [(END.to_owned(), session_token(0), false)]);
    }
    // One that the API does not know any more, and one that has ended by a clock that may be wrong:
    // the API is asked. That it then fails is no matter, but of one that could still be renewed.
    for (until, fails, renewable) in [
        (3600, false, true),
        (-1, false, true),
        (-1, true, false),
        (-1, true, true),
    ] {
        s.state().ends_none = fails;
        let mut session = s.session(&session_token(0), ahead(until));
        if !renewable {
            session["refresh"] = Value::Null;
        }
        s.keep(&session);
        let o = s.run(&["logout"]).await;
        if fails && renewable {
            assert_eq!(o.code, 1);
            assert!(o.stderr.contains("for 480 more minutes"), "{}", o.stderr);
            assert!(!s.path("acme.json").exists());
            s.sent();
            continue;
        }
        assert_eq!((o.code, o.stderr.as_str()), (0, ""));
        assert!(!s.path("acme.json").exists());
        assert_eq!(s.sent(), [(END.to_owned(), session_token(0), false)]);
    }
    assert_eq!(s.state().forms.len(), 0);
}

/// With the session of a person's own organization, one at another: kept beside it, used there alone, and
/// left without leaving the other. It holds nothing of the provider's.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_goes_to_another_organization() {
    let s = Signed::new(3600).await;
    let o = s.run(&["org", "switch", "partner"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let said = ["partner", "ada", "session partner"];
    assert!(said.iter().all(|w| o.stdout.contains(w)), "{}", o.stdout);
    let sent = |what: &str, token| (what.to_owned(), token, false);
    assert_eq!(s.sent(), [sent(SWITCH, session_token(0))]);
    let kept = s.switch_kept();
    assert_eq!(kept["organization"], "partner");
    assert_eq!(
        kept["home"],
        json!({"session": "acme", "organization": "acme"})
    );
    assert_eq!(kept["refresh"], Value::Null);

    let get = format!("GET {THERE}");
    let there = ["--session", "partner", "api", "GET", THERE];
    let o = s.run(&there).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(s.sent(), [sent(&get, switch_token(1))]);
    let o = s
        .run(&["--session", "partner", "api", "GET", PROJECTS])
        .await;
    assert_eq!(o.code, 1, "it reaches nothing at home");
    let says = |o: &Out, what: &str| assert!(o.stderr.contains(what), "{what}: {}", o.stderr);
    for what in ["torngat login", "torngat org switch", "--session"] {
        says(&o, what);
    }
    assert!(!o.stderr.contains("key"), "{}", o.stderr);
    let nodes = ["--session", "partner", "api", "GET", "/v1/platform/nodes"];
    says(&s.run(&nodes).await, "an administrator's key");
    assert_eq!(s.sent(), []);

    // Again, in its place: the one before is ended.
    let o = s
        .run(&["--session", "acme", "org", "switch", "partner"])
        .await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let again = [sent(SWITCH, session_token(0)), sent(LEAVE, switch_token(1))];
    assert_eq!(s.sent(), again);
    let o = s.run(&["--session", "partner", "logout"]).await;
    let said = "note: partner was the current session, and no other takes its place: \
                `torngat org switch ORG`, or `torngat org switch --none`\n";
    assert_eq!((o.code, o.stderr.as_str()), (0, said));
    assert_eq!(s.sent(), [sent(LEAVE, switch_token(2))]);
    assert!(!s.path("partner.json").exists() && s.path("acme.json").exists());
    assert!(s.state().sessions.contains_key(&session_token(0)));
}

/// Who is refused in their own organization is told where an administrator sees why. A guest is not: the
/// organization that refuses them cannot explain them.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_command_says_who_can_see_why_and_not_to_a_guest() {
    let s = Signed::new(3600).await;
    assert_eq!(s.run(&["org", "switch", "partner"]).await.code, 0);
    s.state().refuses = true;
    let hint = "torngat access troubleshoot";
    for (session, path, is_told) in [("acme", PROJECTS, true), ("partner", THERE, false)] {
        let o = s.run(&["--session", session, "api", "GET", path]).await;
        assert_eq!(o.code, 1, "{}", o.stdout);
        assert!(o.stderr.contains("not granted"), "{}", o.stderr);
        assert_eq!(o.stderr.contains(hint), is_told, "{session}: {}", o.stderr);
    }
}

/// It is renewed by another switch: before its end, for which the session at home is renewed first, and
/// when another sign-in took that one's place, which ended it.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_is_renewed_with_the_session_at_home() {
    let s = Signed::new(3600).await;
    assert_eq!(s.run(&["org", "switch", "partner"]).await.code, 0);
    let there = ["--session", "partner", "api", "GET", THERE];
    let paths = |sent: Vec<(String, String, bool)>| -> Vec<_> {
        sent.into_iter()
            .map(|(what, token, _)| (what, token))
            .collect()
    };
    let get = format!("GET {THERE}");
    let step = |what: &str, token: String| (what.to_owned(), token);

    // A new sign-in at home, which ended the session that the switch is of.
    s.state().renewable.insert(session_token(9), ahead(LENGTH));
    s.state().sessions.remove(&session_token(0));
    s.state().sessions.insert(session_token(9), ahead(3600));
    s.keep(&s.session(&session_token(9), ahead(3600)));
    s.sent();
    let o = s.run(&there).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let want = [
        step(&get, switch_token(1)),
        step(SWITCH, session_token(9)),
        step(&get, switch_token(2)),
    ];
    assert_eq!(paths(s.sent()), want);

    // Both are near their end.
    let soon = ahead(30);
    s.state().sessions.insert(session_token(9), soon);
    s.keep(&s.session(&session_token(9), soon));
    let mut kept = s.switch_kept();
    kept["until"] = json!(soon.format(&Rfc3339).unwrap());
    write_private(&s.path("partner.json"), kept.to_string().as_bytes());
    let id = s.renews();
    let o = s.run(&there).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let want = [
        step(EXCHANGE, id),
        step(SWITCH, session_token(9)),
        step(LEAVE, switch_token(2)),
        step(&get, switch_token(4)),
    ];
    assert_eq!(paths(s.sent()), want);
}

/// A wait with a switch goes on as one with a session at home does: while that one cannot be renewed, for
/// which the provider is asked once, and until three switches were made whose answers are lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_with_a_switch_goes_on_while_the_session_at_home_is_renewed() {
    let mut wait = vec!["--session", "partner"];
    wait.extend(WAIT.map(|arg| {
        if arg == "acme/web" {
            "partner/web"
        } else {
            arg
        }
    }));
    for lost in [false, true] {
        let s = Signed::new(3600).await;
        assert_eq!(s.run(&["org", "switch", "partner"]).await.code, 0);
        let mut kept = s.switch_kept();
        kept["until"] = json!(ahead(-5).format(&Rfc3339).unwrap());
        write_private(&s.path("partner.json"), kept.to_string().as_bytes());
        s.renews();
        if lost {
            s.state().not_yet = [(200, None); 9].into();
        } else {
            s.state().sessions.clear();
            s.keep(&s.session(&session_token(0), ahead(-5)));
            s.state().not_yet = [(201, None), (201, None)].into();
        }
        s.sent();
        let o = s.run(&wait).await;
        assert_eq!(o.code, i32::from(lost), "{}", o.stderr);
        let sent = s.sent();
        let asked = |what: &str| sent.iter().filter(|(a, ..)| a == what).count();
        let want = if lost { (0, 3) } else { (3, 1) };
        assert_eq!((asked(EXCHANGE), asked(SWITCH)), want, "{sent:?}");
        assert_eq!(s.state().forms.len(), usize::from(!lost));
    }
}

/// A switch is of one session at home: what is another person's under its name now makes none, nor does a
/// session that is a switch itself; and it takes the name of nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_is_made_of_one_s_own_session_alone() {
    let s = Signed::new(3600).await;
    let refused = async |args: &[&str], why: &str| {
        let o = s.run(args).await;
        assert_eq!(o.code, 1, "{args:?}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
    };
    refused(&["org", "switch", "partner", "--as", "acme"], "--as").await;
    assert_eq!(s.sent(), []);
    let mut own = s.session(&session_token(7), ahead(3600));
    own["organization"] = json!("partner");
    write_private(&s.path("partner.json"), own.to_string().as_bytes());
    let args = ["--session", "acme", "org", "switch", "partner"];
    refused(&args, "--as").await;
    assert_eq!(s.sent(), []);
    std::fs::remove_file(s.path("partner.json")).unwrap();

    // The API's own words say why.
    s.state().not_yet.push_back((403, None));
    refused(&args, "not this one").await;
    assert!(!s.path("partner.json").exists());
    assert_eq!(s.run(&args).await.code, 0);
    s.sent();
    refused(
        &["--session", "partner", "org", "switch", "third"],
        "--session",
    )
    .await;
    let mut other = s.session(&session_token(0), ahead(3600));
    other["whose"]["subject"] = json!("bob");
    s.keep(&other);
    let made = s.state().switches.len();
    s.state()
        .sessions
        .retain(|token, _| !token.starts_with("torngatv1"));
    let there = ["--session", "partner", "api", "GET", THERE];
    refused(&there, "another one now").await;
    assert_eq!(s.state().switches.len(), made);
}

/// A service account goes to another organization with its key: each request there has the key and the
/// session, which is asked for again with the key alone, before its end and when it is refused. Its file
/// holds where the key is and its fingerprint, and nothing secret of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_goes_to_another_organization_with_its_key() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    let o = s.run(&BY_KEY).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("session partner"), "{}", o.stdout);
    let sent = |what: &str, token| (what.to_owned(), token, true);
    let switch = sent(IMPERSONATE, String::new());
    assert_eq!(s.sent(), std::slice::from_ref(&switch));
    let kept = s.switch_kept();
    let key_file = s.e.dir.path().join("deploy.pem");
    let act_as = json!({"account": "backups", "reference": REFERENCE});
    let key = s.state().service.unwrap().to_string();
    let whose = json!({"kind": "service_account", "key_file": key_file, "key": key,
        "organization": "acme", "act_as": act_as});
    assert_eq!(kept["whose"], whose);
    assert!(!kept.to_string().contains("PRIVATE KEY"));

    let there = ["--session", "partner", "api", "GET", THERE];
    let get = format!("GET {THERE}");
    let used = async |want: &[(String, String, bool)]| {
        let o = s.run(&there).await;
        assert_eq!((o.code, o.stderr.as_str()), (0, ""));
        assert_eq!(s.sent(), want);
    };
    used(&[sent(&get, switch_token(1))]).await;
    let o = s
        .run(&["--session", "partner", "api", "GET", PROJECTS])
        .await;
    assert_eq!(o.code, 1, "it reaches nothing at home");
    assert_eq!(s.sent(), []);

    // Refused: another one, once.
    s.state().sessions.remove(&switch_token(1));
    let again = [
        sent(&get, switch_token(1)),
        switch.clone(),
        sent(&get, switch_token(2)),
    ];
    used(&again).await;
    // Near its end: the next one, and that one is ended.
    let mut kept = s.switch_kept();
    kept["until"] = json!(ahead(30).format(&Rfc3339).unwrap());
    write_private(&s.path("partner.json"), kept.to_string().as_bytes());
    let next = [
        switch.clone(),
        sent(LEAVE, switch_token(2)),
        sent(&get, switch_token(3)),
    ];
    used(&next).await;

    // Again by hand, in its place, with the session at the person's own organization untouched.
    assert_eq!(s.run(&BY_KEY).await.code, 0);
    assert_eq!(s.sent(), [switch, sent(LEAVE, switch_token(3))]);
    let o = s.run(&["--session", "partner", "logout"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!(s.sent(), [sent(LEAVE, switch_token(4))]);
    assert!(!s.path("partner.json").exists() && s.path("acme.json").exists());
}

/// What a service account's switch is refused for: nothing is sent where the command says it already, a key
/// that the API takes no more is asked with once, and without its file the session is of no use.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_by_a_key_says_why_there_is_none() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    let refused = async |args: &[&str], code: i32, why: &str| {
        let o = s.run(args).await;
        assert_eq!(o.code, code, "{args:?}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
        assert!(!o.stderr.contains("sign in"), "{}", o.stderr);
    };
    // A key that says not whom it acts as, half of it, and a session that does.
    refused(&BY_KEY[..4], 2, "<ORG/ACCOUNT>").await;
    refused(&BY_KEY[..7], 2, "--external-id").await;
    let mut by_session = BY_KEY;
    by_session[..2].copy_from_slice(&["--session", "acme"]);
    refused(&by_session, 1, "not a session").await;
    // The name of a person's session is not taken, nor is that of a switch as another account.
    let own = [&BY_KEY[..], &["--as", "acme"]].concat();
    refused(&own, 1, "--as").await;
    assert_eq!(s.sent(), []);
    s.state().not_yet.push_back((403, None));
    refused(&BY_KEY, 1, "not this one").await;
    assert!(!s.path("partner.json").exists());
    assert_eq!(s.run(&BY_KEY).await.code, 0);
    s.sent();
    let mut other = BY_KEY;
    other[4] = "partner/others";
    refused(&other, 1, "--as").await;
    assert_eq!(s.sent(), []);

    // The key is taken away at the API: the session's end, one more try, and its words.
    s.state().sessions.remove("");
    let there = ["--session", "partner", "api", "GET", THERE];
    refused(&there, 1, "too old").await;
    let sent: Vec<_> = s.sent().into_iter().map(|(what, ..)| what).collect();
    assert_eq!(sent, [format!("GET {THERE}"), IMPERSONATE.to_owned()]);

    // And its file here: nothing is sent, and a sign-out says that the API was not told.
    std::fs::remove_file(s.e.dir.path().join("deploy.pem")).unwrap();
    refused(&there, 1, "deploy.pem").await;
    refused(&there, 1, "the session partner is used with that key").await;
    let o = s.run(&there).await;
    assert!(!o.stderr.contains("admin-key new"), "{}", o.stderr);
    refused(
        &["--session", "partner", "logout"],
        1,
        "and the key can use it",
    )
    .await;
    assert_eq!(s.sent(), []);
    assert!(!s.path("partner.json").exists());
}

/// Another key in the file: the session that the old one made is not sent beside it. A service account's
/// makes a new one at once; an administrator's, which the API would take alone, makes none, and no command
/// goes on as the administrator.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_is_never_used_with_another_key_than_made_it() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    assert_eq!(s.run(&BY_KEY).await.code, 0);
    let there = ["--session", "partner", "api", "GET", THERE];
    let get = |n| (format!("GET {THERE}"), switch_token(n), true);
    let switch = (IMPERSONATE.to_owned(), String::new(), true);
    s.sent();

    s.takes_the_key(3600);
    let new = s.state().service.unwrap().to_string();
    for want in [&[switch.clone(), get(2)][..], &[get(2)]] {
        let o = s.run(&there).await;
        assert_eq!((o.code, o.stderr.as_str()), (0, ""));
        assert_eq!(s.sent(), want);
        assert_eq!(s.switch_kept()["whose"]["key"], new);
    }

    let kept = s.switch_kept();
    let administrator = s.puts_a_key();
    s.state().administrator = Some(administrator);
    let o = s.run(&there).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    let why = "gives no new session (400: a key has no session)";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    assert_eq!(s.sent(), std::slice::from_ref(&switch));
    assert_eq!(s.switch_kept(), kept);

    // Nor is the API asked to end it with that key: it does not end, and that is said.
    s.takes_the_key(3600);
    let o = s.run(&BY_KEY).await;
    assert_eq!(o.code, 0);
    let said = ["did not end the session partner", "for 60 more minutes"];
    assert!(said.iter().all(|s| o.stderr.contains(s)), "{}", o.stderr);
    assert_eq!(s.sent(), [switch]);
    s.puts_a_key();
    let o = s.run(&["--session", "partner", "logout"]).await;
    assert_eq!(o.code, 1);
    let said = ["did not end it", "for 60 more minutes"];
    assert!(said.iter().all(|s| o.stderr.contains(s)), "{}", o.stderr);
    assert_eq!(s.sent(), []);
    assert!(!s.path("partner.json").exists());
}

/// A `401` to the end of a service account's session does not say that it ended: the key or its address may
/// be what is refused, for a while. The person is told how long a copy is good.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_by_a_key_that_the_api_does_not_end_is_said() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    let leave = |n| (LEAVE.to_owned(), switch_token(n), true);
    assert_eq!(s.run(&BY_KEY).await.code, 0);
    s.state().sessions.remove(&switch_token(1));
    s.sent();
    let o = s.run(&BY_KEY).await;
    assert_eq!(o.code, 0);
    let good = "and the key can use it for 60 more minutes";
    let said = ["did not end the session partner", "too old", good];
    assert!(said.iter().all(|s| o.stderr.contains(s)), "{}", o.stderr);
    assert_eq!(s.sent().last(), Some(&leave(1)));

    s.state().sessions.remove(&switch_token(2));
    let o = s.run(&["--session", "partner", "logout"]).await;
    assert_eq!(o.code, 1);
    let said = ["did not end it", "too old", good];
    assert!(said.iter().all(|s| o.stderr.contains(s)), "{}", o.stderr);
    assert_eq!(s.sent(), [leave(2)]);
    assert!(!s.path("partner.json").exists());
}

/// A sign-in where a service account's session has the name is refused before anybody is sent to a browser.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_does_not_take_the_name_of_a_switch_by_a_key() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    assert_eq!(s.run(&BY_KEY).await.code, 0);
    let kept = s.switch_kept();
    let mut login = vec!["login", "--organization", "partner", "--no-browser"];
    login.extend(["--issuer", "https://idp.test", "--client-id", "torngat-cli"]);
    let o = s.run(&login).await;
    assert_eq!(o.code, 1);
    let why = "there is a session partner of a service account";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    assert_eq!(s.switch_kept(), kept);
}

/// The file goes whatever the API says; the person is told what a copy of it is still good for.
#[tokio::test(flavor = "multi_thread")]
async fn logout_removes_the_file_when_the_api_is_not_reached() {
    let s = Signed::new(3600).await;
    let session = s.kept();
    let mut unrenewed = session.clone();
    unrenewed["refresh"] = Value::Null;
    for (session, renewed) in [(session, true), (unrenewed, false)] {
        s.keep(&session);
        let o = s.run_at(&nowhere().await, &["logout"]).await;
        assert_eq!(o.code, 1);
        assert!(!s.path("acme.json").exists());
        // Of one that is renewed, to its last end.
        let lasts = if renewed {
            "for 480 more minutes"
        } else {
            "for 60 more minutes"
        };
        for said in ["removed from this machine", "did not end it", lasts] {
            assert!(o.stderr.contains(said), "{}", o.stderr);
        }
        assert_eq!(o.stderr.contains("your identity provider"), renewed);
    }
    // One that has ended by a clock that may be wrong.
    let mut over = s.session(&session_token(0), ahead(-1));
    over["ends"] = json!(ahead(-1).format(&Rfc3339).unwrap());
    s.keep(&over);
    let o = s.run_at(&nowhere().await, &["logout"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains("was not reached"), "{}", o.stderr);
    assert!(!s.path("acme.json").exists());
    assert_eq!(s.sent(), []);
}

/// Everybody's session ended at once, so that the API makes only some at a time: the token that the
/// provider gave is handed in again. While the session lasts nobody waits: it is used.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_api_gets_the_same_token_again_and_the_provider_is_asked_once() {
    let s = Signed::new(30).await;
    let id = s.renews();
    let get = ["api", "GET", PROJECTS];
    let handed_in = || {
        let sent = s.sent();
        let handed = sent.iter().filter(|(asked, ..)| asked == EXCHANGE);
        assert!(handed.clone().all(|(_, token, _)| *token == id));
        handed.count()
    };
    s.state().not_yet = vec![(503, Some("1")); 9].into();
    let o = s.run(&get).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((handed_in(), s.state().forms.len()), (1, 1));

    // It ends early: the token that nobody waited for is the one handed in again.
    s.state().sessions.clear();
    s.state().not_yet = vec![(503, Some("1")); 2].into();
    let o = s.run(&get).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((handed_in(), s.state().forms.len()), (3, 2));
}

/// Each of them with a session that has ended: the provider's token is handed in again, a second or
/// more apart whatever the API says, for 30 seconds in all. The person is not sent to sign in, as the
/// next command can renew the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_gives_up_on_a_busy_api_after_30_seconds() {
    let mut runs = tokio::task::JoinSet::new();
    let (now, later) = ((503, Some("0")), (503, Some("1")));
    for (answers, addresses) in [
        ([now, now], 1),
        ([(429, None), (429, None)], 1),
        ([(503, None), (503, None)], 1),
        ([(500, None), (500, None)], 1),
        // Of two addresses, only one says when to come back.
        ([later, (503, None)], 2),
        ([(503, None), later], 2),
        // The first try is never answered.
        ([(0, None), later], 1),
    ] {
        runs.spawn(async move {
            let s = Signed::new(-5).await;
            let id = s.renews();
            s.state().not_yet = answers.repeat(99).into();
            let begun = std::time::Instant::now();
            let apis = vec![s.api.clone(); addresses].join(",");
            let o = s.run_at(&apis, &["whoami"]).await;
            let took = begun.elapsed().as_secs();
            assert!((10..40).contains(&took), "{answers:?}: {took} s");
            assert_eq!(o.code, 1);
            assert!(o.stderr.contains("try again later"), "{}", o.stderr);
            assert!(!o.stderr.contains("sign in again"), "{}", o.stderr);
            let sent = s.sent();
            assert!(
                sent.iter()
                    .all(|(a, token, _)| a == EXCHANGE && *token == id)
            );
            let tries = sent.len() / addresses;
            let least = if answers[0].0 == 0 { 1 } else { 3 };
            assert!((least..=6).contains(&tries), "{answers:?}: {tries}");
            assert_eq!(s.state().forms.len(), 1);
            assert_eq!(s.kept()["refresh"]["token"], "refresh-secret-2");
            assert_eq!(s.kept()["refresh"]["sent"], Value::Null);
        });
    }
    while let Some(run) = runs.join_next().await {
        run.unwrap();
    }
}

/// An answer that says no is not asked for again: the session is used to its end, then the person
/// reads the API's own text. That a new sign-in helps is only said where it does.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_exchange_is_not_repeated() {
    for answer in [(400, None), (401, None), (403, None), FULL] {
        for (left, code) in [(30, 0), (-5, 1)] {
            let s = Signed::new(left).await;
            s.renews();
            s.state().not_yet = [answer].into();
            // The first address has no leader: what the leader says counts.
            let away = closing(&s.e, counter(), NO_LEADER).await;
            let apis = format!("{away},{}", s.api);
            let o = s.run_at(&apis, &["api", "GET", PROJECTS]).await;
            assert_eq!(o.code, code, "{}", o.stderr);
            let handed = s.sent().iter().filter(|(a, ..)| a == EXCHANGE).count();
            assert_eq!((handed, s.state().forms.len()), (1, 1));
            assert_eq!(s.kept()["refresh"]["token"], "refresh-secret-2");
            if code == 1 {
                assert!(o.stderr.contains("not this one"), "{}", o.stderr);
                let advised = o.stderr.contains("sign in again");
                assert_eq!(advised, answer.0 == 401, "{}", o.stderr);
                assert!(!o.stderr.contains("try again"), "{}", o.stderr);
            }
        }
    }
}

/// The API refuses a new token of the provider, as the session is over: no other token renews it, and the
/// provider is asked for none again.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_the_api_says_is_over_is_not_renewed_again() {
    for (left, code) in [(30, 0), (-5, 1)] {
        let s = Signed::new(left).await;
        s.renews();
        s.state().not_yet = [OVER].into();
        let until = s.kept()["until"].clone();
        for handed_in in [1, 0] {
            let o = s.run(&["api", "GET", PROJECTS]).await;
            assert_eq!(o.code, code, "{}", o.stderr);
            assert_eq!(o.stderr.contains("sign in again"), code == 1);
            let kept = s.kept();
            assert_eq!((&kept["refresh"], &kept["until"]), (&Value::Null, &until));
            let handed = s.sent().iter().filter(|(a, ..)| a == EXCHANGE).count();
            assert_eq!((handed, s.state().forms.len()), (handed_in, 1));
        }
    }
}

const NO_LEADER: &str =
    "HTTP/1.1 503 Service Unavailable\r\nretry-after: 1\r\ncontent-length: 0\r\n\r\n";

/// The API renewed the session, and until when is not known: the file stays, and the next command renews it.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_answer_is_cut_is_not_kept() {
    let s = Signed::new(-5).await;
    let old = s.kept();
    s.renews();
    s.state().not_yet = [(201, None)].into();
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("try again later"), "{}", o.stderr);
    for field in ["token", "until"] {
        assert_eq!(s.kept()[field], old[field]);
    }
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_ne!(s.kept()["until"], old["until"]);
}

/// An API that takes a sign-in and does not answer: tried once in a command, for a few seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_whose_session_lasts_does_not_wait_for_the_next_one() {
    let s = Signed::new(55).await;
    s.renews();
    s.state().not_yet = [(0, None)].into();
    let begun = std::time::Instant::now();
    let o = s.run(&READ_THEN_CHANGE).await;
    let said = "organization: acme (session acme)\n";
    assert_eq!((o.code, o.stderr.as_str()), (0, said));
    assert!(begun.elapsed().as_secs() < 20, "{:?}", begun.elapsed());
    let sent = s.sent();
    assert_eq!((sent.len(), sent[0].0.as_str()), (3, EXCHANGE));

    // Nor for another command that renews it.
    let lock = std::fs::File::create(s.path("acme.lock")).unwrap();
    lock.lock().unwrap();
    let o = s.run(&READ_THEN_CHANGE).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, said));
    assert_eq!((s.sent().len(), s.state().forms.len()), (2, 1));
}

/// A folder is where the new file goes, as if the disk were full: from the start, once the provider
/// was asked, and once the API was.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_cannot_be_written_is_used_by_its_command() {
    let s = Signed::new(30).await;
    s.renews();
    let full = s.path("acme.new");
    std::fs::create_dir(&full).unwrap();
    let o = s.run(&READ_THEN_CHANGE).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(
        o.stderr.matches("is not renewed").count(),
        1,
        "{}",
        o.stderr
    );
    assert_eq!((s.sent().len(), s.state().forms.len()), (2, 0));
    std::fs::remove_dir(&full).unwrap();

    for left in [30, -5] {
        for provider in [true, false] {
            let s = Signed::new(left).await;
            let old = s.kept();
            s.renews();
            let full = s.path("acme.new");
            if provider {
                s.state().hold = true;
            } else {
                // Busy once, so that there is time between the two writes.
                s.state().not_yet = [(503, Some("1"))].into();
            }
            let fills = async {
                if provider {
                    until(|| !s.state().forms.is_empty()).await;
                } else {
                    until(|| !s.state().api.is_empty()).await;
                }
                std::fs::create_dir(&full).unwrap();
                s.state().hold = false;
            };
            let (o, ()) = tokio::join!(s.run(&READ_THEN_CHANGE), fills);
            assert_eq!(o.code, 0, "{}", o.stderr);
            for field in ["token", "until"] {
                assert_eq!(s.kept()[field], old[field]);
            }
            assert_eq!(s.state().forms.len(), 1);
            // While the old one lasts, a busy API is not waited for: nothing is left to write.
            let written = !provider && left > 0;
            let told = o.stderr.matches("is not kept").count();
            assert_eq!(told, usize::from(!written), "{}", o.stderr);
            assert_eq!(o.stderr.contains("sign in again"), provider, "{}", o.stderr);
            let sent = s.sent();
            // Renewed for this command alone: both its requests go with that.
            assert_eq!(s.state().made, usize::from(!written));
            let last = &sent[sent.len() - 2..];
            assert!(last.iter().all(|(_, token, _)| *token == session_token(0)));
            // The session that the file still holds is not ended.
            assert!(sent.iter().all(|(asked, ..)| asked != END));

            // The next command, with room again.
            std::fs::remove_dir(&full).unwrap();
            let mut ended = s.kept();
            ended["until"] = json!(ahead(-1).format(&Rfc3339).unwrap());
            s.keep(&ended);
            let o = s.run(&["whoami"]).await;
            assert_eq!(o.code, i32::from(provider), "{}", o.stderr);
        }
    }

    // A switch, of which another is made: the one that the file still holds is not ended, and lets the
    // next command in.
    let s = Signed::new(3600).await;
    assert_eq!(s.run(&["org", "switch", "partner"]).await.code, 0);
    let mut kept = s.switch_kept();
    kept["until"] = json!(ahead(50).format(&Rfc3339).unwrap());
    write_private(&s.path("partner.json"), kept.to_string().as_bytes());
    std::fs::create_dir(s.path("partner.new")).unwrap();
    s.sent();
    for (n, busy) in [(2, false), (1, true)] {
        if busy {
            s.state().not_yet = [(503, None)].into();
        }
        let o = s.run(&["--session", "partner", "api", "GET", THERE]).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stderr.contains("is not kept"), !busy, "{}", o.stderr);
        let sent: Vec<_> = s.sent().into_iter().map(|(a, t, _)| (a, t)).collect();
        let want = [
            (SWITCH.to_owned(), session_token(0)),
            (format!("GET {THERE}"), switch_token(n)),
        ];
        assert_eq!(sent, want);
    }
    assert_eq!(s.switch_kept(), kept);
}
